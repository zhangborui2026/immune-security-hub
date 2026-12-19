#!/usr/bin/env node
'use strict';

/**
 * S11 端到端验收：对**已安装的** Aegis-Immune.exe 做 DOM 断言。
 *
 * 为什么不能只看「窗口起来了」：S6 的验收到「页面能渲染」为止，页面可以是
 * 「控制台不可用」的覆盖层。S11 要证明的是「渲染进程经主进程代理，真的读到了
 * AegisConsole 服务的真实数据」：真实主机名、进程数 > 0、计划任务行数 > 0。
 *
 * 做法：Playwright 式依赖不引入；Electron 用 Chromium 的远程调试端口，Node 24
 * 自带 fetch + WebSocket，直接走 CDP 的 Runtime.evaluate（节点内无 npm 依赖）。
 *
 * 用法：
 *   "C:\Program Files\Aegis-Immune\Aegis-Immune.exe" --remote-debugging-port=9333
 *   node desktop/test/e2e-installed-dom.js --port=9333
 *
 * 退出码：0 = 全部断言通过；1 = 有断言失败；2 = 无法连接调试端口。
 */

const fs = require('fs');
const os = require('os');
const path = require('path');

const args = process.argv.slice(2);
function argValue(name, fallback) {
  const hit = args.find((item) => item.startsWith('--' + name + '='));
  return hit ? hit.slice(name.length + 3) : fallback;
}

const PORT = Number(argValue('port', '9333'));
const TIMEOUT_MS = Number(argValue('timeout', '90000'));
const ARTIFACT = path.join(__dirname, 'artifacts', 'e2e-installed-dom.json');

const results = [];
let failures = 0;

function check(name, pass, evidence) {
  const ok = Boolean(pass);
  if (!ok) failures += 1;
  results.push({ name, pass: ok, evidence });
  console.log('[e2e] ' + (ok ? 'PASS' : 'FAIL') + '  ' + name + ' :: ' + JSON.stringify(evidence));
  return ok;
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function findTarget(port, deadline) {
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const response = await fetch('http://127.0.0.1:' + port + '/json/list');
      const targets = await response.json();
      const page = targets.find(
        (item) =>
          (item.type === 'page' || item.type === 'webview') &&
          String(item.url || '').startsWith('aegis://app/')
      );
      if (page && page.webSocketDebuggerUrl) return page;
    } catch (err) {
      lastError = err;
    }
    await delay(300);
  }
  if (lastError) console.error('[e2e] 调试端口连接失败：' + lastError.message);
  return null;
}

class CdpClient {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    ws.addEventListener('message', (event) => {
      let message;
      try {
        message = JSON.parse(String(event.data));
      } catch (err) {
        return;
      }
      if (!message.id) return;
      const pending = this.pending.get(message.id);
      if (!pending) return;
      this.pending.delete(message.id);
      if (message.error) pending.reject(new Error(message.error.message || 'CDP error'));
      else pending.resolve(message.result);
    });
    ws.addEventListener('close', () => {
      for (const pending of this.pending.values()) {
        pending.reject(new Error('CDP 连接已关闭'));
      }
      this.pending.clear();
    });
  }

  static async connect(url) {
    const ws = new WebSocket(url);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('打开 CDP WebSocket 超时')), 10000);
      ws.addEventListener('open', () => {
        clearTimeout(timer);
        resolve();
      });
      ws.addEventListener('error', () => {
        clearTimeout(timer);
        reject(new Error('打开 CDP WebSocket 失败'));
      });
    });
    return new CdpClient(ws);
  }

  send(method, params) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params: params || {} }));
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error('CDP 调用超时：' + method));
        }
      }, 30000);
    });
  }

  close() {
    try {
      this.ws.close();
    } catch (err) {
      /* ignore */
    }
  }
}

async function evaluate(client, expression) {
  const result = await client.send('Runtime.evaluate', {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (result.exceptionDetails) {
    const text =
      (result.exceptionDetails.exception && result.exceptionDetails.exception.description) ||
      result.exceptionDetails.text ||
      'unknown';
    throw new Error('页面脚本异常：' + text);
  }
  return result.result ? result.result.value : undefined;
}

async function poll(fn, deadline, intervalMs) {
  let last = null;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      last = value;
      if (value) return value;
    } catch (err) {
      last = String(err.message || err);
    }
    await delay(intervalMs || 400);
  }
  return last;
}

async function run() {
  const deadline = Date.now() + TIMEOUT_MS;
  const target = await findTarget(PORT, deadline);
  if (!target) {
    check('连接到已安装 Aegis-Immune 的调试端口', false, { port: PORT, url: target && target.url });
    return;
  }
  check('连接到已安装 Aegis-Immune 的 aegis://app 页面', true, {
    url: target.url,
    title: target.title,
  });

  const client = await CdpClient.connect(target.webSocketDebuggerUrl);
  try {
    await client.send('Runtime.enable', {});
    await poll(
      () => evaluate(client, 'document.readyState === "complete"'),
      deadline,
      300
    );

    // 页面启动后会先调 checkService；等到 h-host 填上真实主机名。
    const hostText = await poll(
      async () => {
        const text = await evaluate(
          client,
          'document.getElementById("h-host").textContent'
        );
        return text && text.trim() && text.trim() !== '-' ? text.trim() : '';
      },
      deadline,
      500
    );
    check('页面 h-host 显示真实主机名', hostText === os.hostname(), {
      pageHost: hostText,
      machineHost: os.hostname(),
    });

    const metricsProcs = Number(
      await poll(
        async () => {
          const text = await evaluate(
            client,
            'document.getElementById("m-procs").textContent'
          );
          const value = Number(String(text || '').trim());
          return Number.isFinite(value) && value > 0 ? value : 0;
        },
        deadline,
        500
      )
    );
    check('指标卡 m-procs 显示真实进程数（> 0）', metricsProcs > 0, {
      processCount: metricsProcs,
    });

    const taskRows = Number(
      await poll(
        async () => {
          const count = await evaluate(
            client,
            'document.querySelectorAll("#t-task tr").length'
          );
          return count > 0 ? count : 0;
        },
        deadline,
        500
      )
    );
    check('计划任务表格 #t-task 行数 > 0', taskRows > 0, { taskRows });

    const newUi = JSON.parse(
      await evaluate(
        client,
        'JSON.stringify({' +
          'aiPermission:!!document.getElementById("ai-permission"),' +
          'aiKey:!!document.getElementById("ai-key"),' +
          'aiAnalyze:!!document.getElementById("btn-ai-analyze"),' +
          'avKill:!!document.getElementById("btn-av-kill"),' +
          'avDetect:!!document.getElementById("btn-av-detect"),' +
          'reportDate:!!document.getElementById("report-date"),' +
          'reportMonth:!!document.getElementById("report-month"),' +
          'reportDaily:!!document.getElementById("btn-report-daily"),' +
          'reportMonthly:!!document.getElementById("btn-report-monthly"),' +
          'permissionOptions:Array.prototype.map.call(document.querySelectorAll("#ai-permission option"),function(o){return o.textContent;})' +
          '})'
      )
    );
    check('桌面端 AI/AV/报告面板完整', Object.keys(newUi).filter(function (k) { return k !== 'permissionOptions'; }).every(function (k) { return newUi[k]; }), newUi);
    check('智能体权限仅开放两种模式（完全/自动审查暂下线）', ['仅可查看', '工作区内修改'].every(function (x) { return newUi.permissionOptions.indexOf(x) >= 0; }) && ['完全权限', '自动审查 EXP'].every(function (x) { return newUi.permissionOptions.indexOf(x) < 0; }), newUi.permissionOptions);

    const permission = JSON.parse(
      await evaluate(
        client,
        'fetch("/api/ai/permission").then(function(r){return r.text();}).then(function(t){return JSON.stringify(JSON.parse(t));})'
      )
    );
    check('经代理读取 AI 权限成功（无 403）', Boolean(permission && permission.mode), permission);


    // 经 aegis:// 协议代理（主进程注入令牌）读取 /api/status 原文证据。
    const status = JSON.parse(
      await evaluate(
        client,
        'fetch("/api/status").then(function(r){return r.text();}).then(function(t){' +
          'var d=JSON.parse(t);return JSON.stringify({' +
          'host:d.host,time:d.time,opsFound:d.opsFound,' +
          'procs:(d.metrics||{}).procs,' +
          'tasks:(d.tasks||[]).length,' +
          'tasksExists:(d.tasks||[]).filter(function(x){return x.exists;}).length,' +
          'events:(d.events||[]).length,' +
          'services:(d.services||[]).map(function(s){return {name:s.name,status:s.status};})' +
          '});})'
      )
    );
    check(
      '/api/status 经主进程代理返回真实运行数据（主机/时间/进程数/任务行）',
      status.host === os.hostname() &&
        /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(String(status.time)) &&
        Number(status.procs) > 0 &&
        Number(status.tasks) > 0,
      status
    );

    // 服务在线 + API 版本 2.x（覆盖层应已关闭）。
    const overlay = JSON.parse(
      await evaluate(
        client,
        'JSON.stringify({hidden:document.getElementById("service-overlay").hidden,' +
          'title:document.getElementById("svc-title").textContent,' +
          'message:document.getElementById("svc-message").textContent})'
      )
    );
    check('「控制台不可用」覆盖层已关闭且无错误文案', overlay.hidden === true, overlay);

    const service = JSON.parse(
      await evaluate(
        client,
        'JSON.stringify(window.__aegisServiceStatus || null)'
      ).catch(() => 'null') || 'null'
    );
    const apiOk = await evaluate(
      client,
      'window.aegis && window.aegis.checkService ? window.aegis.checkService().then(function(s){return JSON.stringify({ok:s.ok,reachable:s.reachable,versionOk:s.versionOk,httpStatus:s.httpStatus,server:s.serverHeader,tokenConfigured:s.tokenConfigured,tokenSource:s.tokenSource});}) : Promise.resolve(null)'
    );
    const serviceStatus = apiOk ? JSON.parse(apiOk) : null;
    check(
      '主进程健康检查：服务在线 + API 版本匹配 + 令牌来自机读文件',
      Boolean(
        serviceStatus &&
          serviceStatus.ok &&
          serviceStatus.reachable &&
          serviceStatus.versionOk &&
          serviceStatus.httpStatus === 200 &&
          serviceStatus.tokenConfigured &&
          serviceStatus.tokenSource === 'file'
      ),
      serviceStatus || service
    );
  } finally {
    client.close();
  }
}

appMain().catch((err) => {
  console.error('[e2e] 异常终止：' + ((err && err.stack) || err));
  failures += 1;
});

function appMain() {
  return run().then(() => {
    const total = results.length;
    const passed = total - failures;
    console.log('[e2e] 结果：' + passed + '/' + total + ' PASS，' + failures + ' FAIL');
    try {
      fs.mkdirSync(path.dirname(ARTIFACT), { recursive: true });
      fs.writeFileSync(
        ARTIFACT,
        JSON.stringify(
          {
            at: new Date().toISOString(),
            host: os.hostname(),
            port: PORT,
            total,
            passed,
            failures,
            results,
          },
          null,
          2
        ) + '\n',
        'utf8'
      );
      console.log('[e2e] 证据已写入 ' + ARTIFACT);
    } catch (err) {
      console.error('[e2e] 写证据失败：' + err.message);
    }
    process.exit(failures ? 1 : 0);
  });
}
