'use strict';

/**
 * Aegis-Immune 桌面壳 · 安全与行为自检（无需人工点鼠标）。
 *
 * 运行方式（仓库 desktop/ 目录）：
 *   npm run test:security
 * 前置：先启动控制台服务（真实数据来源）：
 *   C:\Tools\Miniconda3\python.exe ..\web\console.py --no-open --ops-root C:\Ops-wt\S5 --token <令牌>
 *   并给桌面端同样的令牌：set AEGIS_CONSOLE_TOKEN=<令牌>
 *
 * 断言内容：
 *   1. nodeIntegration=false / sandbox / contextIsolation 生效（require('child_process') 报错）；
 *   2. preload 只暴露白名单方法，不暴露 ipcRenderer；
 *   3. CSP 拦截内联脚本、内联事件属性、eval、非 self 脚本源；
 *   4. 伪造告警里的 <img onerror> 原样显示为文本、不弹窗；
 *   5. 启动时服务存活 + API 版本校验，版本不匹配给出明确提示；
 *   6. 界面读到控制台真实数据；
 *   7. 关窗不退出（托盘常驻），托盘「打开控制台」可恢复，托盘「退出」才真正结束。
 */

const fs = require('fs/promises');
const os = require('os');
const path = require('path');
const { app } = require('electron');

process.env.AEGIS_SELFTEST = '1';

const { start } = require('../src/bootstrap');
const security = require('../src/security');
const { statusDialog } = require('../src/tray');

const PAYLOAD = '<img src=x onerror=alert(1)>';

const results = [];
let failures = 0;

function check(name, condition, evidence) {
  const pass = Boolean(condition);
  if (!pass) failures += 1;
  results.push({ name, pass, evidence });
  console.log('[aegis-selftest] ' + (pass ? 'PASS' : 'FAIL') + '  ' + name + (evidence ? '  ::  ' + evidence : ''));
  return pass;
}

function note(message) {
  console.log('[aegis-selftest] NOTE  ' + message);
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function poll(fn, timeoutMs, intervalMs) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (err) {
      lastError = err;
    }
    await delay(intervalMs || 250);
  }
  if (lastError) note('轮询超时，最后一次错误：' + lastError.message);
  return null;
}

function js(win, code) {
  return win.webContents.executeJavaScript(String(code), true);
}

function escapeForLog(value) {
  return String(value)
    .replace(/\r?\n/g, '\\n')
    .slice(0, 400);
}

async function run() {
  const started = await start({ showWindow: false, trayEnabled: true });
  const win = started.window;
  const trayCtl = started.getTray();

  await poll(async () => (await js(win, 'document.readyState')) === 'complete', 20000, 200);
  await poll(async () => js(win, 'typeof window.__aegisTest === "object"'), 30000, 200);

  // ---------- 1. 页面来源 ----------
  const pageUrl = await js(win, 'location.href');
  check('页面从 aegis://app 加载（本地静态资源，非远程站点）', String(pageUrl).startsWith('aegis://app/'), pageUrl);

  // ---------- 2. nodeIntegration / sandbox / preload 白名单 ----------
  const requireType = await js(win, 'typeof require');
  check('nodeIntegration=false：页面内 typeof require', requireType === 'undefined', 'typeof require = ' + requireType);

  const requireProbe = await js(
    win,
    "(function(){try{require('child_process');return 'NO_ERROR';}catch(e){return e.name+': '+e.message;}})()"
  );
  check("DevTools 等价断言：require('child_process') 必须报错", /ReferenceError/.test(String(requireProbe)), requireProbe);

  const processType = await js(win, 'typeof process');
  check('Node 全局未泄露（typeof process）', processType === 'undefined', 'typeof process = ' + processType);

  const globalsType = await js(win, 'typeof module + "," + typeof global');
  check('Node 全局未泄露（typeof module / global）', globalsType === 'undefined,undefined', globalsType);

  const ipcType = await js(win, 'typeof window.ipcRenderer');
  check('preload 未暴露 ipcRenderer 本体', ipcType === 'undefined', 'typeof window.ipcRenderer = ' + ipcType);

  const bridgeKeys = await js(win, 'Object.keys(window.aegis).sort().join(",")');
  check('preload 只暴露 3 个白名单方法', bridgeKeys === 'appInfo,checkService,onServiceStatus', bridgeKeys);

  const frozenBridge = await js(
    win,
    "(function(){try{window.aegis={hacked:true};}catch(e){}return typeof (window.aegis&&window.aegis.appInfo);})()"
  );
  check('contextIsolation：window.aegis 为只读桥，页面无法替换', frozenBridge === 'function', '替换后 typeof appInfo = ' + frozenBridge);

  let prefs = null;
  try {
    prefs = win.webContents.getLastWebPreferences();
  } catch (err) {
    prefs = null;
  }
  check(
    'BrowserWindow 安全基线：nodeIntegration=false / contextIsolation=true / sandbox=true',
    Boolean(prefs && prefs.nodeIntegration === false && prefs.contextIsolation === true && prefs.sandbox === true),
    prefs
      ? 'nodeIntegration=' + prefs.nodeIntegration + ', contextIsolation=' + prefs.contextIsolation + ', sandbox=' + prefs.sandbox
      : '（getLastWebPreferences 不可用）'
  );
  note(
    'getLastWebPreferences: ' +
      JSON.stringify({
        nodeIntegration: prefs && prefs.nodeIntegration,
        contextIsolation: prefs && prefs.contextIsolation,
        sandbox: prefs && prefs.sandbox,
      })
  );

  // ---------- 3. CSP ----------
  const metaCsp = await js(win, 'document.querySelector(\'meta[http-equiv="Content-Security-Policy"]\').content');
  const scriptSrc = String(metaCsp).split('script-src')[1].split(';')[0];
  check(
    "CSP 存在且 script-src 仅 'self'（无 unsafe-inline / unsafe-eval / 远程源）",
    /script-src 'self'/.test(metaCsp) && !/unsafe-(inline|eval)/.test(metaCsp) && !/(https?:|data:)/.test(scriptSrc),
    metaCsp
  );
  check(
    'security.js 的响应头 CSP 与页面策略一致（均禁 unsafe-inline/eval）',
    !/unsafe-(inline|eval)/.test(security.CSP) && /script-src 'self'/.test(security.CSP),
    security.CSP
  );

  const inlineMarkup = await js(
    win,
    '(function(){return JSON.stringify({inlineOn:document.querySelectorAll("[onclick],[onerror],[onload],[onmouseover]").length,inlineScripts:Array.prototype.filter.call(document.scripts,function(s){return !s.src;}).length});})()'
  );
  const markupStats = JSON.parse(inlineMarkup);
  check('页面自身不含内联 on* 属性与内联 <script>', markupStats.inlineOn === 0 && markupStats.inlineScripts === 0, inlineMarkup);

  const inlineBlocked = await js(
    win,
    'new Promise(function(resolve){window.__inlineRan=false;var s=document.createElement("script");s.textContent="window.__inlineRan=true";document.head.appendChild(s);setTimeout(function(){resolve(window.__inlineRan===true?"RAN":"BLOCKED");},300);})'
  );
  check('CSP 拦截内联 <script>（不执行）', inlineBlocked === 'BLOCKED', 'inline script => ' + inlineBlocked);

  const handlerBlocked = await js(
    win,
    'new Promise(function(resolve){window.__handlerRan=false;var b=document.createElement("button");b.setAttribute("onclick","window.__handlerRan=true");document.body.appendChild(b);b.click();setTimeout(function(){b.remove();resolve(window.__handlerRan===true?"RAN":"BLOCKED");},300);})'
  );
  check('CSP 拦截内联事件属性 on*（不执行）', handlerBlocked === 'BLOCKED', 'onclick attribute => ' + handlerBlocked);

  const evalProbe = await js(
    win,
    "(function(){try{eval('1+1');return 'ALLOWED';}catch(e){return 'BLOCKED: '+e.name;}})()"
  );
  check('CSP 拦截 eval（无 unsafe-eval）', /^BLOCKED/.test(String(evalProbe)), evalProbe);

  const externalScript = await js(
    win,
    'new Promise(function(resolve){window.__externalRan=false;var s=document.createElement("script");s.src="data:text/javascript,window.__externalRan=true";s.onload=function(){resolve(window.__externalRan?"EXECUTED":"LOADED_NO_EXEC");};s.onerror=function(){resolve(window.__externalRan?"EXECUTED":"BLOCKED");};document.head.appendChild(s);setTimeout(function(){resolve(window.__externalRan?"EXECUTED":"BLOCKED");},1200);})'
  );
  check('CSP 拦截非 self 脚本源（data:/远程）', externalScript === 'BLOCKED', 'data: script => ' + externalScript);

  // ---------- 4. 服务存活 + API 版本校验 ----------
  const serviceState = await poll(
    async () => {
      const parsed = JSON.parse((await js(win, 'JSON.stringify(window.__aegisTest.getState().service)')) || 'null');
      return parsed && parsed.ok ? parsed : null;
    },
    30000,
    300
  );
  check(
    '启动时服务存活 + API 版本校验通过',
    Boolean(serviceState && serviceState.ok && serviceState.reachable && serviceState.versionOk),
    serviceState
      ? 'Server=' + serviceState.serverHeader + ', HTTP=' + serviceState.httpStatus + ', 期望=' + serviceState.expectedApi.display
      : '无状态'
  );

  const mismatch = JSON.parse(
    await js(
      win,
      'new Promise(function(resolve){window.__aegisTest.applyServiceStatus({ok:false,reachable:true,versionOk:false,consoleUrl:"http://127.0.0.1:8808",httpStatus:200,serverHeader:"AegisConsole/9.9 Other",apiVersion:{name:"AegisConsole",major:9,minor:9,raw:"AegisConsole/9.9"},expectedApi:{server:"AegisConsole",major:2,display:"AegisConsole/2.x"},checkedAt:"2026-11-28T00:00:00.000Z",error:{code:"E_API_VERSION",message:"API 版本不兼容：期望 AegisConsole/2.x，实际 AegisConsole/9.9",hint:"镜像版本必须与桌面端一致"}});setTimeout(function(){var o=document.getElementById("service-overlay");resolve(JSON.stringify({visible:!o.hidden,title:document.getElementById("svc-title").textContent,message:document.getElementById("svc-message").textContent,expected:document.getElementById("svc-expected").textContent,actualShown:document.getElementById("svc-message").textContent.indexOf("AegisConsole/9.9")!==-1}));},300);})'
    )
  );
  check(
    'API 版本不匹配时给出明确提示（不白屏）',
    mismatch.visible === true &&
      mismatch.title.indexOf('API 版本不兼容') !== -1 &&
      mismatch.expected.indexOf('AegisConsole/2.x') !== -1 &&
      mismatch.actualShown === true,
    'overlay=' + mismatch.visible + ', title=' + mismatch.title + ', expected=' + mismatch.expected
  );

  const offline = JSON.parse(
    await js(
      win,
      'new Promise(function(resolve){window.__aegisTest.applyServiceStatus({ok:false,reachable:false,versionOk:false,consoleUrl:"http://127.0.0.1:8808",httpStatus:0,serverHeader:"",apiVersion:null,expectedApi:{server:"AegisConsole",major:2,display:"AegisConsole/2.x"},checkedAt:"2026-11-28T00:00:00.000Z",error:{code:"E_CONNECTION_REFUSED",message:"无法连接控制台服务：连接被拒绝",hint:"请先启动控制台服务：python web/console.py --no-open 或启动 AegisEngine 服务。"}});setTimeout(function(){var o=document.getElementById("service-overlay");resolve(JSON.stringify({visible:!o.hidden,title:document.getElementById("svc-title").textContent,message:document.getElementById("svc-message").textContent,hint:document.getElementById("svc-hint").textContent,statusLine:document.getElementById("svc-indicator").textContent}));},300);})'
    )
  );
  check(
    '服务不可达时给出明确原因与下一步（不白屏）',
    offline.visible === true &&
      offline.title.indexOf('控制台服务不可用') !== -1 &&
      offline.message.indexOf('连接被拒绝') !== -1 &&
      offline.hint.indexOf('console.py') !== -1,
    'overlay=' + offline.visible + ', title=' + offline.title + ', indicator=' + offline.statusLine
  );

  const restored = JSON.parse(
    await js(
      win,
      'window.aegis.checkService().then(function(s){window.__aegisTest.applyServiceStatus(s);return JSON.stringify({ok:s.ok,hidden:document.getElementById("service-overlay").hidden});})'
    )
  );
  check('服务恢复后覆盖层自动关闭', restored.ok === true && restored.hidden === true, JSON.stringify(restored));

  // 托盘「服务状态」对话框文案（只构造对话数据，不弹窗，避免无人值守环境阻塞）
  const realService = JSON.parse(await js(win, 'JSON.stringify(window.__aegisTest.getState().service)'));
  const dialogData = statusDialog(realService, { appVersion: started.config.appVersion, consoleUrl: started.config.consoleUrl });
  check(
    '托盘「服务状态」对话框包含服务版本与 API 校验结论',
    dialogData.type === 'info' &&
      /在线/.test(dialogData.message) &&
      /AegisConsole\/2\.0/.test(dialogData.detail) &&
      /API 版本校验：通过/.test(dialogData.detail),
    escapeForLog(dialogData.message + ' | ' + dialogData.detail)
  );

  // ---------- 5. 界面读到真实数据 ----------
  const hostText = await poll(
    () => js(win, 'document.getElementById("h-host").textContent').then((t) => (t && t !== '-' ? t : null)),
    45000,
    500
  );
  check('界面读到控制台真实主机名', hostText === os.hostname(), '页面主机=' + hostText + '，本机=' + os.hostname());

  const statusJson = JSON.parse(
    await js(
      win,
      'fetch("/api/status").then(function(r){return r.json();}).then(function(d){return JSON.stringify({host:d.host,time:d.time,opsFound:d.opsFound,procs:d.metrics?d.metrics.procs:null,tasks:(d.tasks||[]).length,daemons:(d.daemons||[]).length,events:(d.events||[]).length,categories:d.immune?d.immune.categories:null});})'
    )
  );
  check(
    '/api/status 返回真实运行数据（主机/时间/进程数/8 项任务）',
    statusJson.host === os.hostname() &&
      /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(String(statusJson.time)) &&
      statusJson.procs > 0 &&
      statusJson.tasks === 8,
    JSON.stringify(statusJson)
  );

  const metricsProcs = Number(await js(win, 'document.getElementById("m-procs").textContent').catch(() => ''));
  check('指标卡显示真实进程数（>0）', metricsProcs > 0, '进程数卡片 = ' + metricsProcs);

  const taskRows = Number(await js(win, 'document.querySelectorAll("#t-task tr").length'));
  check('计划任务表格渲染 8 行', taskRows === 8, '#t-task rows = ' + taskRows);

  const procRows = Number(await js(win, 'document.querySelectorAll("#t-procs tr").length'));
  check('进程表格渲染真实进程列表', procRows > 0, '#t-procs rows = ' + procRows);

  const newUi = JSON.parse(
    await js(
      win,
      'JSON.stringify({' +
        'permission:!!document.getElementById("ai-permission"),' +
        'key:!!document.getElementById("ai-key"),' +
        'avKill:!!document.getElementById("btn-av-kill"),' +
        'avDetect:!!document.getElementById("btn-av-detect"),' +
        'reportDaily:!!document.getElementById("btn-report-daily"),' +
        'reportMonthly:!!document.getElementById("btn-report-monthly"),' +
        'options:Array.prototype.map.call(document.querySelectorAll("#ai-permission option"),function(o){return o.textContent;})' +
        '})'
    )
  );
  check('桌面端 AI/AV/报告面板完整', Boolean(newUi.permission && newUi.key && newUi.avKill && newUi.avDetect && newUi.reportDaily && newUi.reportMonthly), newUi);
  check('智能体权限仅开放两种模式（完全/自动审查暂下线）', ['仅可查看', '工作区内修改'].every(function (x) { return newUi.options.indexOf(x) >= 0; }) && ['完全权限', '自动审查 EXP'].every(function (x) { return newUi.options.indexOf(x) < 0; }), newUi.options);

  const permApi = JSON.parse(
    await js(
      win,
      'fetch("/api/ai/permission").then(function(r){return r.text();}).then(function(t){return JSON.stringify(JSON.parse(t));})'
    )
  );
  check('经 Electron 代理读取 AI 权限无 403', Boolean(permApi && permApi.mode), permApi);


  // ---------- 6. XSS：攻击者可控告警字段 ----------
  const xssJson = JSON.parse(
    await js(
      win,
      '(function(){' +
        'var payload=' + JSON.stringify(PAYLOAD) + ';' +
        'window.__alertCalls=0;window.__xssPwned=false;var orig=window.alert;window.alert=function(){window.__alertCalls+=1;};' +
        'window.__aegisTest.renderAlerts({items:[{ts:"2026-11-28T12:00:00",level:"high",rule:"R2",ruleName:payload,technique:"T1059",detail:"CommandLine: "+payload}],hint:""});' +
        // 同步快照：即使页面定时刷新在本轮之后重绘表格，也记录下注入时刻的 DOM 事实。
        'var t=document.getElementById("t-alerts");var out={imgs:t.querySelectorAll("img").length,' +
        'scripts:t.querySelectorAll("script").length,literal:t.textContent.indexOf(payload)!==-1,' +
        'detailCell:t.querySelector("tr td:nth-child(5)").textContent};' +
        'return new Promise(function(resolve){setTimeout(function(){' +
        'out.alertCalls=window.__alertCalls;out.pwned=window.__xssPwned;window.alert=orig;' +
        'resolve(JSON.stringify(out));},400);});' +
        '})()'
    )
  );
  check(
    '伪造告警中的 <img onerror> 不生成元素、原样显示为文本、不弹窗',
    xssJson.imgs === 0 &&
      xssJson.scripts === 0 &&
      xssJson.literal === true &&
      xssJson.alertCalls === 0 &&
      xssJson.pwned === false,
    JSON.stringify(xssJson)
  );

  const eventsJson = JSON.parse(
    await js(
      win,
      '(function(){' +
        'var payload=' + JSON.stringify(PAYLOAD) + ';' +
        'window.__aegisTest.renderStatus({host:"H",time:"2026-11-28 12:00:00",opsFound:true,daemons:[],tasks:[],services:[],immune:{},events:[{source:payload,text:"CommandLine: "+payload}]});' +
        'var t=document.getElementById("t-events");' +
        'return JSON.stringify({imgs:t.querySelectorAll("img").length,literal:t.textContent.indexOf(payload)!==-1});' +
        '})()'
    )
  );
  check('事件流中的攻击者可控文本同样只按文本渲染', eventsJson.imgs === 0 && eventsJson.literal === true, JSON.stringify(eventsJson));

  // ---------- 7. 令牌不进入渲染进程 ----------
  const token = String(process.env.AEGIS_CONSOLE_TOKEN || '').trim();
  if (token) {
    const html = await js(win, 'document.documentElement.outerHTML');
    check('控制台令牌未泄露到页面 DOM', String(html).indexOf(token) === -1, '页面 HTML 长度 = ' + String(html).length);
  } else {
    note('未设置 AEGIS_CONSOLE_TOKEN，跳过令牌泄露断言（写操作将按 S4 返回 401）');
  }

  // ---------- 8. 写操作经主进程代理（令牌 + JSON，无副作用） ----------
  const postProbe = JSON.parse(
    await js(
      win,
      'fetch("/api/action",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"__selftest_probe"})}).then(function(r){return r.text().then(function(t){return JSON.stringify({status:r.status,body:t.slice(0,300)});});})'
    )
  );
  let probeBody = {};
  try {
    probeBody = JSON.parse(postProbe.body);
  } catch (err) {
    probeBody = { raw: postProbe.body };
  }
  if (token) {
    check(
      '写操作经主进程注入令牌后被服务端接受（未知动作返回业务 400，未执行任何系统动作）',
      postProbe.status === 200 && probeBody.ok === false && probeBody.code === 400 && /未知动作/.test(String(probeBody.output)),
      'HTTP ' + postProbe.status + ' ' + escapeForLog(JSON.stringify(probeBody))
    );
  } else {
    check(
      '写操作经鉴权边界（无令牌 401，或代理注入令牌后到达业务拒绝）',
      postProbe.status === 401 || (postProbe.status === 200 && probeBody.ok === false && probeBody.code === 400 && /未知动作/.test(String(probeBody.output))),
      'HTTP ' + postProbe.status + ' ' + escapeForLog(JSON.stringify(probeBody))
    );
  }

  // ---------- 9. 截图证据（先恢复真实数据再截图） ----------
  await js(win, 'window.__aegisTest.refresh()');
  await poll(
    () => js(win, 'document.getElementById("h-host").textContent').then((t) => (t === os.hostname() ? true : null)),
    45000,
    500
  );
  const artifactDir = path.join(__dirname, 'artifacts');
  await fs.mkdir(artifactDir, { recursive: true });
  let png = Buffer.alloc(0);
  try {
    // 隐藏窗口的合成帧可能停留在启动早期，截图前先显示并等两帧，确保截到真实数据。
    win.showInactive();
    await delay(1200);
    await js(win, 'new Promise(function(r){requestAnimationFrame(function(){requestAnimationFrame(function(){r(true);});});})');
    const image = await win.capturePage();
    png = image.toPNG();
    await fs.writeFile(path.join(artifactDir, 'console-real-data.png'), png);
  } catch (err) {
    note('截图失败（不影响安全断言）：' + err.message);
  }
  note('截图：' + path.join(artifactDir, 'console-real-data.png') + '（' + png.length + ' bytes）');

  // ---------- 10. 托盘常驻 / 关窗不退出 ----------
  check(
    '托盘已创建（Tray 实例存在）',
    Boolean(trayCtl && trayCtl.tray && !trayCtl.tray.isDestroyed()),
    trayCtl ? 'tray destroyed=' + trayCtl.tray.isDestroyed() : '无托盘'
  );
  const menu = trayCtl ? trayCtl.getMenu() : null;
  const labels = menu ? menu.items.map((item) => item.label).filter(Boolean) : [];
  check(
    '托盘菜单含「打开控制台 / 服务状态 / 退出」',
    labels.indexOf('打开控制台') !== -1 &&
      labels.some((l) => l.indexOf('服务状态') === 0) &&
      labels.indexOf('退出') !== -1,
    labels.join(' | ')
  );

  win.close();
  await delay(700);
  check(
    '关窗后窗口只隐藏、进程仍在（托盘常驻）',
    !win.isDestroyed() && !win.isVisible(),
    'destroyed=' + win.isDestroyed() + ', visible=' + win.isVisible()
  );
  check(
    '关窗后托盘仍存在',
    Boolean(trayCtl && !trayCtl.tray.isDestroyed()),
    'tray destroyed=' + (trayCtl ? trayCtl.tray.isDestroyed() : 'n/a')
  );

  const openItem = menu ? menu.getMenuItemById('aegis-open') : null;
  if (openItem && typeof openItem.click === 'function') openItem.click();
  await delay(500);
  check('托盘「打开控制台」可恢复窗口', win.isVisible() === true, 'visible=' + win.isVisible());

  // ---------- 汇总 ----------
  const total = results.length;
  const passed = total - failures;
  console.log('[aegis-selftest] 结果：' + passed + '/' + total + ' PASS，' + failures + ' FAIL');

  // 托盘「退出」必须是真正结束进程的唯一入口。
  const quitItem = menu ? menu.getMenuItemById('aegis-quit') : null;
  if (!quitItem) {
    console.log('[aegis-selftest] FAIL  托盘菜单缺少「退出」项，无法验证退出行为');
    app.exit(1);
    return;
  }
  app.once('will-quit', () => {
    console.log('[aegis-selftest] PASS  托盘「退出」触发 app.quit() 且进程结束');
    app.exit(failures ? 1 : 0);
  });
  console.log('[aegis-selftest] 点击托盘「退出」…');
  quitItem.click();
  setTimeout(() => {
    console.log('[aegis-selftest] FAIL  托盘「退出」5 秒内未结束进程');
    app.exit(1);
  }, 5000);
}

app.disableHardwareAcceleration();

app.whenReady().then(() =>
  run().catch((err) => {
    console.error('[aegis-selftest] 异常终止：' + ((err && err.stack) || err));
    app.exit(1);
  })
);
