'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const desktop = path.join(__dirname, '..', '..');
const html = fs.readFileSync(path.join(desktop, 'renderer', 'index.html'), 'utf8');
const js = fs.readFileSync(path.join(desktop, 'renderer', 'app.js'), 'utf8');
const preload = fs.readFileSync(path.join(desktop, 'src', 'preload.js'), 'utf8');

test('内置智能体面板包含权限选择、API Key 与两种开放模式', () => {
  for (const id of ['ai-permission', 'ai-key', 'ai-provider', 'ai-summary', 'btn-ai-analyze']) {
    assert.match(html, new RegExp('id="' + id + '"'), id);
  }
  assert.match(html, /内置智能体/);
  assert.doesNotMatch(html, /AI 分析/);
  assert.match(html, /仅可查看/);
  assert.match(html, /工作区内修改/);
  assert.doesNotMatch(html, /完全权限/);
  assert.doesNotMatch(html, /自动审查 EXP/);
});

test('威胁狩猎与资产加固渲染逻辑走本地接口且无自动处置', () => {
  assert.match(js, /async function threatCluster\(demo\)/);
  assert.match(js, /async function postureAudit\(demo\)/);
  assert.match(js, /var payload = \{ demo: Boolean\(demo\) \};/);
  assert.match(js, /payload\.events_path = eventsPath/);
  assert.match(js, /payload\.refs_path = refsPath/);
  assert.match(js, /payload\.date = date/);
  assert.match(js, /payload\.sshd_text = sshd/);
  assert.match(js, /payload\.authorized_keys_text = keys/);
  assert.match(js, /payload\.listeners_text = listeners/);
  assert.match(js, /apiPostJson\('\/api\/threat\/cluster', payload\)/);
  assert.match(js, /apiPostJson\('\/api\/posture\/audit', payload\)/);
  assert.match(js, /data\.report/);
  assert.doesNotMatch(js, /\/api\/threat\/block/);
  assert.doesNotMatch(js, /\/api\/threat\/ban/);
  assert.doesNotMatch(js, /sendAbuse|auto_send\s*=\s*true/);
  assert.match(html, /不联网、不封禁、不发信、不改系统/);
  assert.match(html, /<footer>Aegis-Immune <span id="foot-version">v2\.0\.3<\/span>/);
});

test('威胁狩猎与资产加固面板存在，离线只读，无自动封禁/发信', () => {
  for (const id of ['threat-events', 'threat-refs', 'threat-date', 'btn-threat-cluster',
    'btn-threat-demo', 'posture-sshd', 'posture-keys', 'posture-listeners',
    'btn-posture-audit', 'btn-posture-demo', 'threat-out', 'posture-out']) {
    assert.match(html, new RegExp('id="' + id + '"'), id);
  }
  assert.match(html, /威胁狩猎与资产加固/);
  assert.match(html, /不联网/);
  assert.match(js, /\/api\/threat\/cluster/);
  assert.match(js, /\/api\/posture\/audit/);
  assert.doesNotMatch(js, /\/api\/threat\/block/);
});

test('杀毒面板默认查杀，另提供仅检测按钮', () => {
  assert.match(html, /id="btn-av-kill"/);
  assert.match(html, /id="btn-av-detect"/);
  assert.match(html, /扫描并查杀/);
  assert.match(html, /仅检测（不删）/);
  assert.match(js, /确认扫描并查杀/);
});

test('攻击日报/月报导出控件存在且可选日期/月份', () => {
  assert.match(html, /id="report-date"/);
  assert.match(html, /id="report-month"/);
  assert.match(html, /id="btn-report-daily"/);
  assert.match(html, /id="btn-report-monthly"/);
  assert.match(js, /\/api\/report\/pdf/);
});

test('无 API Key 时给出中文提示，不暴露后端路径错误', () => {
  assert.match(js, /还没有配置 API Key/);
  assert.match(js, /权限读取失败，请稍后重试/);
  assert.doesNotMatch(js, /api path not allowed/);
});

test('preload 只暴露 3 个白名单方法，不暴露 ipcRenderer', () => {
  const methods = [...preload.matchAll(/^\s{2}(\w+):\s*\(/gm)].map((m) => m[1]);
  assert.deepEqual(methods.sort(), ['appInfo', 'checkService', 'onServiceStatus']);
  assert.doesNotMatch(preload, /exposeInMainWorld\([^)]*ipcRenderer/);
});

test('渲染进程没有 nodeIntegration 相关 require', () => {
  assert.doesNotMatch(js, /require\(['"]child_process['"]\)/);
  assert.doesNotMatch(js, /require\(['"]fs['"]\)/);
});
