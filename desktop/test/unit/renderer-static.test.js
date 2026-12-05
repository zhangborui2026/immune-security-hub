'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const desktop = path.join(__dirname, '..', '..');
const html = fs.readFileSync(path.join(desktop, 'renderer', 'index.html'), 'utf8');
const js = fs.readFileSync(path.join(desktop, 'renderer', 'app.js'), 'utf8');
const preload = fs.readFileSync(path.join(desktop, 'src', 'preload.js'), 'utf8');

test('AI 面板包含权限选择、API Key 与四种模式', () => {
  for (const id of ['ai-permission', 'ai-key', 'ai-provider', 'ai-summary', 'btn-ai-analyze']) {
    assert.match(html, new RegExp('id="' + id + '"'), id);
  }
  assert.match(html, /仅可查看/);
  assert.match(html, /工作区内修改/);
  assert.match(html, /完全权限/);
  assert.match(html, /自动审查 EXP/);
});

test('杀毒面板包含抚/剿两个按钮，剿必须确认', () => {
  assert.match(html, /id="btn-av-pacify"/);
  assert.match(html, /id="btn-av-eradicate"/);
  assert.match(js, /批准剿/);
  assert.match(js, /if \(approved && !confirm/);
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
