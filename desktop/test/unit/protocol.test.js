'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');

const root = path.join(__dirname, '..', '..');
const { API_WHITELIST } = require(path.join(root, 'src', 'protocol.js'));
const security = require(path.join(root, 'src', 'security.js'));

test('GET 白名单包含新增的只读 AI/AV 接口', () => {
  for (const p of ['/api/ai/permission', '/api/ai/providers', '/api/av/status', '/api/response/pending']) {
    assert.ok(API_WHITELIST.GET.has(p), p);
    assert.ok(API_WHITELIST.HEAD.has(p), p);
  }
});

test('POST 白名单只放行预期的管理接口', () => {
  for (const p of ['/api/ai/permission', '/api/ai/key', '/api/ai/analyze', '/api/ai/manage', '/api/av/scan', '/api/report/pdf', '/api/threat/cluster', '/api/posture/audit', '/api/response/approve', '/api/response/deny']) {
    assert.ok(API_WHITELIST.POST.has(p), p);
  }
  assert.equal(API_WHITELIST.POST.has('/api/av/eradicate'), false);
  assert.equal(API_WHITELIST.POST.has('/api/status'), false);
});

test('未知路径/路径穿越不能通过白名单', () => {
  for (const p of ['/api/../windows', '/api/%2e%2e/secret', '/api/unknown', '/api/ai/permission/extra']) {
    assert.equal(API_WHITELIST.GET.has(p), false, p);
    assert.equal(API_WHITELIST.POST.has(p), false, p);
  }
});

test('CSP 禁止内联脚本、远程脚本与对象嵌入', () => {
  assert.match(security.CSP, /script-src 'self'/);
  assert.doesNotMatch(security.CSP, /unsafe-inline|unsafe-eval/);
  assert.match(security.CSP, /object-src 'none'/);
  assert.match(security.CSP, /frame-ancestors 'none'/);
});

test('自定义协议只接受 aegis://app', () => {
  assert.equal(security.isAppUrl('aegis://app/index.html'), true);
  assert.equal(security.isAppUrl('https://app/index.html'), false);
  assert.equal(security.isAppUrl('aegis://evil/index.html'), false);
  assert.equal(security.isAppUrl('file:///C:/Windows/win.ini'), false);
});
