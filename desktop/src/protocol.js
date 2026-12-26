'use strict';

/**
 * aegis://app 自定义协议：
 *   · 静态资源（index.html / app.js / styles.css / assets/*）从 desktop/renderer 读取；
 *   · /api/* 由主进程代理到本机控制台服务（web/console.py 或 AegisEngine），
 *     令牌在代理层注入，页面脚本只做同源 fetch。
 *
 * 这样页面与服务端 API 同源（aegis://app），不需要服务端加 CORS，也不需要改
 * web/console.py 的接口协议；渲染进程也完全接触不到令牌与 Node 能力。
 */

const fs = require('fs/promises');
const path = require('path');

const MIME = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8',
});

/** 只有这些 API 路径会被代理（白名单，阻止页面把代理当成任意 HTTP 通道）。 */
const API_WHITELIST = Object.freeze({
  GET: new Set([
    '/api/status',
    '/api/metrics',
    '/api/processes',
    '/api/alerts',
    '/api/tolerance',
    '/api/civ',
    '/api/logs',
    '/api/ai/permission',
    '/api/ai/providers',
    '/api/av/status',
    '/api/response/pending',
  ]),
  HEAD: new Set(['/api/status', '/api/metrics', '/api/processes', '/api/alerts', '/api/tolerance', '/api/civ', '/api/logs', '/api/ai/permission', '/api/ai/providers', '/api/av/status', '/api/response/pending']),
  POST: new Set(['/api/action', '/api/civ/pacify', '/api/ai/permission', '/api/ai/key', '/api/ai/analyze', '/api/ai/manage', '/api/av/scan', '/api/report/pdf', '/api/threat/cluster', '/api/posture/audit', '/api/response/approve', '/api/response/deny']),
});

const MAX_BODY_BYTES = 64 * 1024;

function jsonResponse(status, payload) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function baseSecurityHeaders(extra = {}) {
  return Object.assign(
    {
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Frame-Options': 'DENY',
    },
    extra
  );
}

function createProtocolHandler({ rendererDir, csp, client, onProxyError }) {
  const root = path.resolve(rendererDir);

  async function serveStatic(pathname) {
    let rel = pathname === '/' || pathname === '/index.html' ? 'index.html' : pathname.replace(/^\/+/, '');
    if (!rel || !/^[A-Za-z0-9._/-]+$/.test(rel) || rel.includes('..')) {
      return jsonResponse(404, { error: 'not found' });
    }
    const abs = path.resolve(root, rel);
    if (!abs.startsWith(root + path.sep)) {
      return jsonResponse(404, { error: 'not found' });
    }
    const ext = path.extname(abs).toLowerCase();
    if (!MIME[ext]) {
      return jsonResponse(404, { error: 'not found' });
    }
    let data;
    try {
      data = await fs.readFile(abs);
    } catch (err) {
      return jsonResponse(404, { error: 'not found' });
    }
    const headers = baseSecurityHeaders({
      'Content-Type': MIME[ext],
      'Content-Security-Policy': csp,
    });
    return new Response(data, { status: 200, headers });
  }

  async function proxy(request, pathname, search, method) {
    const allowed = API_WHITELIST[method];
    if (!allowed || !allowed.has(pathname)) {
      return jsonResponse(403, { error: 'api path not allowed: ' + pathname });
    }

    let bodyText = null;
    if (method === 'POST') {
      const declared = Number(request.headers.get('content-length') || 0);
      if (declared > MAX_BODY_BYTES) {
        return jsonResponse(413, { error: 'request body too large' });
      }
      const buffer = Buffer.from(await request.arrayBuffer());
      if (buffer.byteLength > MAX_BODY_BYTES) {
        return jsonResponse(413, { error: 'request body too large' });
      }
      bodyText = buffer.toString('utf8');
      // 代理层强制 JSON：S4 要求写操作 Content-Type: application/json。
      try {
        JSON.parse(bodyText || '{}');
      } catch (err) {
        return jsonResponse(400, { ok: false, error: '页面提交的不是合法 JSON' });
      }
    }

    const timeoutMs =
      pathname === '/api/action' ? 330000 : pathname === '/api/civ/pacify' ? 200000 : pathname === '/api/report/pdf' ? 300000 : pathname === '/api/av/scan' ? 330000 : pathname === '/api/ai/analyze' || pathname === '/api/ai/manage' ? 120000 : 30000;

    try {
      const result = await client.request(method, pathname + (search || ''), bodyText, { timeoutMs });
      return new Response(method === 'HEAD' ? null : result.text, {
        status: result.status,
        headers: baseSecurityHeaders({
          'Content-Type': result.contentType || 'application/json; charset=utf-8',
        }),
      });
    } catch (err) {
      if (typeof onProxyError === 'function') onProxyError(err);
      return jsonResponse(502, {
        ok: false,
        unreachable: true,
        error: {
          code: err.code || 'E_UNREACHABLE',
          message: err.message || '控制台服务不可达',
          hint: err.hint || '',
        },
      });
    }
  }

  return async function handle(request) {
    try {
      const url = new URL(request.url);
      if (url.host !== 'app') return jsonResponse(404, { error: 'not found' });
      const method = String(request.method || 'GET').toUpperCase();

      let pathname;
      try {
        pathname = decodeURIComponent(url.pathname);
      } catch (err) {
        return jsonResponse(400, { error: 'bad path' });
      }
      if (pathname.includes('\u0000') || pathname.includes('\\')) {
        return jsonResponse(400, { error: 'bad path' });
      }

      if (pathname === '/api' || pathname.startsWith('/api/')) {
        if (!API_WHITELIST[method]) return jsonResponse(405, { error: 'method not allowed' });
        return proxy(request, pathname, url.search, method);
      }

      if (method !== 'GET' && method !== 'HEAD') {
        return jsonResponse(405, { error: 'method not allowed' });
      }
      return serveStatic(pathname);
    } catch (err) {
      console.error('[aegis-desktop] protocol handler 异常：' + (err && err.stack));
      return jsonResponse(500, { error: 'internal error' });
    }
  };
}

module.exports = { MIME, API_WHITELIST, createProtocolHandler, jsonResponse, MAX_BODY_BYTES };
