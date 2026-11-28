'use strict';

/**
 * 安全基线常量与加固逻辑。
 *
 * CSP 要求（任务卡硬性基线）：
 *   · 禁止 unsafe-inline（不写内联 <script> / <style> / on* 属性）；
 *   · 禁止远程脚本（script-src 只有 'self'，即 aegis://app）；
 *   · 页面里所有攻击者可控字段必须走 textContent。
 */

const APP_SCHEME = 'aegis';
const APP_HOST = 'app';
const APP_ORIGIN = APP_SCHEME + '://' + APP_HOST;

/**
 * 文档响应头里的 CSP。`'self'` 在自定义标准协议下即 aegis://app，页面只允许加载
 * 自身静态资源，API 也走同源（/api/* 由主进程代理到 127.0.0.1:8808）。
 */
const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "media-src 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "worker-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ');

/** 在 app ready 之前调用（Electron 要求）。 */
function registerAppScheme(protocol) {
  protocol.registerSchemesAsPrivileged([
    {
      scheme: APP_SCHEME,
      privileges: {
        standard: true,
        secure: true,
        supportFetchAPI: true,
        corsEnabled: true,
        stream: true,
        bypassCSP: false,
        allowServiceWorkers: false,
      },
    },
  ]);
}

function isAppUrl(rawUrl) {
  try {
    const url = new URL(String(rawUrl));
    return url.protocol === APP_SCHEME + ':' && url.host === APP_HOST;
  } catch (err) {
    return false;
  }
}

/** 默认会话加固：拒绝一切权限请求、禁止下载与外部导航。 */
function hardenSession(session) {
  session.setPermissionRequestHandler((_webContents, _permission, callback) => {
    callback(false);
  });
  session.setPermissionCheckHandler(() => false);
  session.on('will-download', (event) => {
    event.preventDefault();
  });
}

/** 单个 webContents 加固：禁止开新窗口 / 外跳 / webview。 */
function hardenWebContents(webContents) {
  webContents.setWindowOpenHandler(() => ({ action: 'deny' }));

  const blockForeignNavigation = (event, url) => {
    if (!isAppUrl(url)) {
      event.preventDefault();
      console.warn('[aegis-desktop] 已拦截页面导航：' + String(url));
    }
  };
  webContents.on('will-navigate', blockForeignNavigation);
  webContents.on('will-redirect', blockForeignNavigation);
  webContents.on('will-attach-webview', (event) => {
    event.preventDefault();
  });
}

/** 渲染进程若崩溃，给出可读日志（而不是静默白屏）。 */
function watchRenderer(webContents, onGone) {
  webContents.on('render-process-gone', (_event, details) => {
    console.error('[aegis-desktop] 渲染进程退出：' + JSON.stringify(details));
    if (typeof onGone === 'function') onGone(details);
  });
  webContents.on('preload-error', (_event, preloadPath, error) => {
    console.error('[aegis-desktop] preload 加载失败：' + preloadPath + ' ' + (error && error.message));
  });
}

module.exports = {
  APP_SCHEME,
  APP_HOST,
  APP_ORIGIN,
  CSP,
  registerAppScheme,
  isAppUrl,
  hardenSession,
  hardenWebContents,
  watchRenderer,
};
