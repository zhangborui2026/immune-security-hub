'use strict';

/**
 * 桌面壳配置。
 *
 * 只允许连接本机回环地址上的 Aegis 控制台服务（默认 http://127.0.0.1:8808，
 * 即 web/console.py 的默认监听地址）。令牌经环境变量或命令行传入，只保存在主进程，
 * 渲染进程永远拿不到。
 */

const DEFAULT_CONSOLE_URL = 'http://127.0.0.1:8808';
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

/** 期望的控制台 API 版本：服务端 Server 头形如 `AegisConsole/2.0 Python/3.x`。 */
const EXPECTED_API = Object.freeze({
  server: 'AegisConsole',
  major: 2,
  display: 'AegisConsole/2.x',
});

function parseArgv(argv) {
  const out = {};
  const list = Array.isArray(argv) ? argv.map(String) : [];
  for (let i = 0; i < list.length; i += 1) {
    const arg = list[i];
    if (arg === '--console-url' && i + 1 < list.length) {
      out.consoleUrl = list[i + 1];
      i += 1;
    } else if (arg.startsWith('--console-url=')) {
      out.consoleUrl = arg.slice('--console-url='.length);
    } else if (arg === '--token' && i + 1 < list.length) {
      out.token = list[i + 1];
      i += 1;
    } else if (arg.startsWith('--token=')) {
      out.token = arg.slice('--token='.length);
    } else if (arg === '--no-tray') {
      out.enableTray = false;
    } else if (arg === '--selftest') {
      out.selftest = true;
    }
  }
  return out;
}

function normalizeConsoleUrl(raw) {
  let url;
  try {
    url = new URL(String(raw || DEFAULT_CONSOLE_URL));
  } catch (err) {
    throw new Error('控制台地址不是合法 URL：' + String(raw));
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('控制台地址只支持 http/https：' + String(raw));
  }
  const host = url.hostname.toLowerCase();
  if (!LOOPBACK_HOSTS.has(host)) {
    throw new Error('控制台地址必须是本机回环地址（127.0.0.1 / localhost / ::1）：' + String(raw));
  }
  if (!url.port) url.port = '8808';
  url.pathname = '/';
  url.search = '';
  url.hash = '';
  return url.origin;
}

function loadConfig({ argv = process.argv.slice(1), env = process.env } = {}) {
  const fromArgv = parseArgv(argv);
  const rawUrl = fromArgv.consoleUrl || env.AEGIS_CONSOLE_URL || DEFAULT_CONSOLE_URL;
  const token = String(fromArgv.token || env.AEGIS_CONSOLE_TOKEN || '').trim();
  const selftest = Boolean(fromArgv.selftest) || env.AEGIS_SELFTEST === '1';
  const enableTray = fromArgv.enableTray !== false && env.AEGIS_NO_TRAY !== '1';

  return {
    consoleUrl: normalizeConsoleUrl(rawUrl),
    token,
    expectedApi: EXPECTED_API,
    selftest,
    enableTray,
    healthTimeoutMs: Math.max(1000, Number(env.AEGIS_HEALTH_TIMEOUT_MS) || 5000),
    appVersion: require('../package.json').version,
  };
}

module.exports = {
  DEFAULT_CONSOLE_URL,
  EXPECTED_API,
  loadConfig,
  normalizeConsoleUrl,
  parseArgv,
};
