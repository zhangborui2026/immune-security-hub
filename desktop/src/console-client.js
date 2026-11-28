'use strict';

/**
 * 控制台 HTTP 客户端（只在主进程运行）。
 *
 * 设计要点：
 *   · 令牌只存在于主进程内存，经 `X-Aegis-Token` 请求头发送；渲染进程不可见。
 *   · 请求由主进程发起，不带浏览器 Origin/Sec-Fetch-* 头，因此服务端 S4 的同源
 *     校验放行（S4 规则：写操作若带 Origin，必须与控制台同源；无 Origin 的命令行
 *     客户端可凭 token 通过）。
 *   · 写操作固定 `Content-Type: application/json`（S4 要求）。
 *   · 不跟随重定向（redirect: 'error'），避免被本机其他服务劫持到别处。
 */

const { net } = require('electron');

const API_VERSION_RE = /^(AegisConsole)\/(\d+)\.(\d+)/i;

class ConsoleRequestError extends Error {
  constructor(code, message, hint) {
    super(message);
    this.name = 'ConsoleRequestError';
    this.code = code;
    this.hint = hint || '';
  }
}

function describeNetworkError(err) {
  const raw = String((err && err.message) || err || '');
  if (err && err.name === 'AbortError') {
    return new ConsoleRequestError(
      'E_TIMEOUT',
      '控制台服务无响应（请求超时）',
      '服务可能正在执行耗时操作，或进程已卡住。请稍后重试，或在终端查看控制台输出。'
    );
  }
  if (/ERR_CONNECTION_REFUSED|ECONNREFUSED/i.test(raw)) {
    return new ConsoleRequestError(
      'E_CONNECTION_REFUSED',
      '无法连接控制台服务：连接被拒绝',
      '请先启动控制台服务：在仓库根目录执行 `C:\\Tools\\Miniconda3\\python.exe web\\console.py --no-open`，或启动 AegisEngine 服务。'
    );
  }
  if (/ERR_NAME_NOT_RESOLVED|ENOTFOUND/i.test(raw)) {
    return new ConsoleRequestError(
      'E_DNS',
      '无法解析控制台地址',
      '请检查 --console-url 是否为本机地址（默认 http://127.0.0.1:8808）。'
    );
  }
  if (/ERR_CONNECTION_RESET|ECONNRESET|ERR_EMPTY_RESPONSE/i.test(raw)) {
    return new ConsoleRequestError(
      'E_RESET',
      '控制台服务连接被重置',
      '服务可能刚刚退出或重启，请重新检测。'
    );
  }
  return new ConsoleRequestError('E_UNREACHABLE', '控制台服务不可达：' + raw, '请确认服务已启动并监听 127.0.0.1:8808。');
}

function parseApiVersion(serverHeader) {
  const value = String(serverHeader || '').trim();
  const match = API_VERSION_RE.exec(value);
  if (!match) return null;
  return {
    name: match[1],
    major: Number(match[2]),
    minor: Number(match[3]),
    raw: value,
  };
}

class ConsoleClient {
  constructor({ consoleUrl, token, expectedApi, healthTimeoutMs = 5000 }) {
    this.consoleUrl = consoleUrl;
    this.token = token || '';
    this.expectedApi = expectedApi;
    this.healthTimeoutMs = healthTimeoutMs;
  }

  buildHeaders(extra = {}) {
    const headers = Object.assign({ Accept: 'application/json' }, extra);
    if (this.token) headers['X-Aegis-Token'] = this.token;
    return headers;
  }

  /**
   * @param {'GET'|'POST'} method
   * @param {string} pathAndQuery 以 / 开头的路径（可含查询串）
   * @param {string|null} bodyText POST 的 JSON 文本
   * @returns {Promise<{status:number, text:string, server:string, contentType:string}>}
   */
  async request(method, pathAndQuery, bodyText = null, { timeoutMs = 30000 } = {}) {
    const url = this.consoleUrl + pathAndQuery;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.max(500, Number(timeoutMs) || 30000));
    const init = {
      method,
      headers: this.buildHeaders(method === 'POST' ? { 'Content-Type': 'application/json' } : {}),
      redirect: 'error',
      cache: 'no-store',
      signal: controller.signal,
    };
    if (method === 'POST') init.body = bodyText == null ? '{}' : String(bodyText);

    try {
      const response = await net.fetch(url, init);
      const text = await response.text();
      return {
        status: response.status,
        text,
        server: response.headers.get('server') || '',
        contentType: response.headers.get('content-type') || '',
      };
    } catch (err) {
      throw describeNetworkError(err);
    } finally {
      clearTimeout(timer);
    }
  }

  /** 服务存活 + API 版本校验（启动时与托盘「重新检测」共用）。 */
  async check() {
    const startedAt = Date.now();
    const base = {
      consoleUrl: this.consoleUrl,
      expectedApi: this.expectedApi,
      checkedAt: new Date().toISOString(),
      tokenConfigured: Boolean(this.token),
    };

    let response;
    try {
      response = await this.request('GET', '/api/metrics', null, { timeoutMs: this.healthTimeoutMs });
    } catch (err) {
      return Object.assign(base, {
        ok: false,
        reachable: false,
        versionOk: false,
        httpStatus: 0,
        serverHeader: '',
        apiVersion: null,
        elapsedMs: Date.now() - startedAt,
        error: { code: err.code || 'E_UNREACHABLE', message: err.message, hint: err.hint || '' },
      });
    }

    const apiVersion = parseApiVersion(response.server);
    const expected = this.expectedApi;
    const versionOk = Boolean(
      apiVersion && apiVersion.name.toLowerCase() === expected.server.toLowerCase() && apiVersion.major === expected.major
    );
    const httpOk = response.status >= 200 && response.status < 300;

    let error = null;
    if (!httpOk) {
      if (response.status === 401) {
        error = {
          code: 'E_UNAUTHORIZED',
          message: '控制台要求访问令牌（HTTP 401）',
          hint: '控制台以 --token 启动时必须给桌面端同样的令牌：`npm start -- --token <令牌>` 或设置环境变量 AEGIS_CONSOLE_TOKEN。令牌只在主进程使用，页面脚本拿不到。',
        };
      } else {
        error = {
          code: 'E_HTTP_' + response.status,
          message: '控制台返回异常状态 HTTP ' + response.status,
          hint: '请查看控制台输出或 web/console.log 中的错误信息。',
        };
      }
    } else if (!versionOk) {
      error = {
        code: 'E_API_VERSION',
        message:
          'API 版本不兼容：期望 ' +
          expected.display +
          '，实际 ' +
          (apiVersion ? apiVersion.raw : response.server || '（缺少 Server 头）'),
        hint:
          '桌面壳与 web/console.py 的接口版本必须匹配。请升级桌面端或控制台到同一版本；如果控制台不是 Aegis-Immune 控制台，请改 --console-url。',
      };
    }

    return Object.assign(base, {
      ok: httpOk && versionOk,
      reachable: true,
      versionOk,
      httpStatus: response.status,
      serverHeader: response.server,
      apiVersion,
      elapsedMs: Date.now() - startedAt,
      error,
    });
  }
}

module.exports = { ConsoleClient, ConsoleRequestError, parseApiVersion, describeNetworkError };
