'use strict';

/**
 * 控制台 HTTP 客户端（只在主进程运行）。
 *
 * 设计要点：
 *   · 令牌只存在于主进程内存，经 `X-Aegis-Token` 请求头发送；渲染进程不可见。
 *   · 令牌优先级：显式 `--token` / `AEGIS_CONSOLE_TOKEN` > 安装器下发的机读文件
 *     `%ProgramData%\Aegis-Immune\console.json`（S11）。两者都只在本进程内使用，
 *     绝不写进页面、URL 或日志。
 *   · 请求由主进程发起，不带浏览器 Origin/Sec-Fetch-* 头，因此服务端 S4 的同源
 *     校验放行（S4 规则：写操作若带 Origin，必须与控制台同源；无 Origin 的命令行
 *     客户端可凭 token 通过）。
 *   · 写操作固定 `Content-Type: application/json`（S4 要求）。
 *   · 不跟随重定向（redirect: 'error'），避免被本机其他服务劫持到别处。
 */

const fs = require('fs');
const path = require('path');
const { net } = require('electron');

const API_VERSION_RE = /^(AegisConsole)\/(\d+)\.(\d+)/i;

/** 默认令牌文件（安装器写入；ACL：Users 只读 + SYSTEM/Administrators 完全控制）。 */
function defaultTokenFile() {
  const programData = process.env.ProgramData || 'C:\\ProgramData';
  return path.join(programData, 'Aegis-Immune', 'console.json');
}

/** 默认只读令牌文件（ACL：Users 只读；只允许 GET/HEAD）。 */
function defaultReadTokenFile() {
  const programData = process.env.ProgramData || 'C:\\ProgramData';
  return path.join(programData, 'Aegis-Immune', 'console-read.json');
}

/** 令牌文件路径（允许用 AEGIS_CONSOLE_TOKEN_FILE 覆盖，便于演练/测试）。 */
function tokenFilePath() {
  return process.env.AEGIS_CONSOLE_TOKEN_FILE || defaultTokenFile();
}

function readTokenFilePath() {
  return process.env.AEGIS_CONSOLE_READ_TOKEN_FILE || defaultReadTokenFile();
}

/**
 * 从机读文件读取令牌；任何失败都返回空串（**不抛错、不打印内容**）。
 * @param {string} [file]
 * @returns {string}
 */
function readStoredToken(file) {
  try {
    const raw = fs.readFileSync(file || tokenFilePath(), 'utf8');
    const data = JSON.parse(raw);
    const token = data && typeof data.token === 'string' ? data.token.trim() : '';
    return token;
  } catch (err) {
    return '';
  }
}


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
      '请确认「Aegis-Immune 控制台」服务（AegisConsole）已启动：以管理员身份运行 `sc.exe start AegisConsole`，或在「服务」管理器中查看 AegisConsole。安装完成时该服务会自动启动；若安装被中断，请重新运行安装包。'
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
    this.explicitToken = String(token || '').trim();
    // 显式令牌优先；其次管理令牌（管理员启动可读）；最后只读令牌（普通用户）。
    this.token = this.explicitToken || readStoredToken(tokenFilePath()) || readStoredToken(readTokenFilePath());
    this.tokenSource = this.explicitToken ? 'explicit' : this.token ? 'file' : 'none';
    this.expectedApi = expectedApi;
    this.healthTimeoutMs = healthTimeoutMs;
  }

  /**
   * 解析令牌（懒加载）：如果桌面端启动时服务/令牌文件还没就绪，下一次请求再读一次。
   * @returns {string}
   */
  resolveToken() {
    if (!this.token) {
      const stored = readStoredToken(tokenFilePath()) || readStoredToken(readTokenFilePath());
      if (stored) {
        this.token = stored;
        this.tokenSource = 'file';
      }
    }
    return this.token;
  }

  buildHeaders(extra = {}) {
    const headers = Object.assign({ Accept: 'application/json' }, extra);
    const token = this.resolveToken();
    if (token) headers['X-Aegis-Token'] = token;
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
    const token = this.resolveToken();
    const base = {
      consoleUrl: this.consoleUrl,
      expectedApi: this.expectedApi,
      checkedAt: new Date().toISOString(),
      tokenConfigured: Boolean(token),
      tokenSource: this.tokenSource,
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
        const missing = !this.resolveToken();
        error = {
          code: missing ? 'E_TOKEN_MISSING' : 'E_UNAUTHORIZED',
          message: missing
            ? '控制台要求访问令牌，但本机未找到令牌文件（HTTP 401）'
            : '控制台访问令牌不匹配（HTTP 401）',
          hint: missing
            ? '安装器会把令牌写入 %ProgramData%\\Aegis-Immune\\console.json，桌面端启动时自动读取。请确认该文件存在且未被删除；开发模式仍可用 --token 或环境变量 AEGIS_CONSOLE_TOKEN 显式指定。令牌只在主进程使用，页面脚本拿不到。'
            : '令牌文件与控制台服务不一致（可能手工改过 console.json）。请重新运行安装包，或让服务与桌面端使用同一令牌；令牌只在主进程使用，页面脚本拿不到。',
        };
      } else {
        error = {
          code: 'E_HTTP_' + response.status,
          message: '控制台返回异常状态 HTTP ' + response.status,
          hint: '请查看 %ProgramData%\\Aegis-Immune\\logs\\console.log 与服务日志中的错误信息。',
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

module.exports = {
  ConsoleClient,
  ConsoleRequestError,
  parseApiVersion,
  describeNetworkError,
  readStoredToken,
  tokenFilePath,
  defaultTokenFile,
  readTokenFilePath,
  defaultReadTokenFile,
};
