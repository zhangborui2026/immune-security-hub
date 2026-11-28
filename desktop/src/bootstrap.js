'use strict';

/**
 * Electron 主进程编排：窗口 / 协议 / 托盘 / 健康检查 / IPC。
 *
 * 安全边界：
 *   · 渲染进程：nodeIntegration=false、contextIsolation=true、sandbox=true，
 *     仅通过 preload 暴露 3 个白名单方法（不暴露 ipcRenderer 本体）；
 *   · 页面只加载 aegis://app 下的本地静态资源，CSP 禁止内联脚本与远程脚本；
 *   · 数据一律走同源 fetch，由主进程代理到本机控制台服务，令牌不进入渲染进程。
 */

const path = require('path');
const { app, BrowserWindow, session, protocol, ipcMain } = require('electron');

const { loadConfig } = require('./config');
const { ConsoleClient } = require('./console-client');
const security = require('./security');
const { createProtocolHandler } = require('./protocol');
const { createTray } = require('./tray');

// 必须在 app ready 之前注册（Electron 硬性要求）。
security.registerAppScheme(protocol);

const STATE = {
  started: false,
  config: null,
  isSelftest: false,
  isQuitting: false,
  window: null,
  trayCtl: null,
  status: null,
  trayHintShown: false,
  healthTimer: null,
  client: null,
  quitRequested: false,
};

function assertTrustedSender(event) {
  const frame = event && event.senderFrame;
  const url = frame && frame.url;
  if (!url || !security.isAppUrl(url)) {
    throw new Error('拒绝来自非 aegis://app 页面的 IPC 调用');
  }
}

function createMainWindow(config) {
  const iconPath = path.join(__dirname, '..', 'renderer', 'assets', 'icon.png');
  const win = new BrowserWindow({
    width: 1320,
    height: 920,
    minWidth: 960,
    minHeight: 600,
    show: false,
    title: 'Aegis-Immune · 控制与调度中心',
    icon: iconPath,
    backgroundColor: '#F3EDE4',
    autoHideMenuBar: false,
    webPreferences: {
      // —— 硬性安全基线（任务卡要求，不得改动） ——
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      preload: path.join(__dirname, 'preload.js'),
      // —— 额外的纵深防御 ——
      webviewTag: false,
      nodeIntegrationInWorker: false,
      nodeIntegrationInSubFrames: false,
      allowRunningInsecureContent: false,
      experimentalFeatures: false,
      navigateOnDragDrop: false,
      spellcheck: false,
      devTools: true,
    },
  });

  security.watchRenderer(win.webContents, () => {
    // 渲染进程崩溃时不做静默重启，避免掩盖问题；托盘仍在，可手动重开窗口。
  });

  win.once('ready-to-show', () => {
    if (STATE.showWindowOnReady) win.show();
  });

  // 关窗不退出：隐藏到托盘；只有托盘「退出」或 app.quit() 才真正结束。
  win.on('close', (event) => {
    if (STATE.isQuitting) return;
    event.preventDefault();
    win.hide();
    if (!STATE.trayHintShown && STATE.trayCtl) {
      STATE.trayHintShown = true;
      STATE.trayCtl.showTrayHint();
    }
  });

  win.on('closed', () => {
    if (STATE.window === win) STATE.window = null;
  });

  win.webContents.on('did-finish-load', () => {
    if (STATE.status) pushStatus(STATE.status);
  });

  win.loadURL(security.APP_ORIGIN + '/');
  return win;
}

function pushStatus(status) {
  const win = STATE.window;
  if (!win || win.isDestroyed() || win.webContents.isDestroyed()) return;
  try {
    win.webContents.send('aegis:service-status', status);
  } catch (err) {
    console.warn('[aegis-desktop] 推送服务状态失败：' + err.message);
  }
}

function showWindow() {
  const win = STATE.window;
  if (!win || win.isDestroyed()) {
    STATE.showWindowOnReady = true;
    STATE.window = createMainWindow(STATE.config);
    return STATE.window;
  }
  if (win.isMinimized()) win.restore();
  win.show();
  win.focus();
  return win;
}

function scheduleHealthCheck() {
  clearTimeout(STATE.healthTimer);
  const healthy = Boolean(STATE.status && STATE.status.ok);
  const delay = healthy ? 60000 : 5000;
  STATE.healthTimer = setTimeout(() => {
    runHealthCheck().catch((err) => console.warn('[aegis-desktop] 健康检查异常：' + err.message));
  }, delay);
  if (STATE.healthTimer && typeof STATE.healthTimer.unref === 'function') STATE.healthTimer.unref();
}

async function runHealthCheck({ push = true } = {}) {
  const status = await STATE.client.check();
  if (STATE.isQuitting) return status;
  STATE.status = status;
  if (STATE.trayCtl) STATE.trayCtl.setStatus(status);
  if (push) pushStatus(status);
  if (status.ok) {
    console.log(
      '[aegis-desktop] 控制台在线 ' + status.consoleUrl + ' · API ' + status.apiVersion.raw + ' · ' + status.elapsedMs + 'ms'
    );
  } else {
    console.warn('[aegis-desktop] 控制台不可用：' + (status.error ? status.error.code + ' ' + status.error.message : '未知'));
  }
  scheduleHealthCheck();
  return status;
}

function registerIpc() {
  ipcMain.handle('aegis:app-info', (event) => {
    assertTrustedSender(event);
    const config = STATE.config;
    return {
      appVersion: config.appVersion,
      electron: process.versions.electron,
      chrome: process.versions.chrome,
      node: process.versions.node,
      selftest: STATE.isSelftest,
      consoleUrl: config.consoleUrl,
      expectedApi: config.expectedApi,
      appOrigin: security.APP_ORIGIN,
      tokenConfigured: Boolean(config.token),
    };
  });

  ipcMain.handle('aegis:service-check', async (event) => {
    assertTrustedSender(event);
    return runHealthCheck({ push: false });
  });
}

async function start({ showWindow: show = true, trayEnabled = null, selftest = null } = {}) {
  await app.whenReady();
  if (STATE.started) throw new Error('start() 只能调用一次');
  STATE.started = true;

  const config = loadConfig();
  STATE.config = config;
  STATE.isSelftest = selftest == null ? config.selftest : Boolean(selftest);
  STATE.showWindowOnReady = show;
  STATE.client = new ConsoleClient(config);

  security.hardenSession(session.defaultSession);

  protocol.handle(
    security.APP_SCHEME,
    createProtocolHandler({
      rendererDir: path.join(__dirname, '..', 'renderer'),
      csp: security.CSP,
      client: STATE.client,
      onProxyError: (err) => console.warn('[aegis-desktop] API 代理失败：' + err.message),
    })
  );

  registerIpc();

  app.on('web-contents-created', (_event, contents) => security.hardenWebContents(contents));
  app.on('second-instance', () => showWindow());
  app.on('before-quit', () => {
    STATE.isQuitting = true;
    clearTimeout(STATE.healthTimer);
  });
  app.on('window-all-closed', () => {
    // 托盘常驻：窗口全部关闭也不退出（只有托盘「退出」/app.quit 才结束）。
  });
  app.on('activate', () => showWindow());

  STATE.window = createMainWindow(config);

  const wantTray = trayEnabled == null ? config.enableTray : Boolean(trayEnabled);
  if (wantTray) {
    try {
      STATE.trayCtl = createTray({
        iconPath: path.join(__dirname, '..', 'renderer', 'assets', 'tray.png'),
        appVersion: config.appVersion,
        consoleUrl: config.consoleUrl,
        onOpen: () => showWindow(),
        onCheck: async () => {
          await runHealthCheck({ push: true });
          if (STATE.trayCtl) await STATE.trayCtl.showStatusDialog();
        },
        onQuit: () => quit(),
        getStatus: () => STATE.status,
      });
    } catch (err) {
      console.error('[aegis-desktop] 托盘创建失败：' + err.message);
    }
  }

  console.log(
    '[aegis-desktop] 启动完成：' +
      config.consoleUrl +
      ' · 期望 ' +
      config.expectedApi.display +
      ' · 托盘=' +
      (STATE.trayCtl ? 'on' : 'off')
  );

  await runHealthCheck({ push: false });

  return {
    config,
    window: STATE.window,
    state: STATE,
    runHealthCheck,
    getTray: () => STATE.trayCtl,
    quit,
  };
}

function quit() {
  STATE.quitRequested = true;
  STATE.isQuitting = true;
  app.quit();
}

module.exports = { start, quit, STATE };
