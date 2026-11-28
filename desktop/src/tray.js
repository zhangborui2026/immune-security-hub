'use strict';

/**
 * 托盘常驻：关窗不退出，托盘菜单「打开控制台 / 服务状态 / 退出」。
 *
 * 菜单里的状态行与「服务状态…」对话框只展示控制台 API 真实返回的信息，不自己
 * 另开系统调用路径（任务卡约束：接口不够用就提需求，不在 Electron 里绕过）。
 */

const { Menu, Tray, nativeImage, dialog } = require('electron');

function statusSummary(status) {
  if (!status) return '控制台服务：检测中…';
  if (!status.reachable) return '控制台服务：未连接';
  if (!status.versionOk) return '控制台服务：API 版本不兼容';
  if (!status.ok) return '控制台服务：异常（HTTP ' + status.httpStatus + '）';
  return '控制台服务：在线 · API ' + status.apiVersion.major + '.' + status.apiVersion.minor;
}

function statusDialog(status, { appVersion, consoleUrl }) {
  const lines = [];
  lines.push('控制台地址：' + consoleUrl);
  lines.push('桌面端版本：' + appVersion + '（Electron 壳）');
  lines.push('');
  if (!status) {
    lines.push('尚未完成检测。');
  } else {
    lines.push('服务可达：' + (status.reachable ? '是' : '否'));
    lines.push('HTTP 状态：' + (status.httpStatus || '-'));
    lines.push('服务版本（Server 头）：' + (status.serverHeader || '-'));
    lines.push('API 版本校验：' + (status.versionOk ? '通过' : '未通过') + '（要求 ' + status.expectedApi.display + '）');
    lines.push('访问令牌：' + (status.tokenConfigured ? '已在主进程配置（页面不可见）' : '未配置'));
    lines.push('检测时间：' + (status.checkedAt || '-'));
    if (status.error) {
      lines.push('');
      lines.push('问题：' + status.error.message);
      if (status.error.hint) lines.push('建议：' + status.error.hint);
    }
  }
  lines.push('');
  lines.push('说明：检测引擎是独立的 Windows 服务（AegisEngine），本壳只是 HTTP 客户端；');
  lines.push('引擎状态请以控制台 /api/status 返回的守护进程与计划任务为准。');

  return {
    type: status && status.ok ? 'info' : 'warning',
    title: 'Aegis-Immune 服务状态',
    message: statusSummary(status),
    detail: lines.join('\n'),
    buttons: ['重新检测', '关闭'],
    defaultId: 0,
    cancelId: 1,
    noLink: true,
  };
}

function createTray({ iconPath, appVersion, consoleUrl, onOpen, onCheck, onQuit, getStatus }) {
  const image = nativeImage.createFromPath(iconPath);
  if (image.isEmpty()) {
    throw new Error('托盘图标加载失败：' + iconPath);
  }
  const tray = new Tray(image);
  tray.setToolTip('Aegis-Immune 控制台（托盘常驻）');

  let status = null;
  let menu = null;

  const rebuildMenu = () => {
    menu = Menu.buildFromTemplate([
      { id: 'aegis-open', label: '打开控制台', click: () => onOpen() },
      { id: 'aegis-status', label: '服务状态…', click: () => onCheck() },
      { type: 'separator' },
      { id: 'aegis-status-line', label: statusSummary(status), enabled: false },
      { type: 'separator' },
      { id: 'aegis-quit', label: '退出', click: () => onQuit() },
    ]);
    tray.setContextMenu(menu);
    tray.setToolTip('Aegis-Immune 控制台 · ' + statusSummary(status));
  };

  const setStatus = (next) => {
    status = next;
    rebuildMenu();
  };

  tray.on('click', () => onOpen());
  tray.on('double-click', () => onOpen());
  tray.on('balloon-click', () => onOpen());

  rebuildMenu();

  return {
    tray,
    setStatus,
    getStatus: () => status,
    getMenu: () => menu,
    showTrayHint: () => {
      try {
        tray.displayBalloon({
          title: 'Aegis-Immune 仍在运行',
          content: '窗口已隐藏到托盘；右键托盘图标可打开控制台或退出。',
        });
      } catch (err) {
        // 某些 Windows 会话不支持气泡通知，忽略即可。
      }
    },
    showStatusDialog: async () => {
      const result = await dialog.showMessageBox(statusDialog(status, { appVersion, consoleUrl }));
      if (result.response === 0) await onCheck();
    },
    destroy: () => {
      if (!tray.isDestroyed()) tray.destroy();
    },
  };
}

module.exports = { createTray, statusSummary, statusDialog };
