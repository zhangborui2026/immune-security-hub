'use strict';

/**
 * preload：沙箱渲染进程与主进程之间唯一的桥。
 *
 * 只暴露 3 个白名单方法，绝不暴露 ipcRenderer 本体；渲染进程无法借此发起任意
 * IPC，也无法触碰 Node/Electron API。令牌、控制台地址等敏感信息都不经过这里。
 */

const { contextBridge, ipcRenderer } = require('electron');

const SERVICE_EVENT = 'aegis:service-status';

contextBridge.exposeInMainWorld('aegis', {
  /** 桌面端版本、Electron/Chromium 版本、期望 API 版本等只读信息。 */
  appInfo: () => ipcRenderer.invoke('aegis:app-info'),

  /** 主动触发一次「服务存活 + API 版本」检测（托盘/页面重试按钮共用同一实现）。 */
  checkService: () => ipcRenderer.invoke('aegis:service-check'),

  /** 订阅主进程推送的服务状态；返回取消订阅函数。 */
  onServiceStatus: (callback) => {
    if (typeof callback !== 'function') return () => {};
    const listener = (_event, payload) => {
      callback(payload);
    };
    ipcRenderer.on(SERVICE_EVENT, listener);
    return () => {
      ipcRenderer.removeListener(SERVICE_EVENT, listener);
    };
  },
});
