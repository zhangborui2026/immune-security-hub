'use strict';

/**
 * 入口：只负责单实例锁与启动。真正的编排在 src/bootstrap.js。
 */

const { app } = require('electron');
const { start } = require('./bootstrap');

if (!app.requestSingleInstanceLock()) {
  // 已有实例在托盘常驻：直接退出，由已运行实例处理「打开控制台」。
  app.quit();
} else {
  start().catch((err) => {
    console.error('[aegis-desktop] 启动失败：' + ((err && err.stack) || err));
    app.exit(1);
  });
}
