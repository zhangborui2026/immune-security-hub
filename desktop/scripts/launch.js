#!/usr/bin/env node
'use strict';

/**
 * Electron 启动器。
 *
 * 为什么需要它：某些宿主环境（例如本机运行的 DeepSeek Harness 自身）会全局设置
 * `ELECTRON_RUN_AS_NODE=1`，这会让 electron.exe 退化成普通 Node 进程，主进程拿不到
 * `app` 等 Electron API。这里显式剥掉该变量，保证 `npm start` / `npm test` 在任何
 * 宿主环境下都以真正的 Electron 运行。
 *
 * 不传递 `--no-sandbox`：渲染进程沙箱必须保持开启（安全基线）。
 */

const { spawn } = require('child_process');
const path = require('path');

const electronBinary = require('electron');

const args = process.argv.slice(2);
const env = Object.assign({}, process.env);
delete env.ELECTRON_RUN_AS_NODE;
delete env.ELECTRON_NO_ATTACH_CONSOLE;

const child = spawn(electronBinary, args, {
  stdio: 'inherit',
  windowsHide: false,
  env,
  cwd: path.resolve(__dirname, '..'),
});

child.on('error', (err) => {
  console.error('[aegis-desktop] 无法启动 Electron：' + err.message);
  process.exit(1);
});

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code == null ? 1 : code);
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    if (!child.killed) child.kill(signal);
  });
}
