# Aegis-Immune 桌面控制台（Electron 壳）

S5 产出：把原先内嵌在 `web/console.py` 里的控制台页面**移植为静态资源 + 同源 fetch 接口**，
再用 Electron 包成桌面客户端：托盘常驻、关窗不退出、启动校验服务与 API 版本。

- 视觉与信息架构**保持原控制台不变**（同一套 CSS / 版式 / 中文文案）。
- Electron 只是**客户端**：检测引擎是独立的 Windows 服务（`AegisEngine`），本壳不拉起、不管理引擎进程。
- 接口契约沿用 S4 加固后的 `web/console.py`：端口 `127.0.0.1:8808`、写操作只认
  `X-Aegis-Token` 请求头 + `Content-Type: application/json`、`proc_kill` 必须 `pid + name` 同时提供。

## 快速开始

```powershell
# 1) 先启动控制台服务（真实数据来源；仓库根目录）
C:\Tools\Miniconda3\python.exe web\console.py --no-open --ops-root <仓库路径> --token <令牌>

# 2) 启动桌面壳（desktop/ 目录）
npm start                                   # 无令牌：只读可用，写操作会被 401
npm start -- --token <令牌>                 # 与控制台相同的令牌（推荐用环境变量）
$env:AEGIS_CONSOLE_TOKEN='<令牌>'; npm start
```

也可双击 `start.cmd`。

可选参数 / 环境变量：

| 参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `--console-url` | `AEGIS_CONSOLE_URL` | `http://127.0.0.1:8808` | 只允许本机回环地址 |
| `--token` | `AEGIS_CONSOLE_TOKEN` | 空 | 只保存在主进程，页面拿不到 |
| `--no-tray` | `AEGIS_NO_TRAY=1` | 托盘开启 | 调试用 |
| `--selftest` | `AEGIS_SELFTEST=1` | 关 | 暴露 `window.__aegisTest` 供自检脚本断言 |

## 托盘与窗口行为

- 点窗口关闭按钮 → **只隐藏到托盘**（进程继续运行）；托盘双击/「打开控制台」恢复。
- 托盘右键菜单：**打开控制台 / 服务状态… / 退出**。
- 只有「退出」或主进程 `app.quit()` 才真正结束进程。
- 启动时校验：服务存活 + `Server` 头里的 API 版本（要求 `AegisConsole/2.x`）。
  不通或版本不匹配时页面显示**明确原因与下一步**（不白屏），并每 5 秒自动重试；托盘状态行同步更新。

## 安全设计（硬性基线）

```js
webPreferences: {
  nodeIntegration: false,
  contextIsolation: true,
  sandbox: true,
  preload: path.join(__dirname, 'preload.js')
}
```

- **preload 白名单**：只 `contextBridge.exposeInMainWorld('aegis', { appInfo, checkService, onServiceStatus })`；
  不暴露 `ipcRenderer` 本体，IPC 通道名固定，主进程还会校验调用来源必须是 `aegis://app`。
- **CSP**：文档响应头 + `<meta>` 双保险，`script-src 'self'`、`style-src 'self'`，
  禁止 `unsafe-inline` / `unsafe-eval` / 远程脚本 / `data:` 脚本；页面无内联 `on*` 属性、无内联 `<script>`。
- **渲染攻击者可控内容**（`CommandLine` / `TargetObject` / `Image` 等）：全部经
  `textContent` / `createTextNode` 写入；代码中**没有** `innerHTML` / `insertAdjacentHTML` / `document.write`。
- **令牌隔离**：页面只做同源 `fetch('/api/...')`；请求由主进程代理到控制台，
  由主进程附加 `X-Aegis-Token`。令牌不进 DOM、不进页面 JS 上下文。
- **导航与权限**：拒绝 `window.open`、外站导航、webview、下载与所有权限请求；
  页面只从自定义标准协议 `aegis://app` 加载本地静态资源。
- **代理白名单**：只有 `/api/status|metrics|processes|alerts|tolerance|civ|logs`（GET）与
  `/api/action|/api/civ/pacify`（POST）会被转发，POST 体积上限 64 KB 且必须是合法 JSON。

## 自检（无需人工点击鼠标）

```powershell
$env:AEGIS_CONSOLE_TOKEN='<令牌>'; npm run test:security
```

`test/security-selftest.js` 会真实启动 Electron 窗口并断言：

1. `typeof require === 'undefined'`，`require('child_process')` → `ReferenceError`；
2. `window.aegis` 只含 3 个白名单方法，`ipcRenderer` 不存在，页面无法替换桥；
3. CSP 拦截内联脚本 / 内联事件属性 / `eval` / 非 self 脚本源；
4. 注入 `<img src=x onerror=alert(1)>` 的伪造告警 → 原样显示文本、无 `img` 元素、无弹窗；
5. 服务存活 + API 版本校验通过；伪造版本不匹配 → 覆盖层出现明确提示；
6. 页面读到真实主机名 / 进程数 / 8 项计划任务；
7. 关窗后窗口仅隐藏、进程与托盘仍在；托盘「打开控制台」恢复窗口；托盘「退出」结束进程。

截图证据写入 `test/artifacts/console-real-data.png`（不入库）。

## 目录结构

```
desktop/
├─ package.json            # npm start / npm run test:security
├─ scripts/launch.js       # 启动器（剥掉宿主可能设置的 ELECTRON_RUN_AS_NODE）
├─ src/
│  ├─ main.js              # 单实例锁 + 启动
│  ├─ bootstrap.js         # 窗口 / 托盘 / 协议 / 健康检查 / IPC 编排
│  ├─ preload.js           # contextBridge 白名单（唯一桥）
│  ├─ config.js            # 控制台地址、令牌、期望 API 版本
│  ├─ console-client.js    # 主进程 HTTP 客户端（注入令牌、忽略重定向）
│  ├─ protocol.js          # aegis://app 静态资源 + /api/* 代理
│  ├─ security.js          # CSP / 会话加固 / 导航拦截
│  └─ tray.js              # 托盘菜单与服务状态对话框
├─ renderer/
│  ├─ index.html           # 控制台页面（移植自 web/console.py，无内联脚本/样式）
│  ├─ styles.css           # 原视觉样式（含少量工具类替代内联 style）
│  ├─ app.js               # 数据获取与 textContent 渲染
│  └─ assets/              # logo / favicon / 托盘与窗口图标
├─ test/security-selftest.js
└─ tools/make-icons.py     # 图标生成脚本（Python + Pillow）
```

## 已知限制

- 无桌面交互的无人值守环境无法用鼠标点托盘菜单；自检通过 `Menu.getMenuItemById(...).click()`
  与 `BrowserWindow` API 验证同样的行为路径（见自检输出）。
- 托盘气泡「已隐藏到托盘」依赖 Windows 通知能力，不支持时静默忽略，不影响关窗常驻。
- 安装包（NSIS/MSI）由 S6 负责；本目录只提供源码工程与 `npm start`。
