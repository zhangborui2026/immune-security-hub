# 任务卡 S5 · Electron 壳

## 你的唯一产出

`desktop/` 工程：双击出看板、托盘常驻、安全基线达标、关窗不退出。

---

## 环境事实（不用调研）

| 项 | 值 |
|---|---|
| 工作副本 | `C:\Ops-wt\S5`（分支 `v2-S5-shell`） |
| 分支基线 | 从含 S4 加固的最新 `v2` 派生 |
| node / npm | `node v24.13.0` / `npm 11.6.2`（已在 PATH 上） |
| npm registry | `https://registry.npmmirror.com`（可达） |
| Python | `C:\Tools\Miniconda3\python.exe`（跑服务端时用） |
| 权限 | 已是 Administrator |

## 背景事实

- 现有页面**内嵌在** `web/console.py`（Python 标准库 HTTP 服务，`127.0.0.1:8808`）。
  你要把它**移植为静态资源 + fetch 接口**，**不重画视觉设计**。
- 接口契约来自 S4 加固后的版本。**不要自行改接口协议**；不够用就提需求给 lead。
- 引擎是**独立 Windows 服务（`AegisEngine`，LocalSystem）**，**不是 Electron 的子进程**。Electron 只是客户端。

## 允许修改

`desktop/`（新建）

## 禁止修改

`web/console.py` 的接口协议、`core/`、`collector/`、`service/`、任何 `.ps1`、`docs/v2/baseline/`。

## 硬性安全基线（违反即返工）

UI 要渲染**攻击者可控**的 `CommandLine`、`TargetObject`、`Image`。任何渲染缺陷都可能变成 RCE，而本产品装完是管理员环境。

```js
webPreferences: {
  nodeIntegration: false,
  contextIsolation: true,
  sandbox: true,
  preload: path.join(__dirname, 'preload.js')
}
```

- 只通过 `contextBridge.exposeInMainWorld` 暴露白名单方法，**不暴露 `ipcRenderer` 本体**。
- 攻击者可控字段渲染前**转义**，**禁止用 `innerHTML` 拼接**（用 `textContent` 或显式转义函数）。
- 页面加 **CSP**：禁止 `unsafe-inline`、禁止远程脚本。

## 行为

- **托盘常驻**：关窗不退出，可从托盘恢复；右键菜单含「打开控制台 / 服务状态 / 退出」。
- 启动时校验**服务存活 + API 版本号**，不匹配给**明确提示**，不要白屏。

## 验收（必须贴命令 + 输出原文）

- `desktop/` 下能 `npm start` 起窗口，界面能读到服务**真实数据**。
- DevTools 里执行 `require('child_process')` → **必须报错**（证明 `nodeIntegration:false` 生效）。
- 输入含 `<img src=x onerror=alert(1)>` 的伪造告警 → **原样显示为文本，不弹窗**。
- 关闭窗口后进程仍在（托盘可见）；右键「退出」才真正退出。

## 卡住时

接口不够用 → 输出 `BLOCKED`，提需求给 lead，**不要自己在 Electron 里另开一条系统调用路径**。
