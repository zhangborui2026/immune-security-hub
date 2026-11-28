# 任务卡 S6 · 打包与安装验收

## 你的唯一产出

`dist/Aegis-Immune-Setup-x.y.z.exe`：在 Windows 上一次装成，目录结构符合任务书 §3.1。

---

## 环境事实（不用调研）

| 项 | 值 |
|---|---|
| 工作副本 | `C:\Ops-wt\S6`（分支 `v2-S6-package`） |
| 分支基线 | 从 S3 + S5 合入后的最新 `v2` 派生 |
| Python | `C:\Tools\Miniconda3\python.exe` |
| node / npm | `node v24.13.0` / `npm 11.6.2`，registry `https://registry.npmmirror.com` |
| pip 索引 | `https://pypi.tuna.tsinghua.edu.cn/simple/` |
| 权限 | 已是 Administrator（可注册服务、可跑 NSIS 安装器） |

## 目标目录结构（对标 DSH 桌面版）

```
Aegis-Immune/
├── Aegis-Immune.exe             ← 用户双击的主程序（Electron 壳）
├── resources/
│   ├── app.asar                 ← 前端页面
│   └── engine/                  ← Python 引擎（PyInstaller --onedir 产物）
│       ├── AegisEngine.exe
│       └── _internal/           ← 内嵌 Python 运行时，用户无需装 Python
├── locales/
├── *.dll
└── Uninstall Aegis-Immune.exe
```

## 允许修改

`desktop/electron-builder.yml`、`installer/nsis/`、`tools/build-package.py`（新建）

## 禁止修改

业务代码（`core/`、`collector/`、`service/`、`web/`）、`.ps1`、`docs/v2/baseline/`。

## 任务

1. **Python 侧**：PyInstaller **`--onedir`**（**不用 `--onefile`**：启动要解压到临时目录，慢且易误报）。
   `& 'C:\Tools\Miniconda3\python.exe' -m pip install pyinstaller` 后打包 `service/` 入口为 `AegisEngine.exe`。
2. **Electron 侧**：`electron-builder` + NSIS；`extraResources` 把 `engine/` 复制进 `resources/`。
3. **NSIS 安装器**：图标、版本信息、桌面快捷方式、开始菜单项。
4. **卸载钩子**（不能依赖 electron-builder 默认行为）：停服务 → 删服务 → `sysmon64 -u` → 清计划任务 → 删残留。

## 硬性约束

- 安装包**必须自带 Python 运行时**，用户机器**不需要**预装 Python。
- 发布包内**不得包含**：`.github/`、`.gitee/`、`tests/`、`archive/`、`docs/`、`.editorconfig`、`PSScriptAnalyzerSettings.psd1`。
- 不做自动更新（只「检查版本 → 提示 → 跳转下载页 → 人工安装」）。

## 验收

1. 安装 → 桌面图标出现 → 双击打开看板（**无黑窗、无地址栏、无二次 UAC**）。
2. 任务管理器里 `Aegis-Immune.exe` 与 `AegisEngine.exe` **分属不同会话**（前者用户会话，后者 Services）。
   ```powershell
   Get-Process Aegis-Immune,AegisEngine | Select-Object Name,Id,SessionId
   ```
3. 目录结构与上面一致（贴 `tree` 输出）。
4. 卸载后三项检查干净（同 S3）。
5. **体积记录在案**（预期 200 MB 量级），回报里说明构成（engine / electron / locales 各多少）。

## ⚠️ 本机固有限制（**必须在回报中显式声明，不许假装满足**）

任务书要求「在一台**干净** Windows 10/11 上从零做一遍」。本机**不是干净环境**
（已装 v1 于 `C:\Ops`、Sysmon 已装、已注册若干 Aegis 计划任务）。

因此：
- 你**可以做**：构建安装包、在本机反复安装/卸载、验证会话隔离与目录结构、验证卸载三项检查。
- 你**做不到**：证明「在从未装过本产品的干净机器上」一次装成。
- 回报里必须写清：「干净机验收未执行，原因是无可用干净 Windows 实例」，并把该项列入「已知未完成项」。
  **不许**把本机验证写成干净机验证。

## 卡住时

卸载钩子跑不通 → 优先保证「**不留服务、不留 Sysmon**」这两条，其余可留 TODO 但必须写进「已知未完成项」。
