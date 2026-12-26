# S6 · 打包与安装（Aegis-Immune v2）

这个目录只放**打包/安装期**的代码，不含任何业务逻辑：

| 文件 | 作用 |
| :--- | :--- |
| `engine_entry.py` | PyInstaller 冻结入口（服务分流 + `--install-service` / `--uninstall-service` / `--selfcheck`） |
| `installer.nsh` | NSIS 自定义钩子（`customInit` / `customInstall` / `customUnInstall`） |

构建入口只有一个：`python tools/build-package.py`（见该文件头部说明）。

## 安装后的目录（对标任务书 §3.1）

```
C:\Program Files\Aegis-Immune\
├── Aegis-Immune.exe              ← Electron 壳（用户双击；普通权限）
├── resources\
│   ├── app.asar                  ← 前端页面 + 主进程（源码不可见）
│   └── engine\
│       ├── AegisEngine.exe       ← PyInstaller --onedir 产物（零参数、自带运行时）
│       ├── AegisWatchdog.exe     ← AegisEngine.exe 的独立映像副本（按名称分流到看门狗服务）
│       └── _internal\            ← 内嵌 Python 3.13 + 依赖 DLL（用户无需装 Python）
├── locales\                      ← 只保留 zh-CN / en-US
├── *.dll                         ← Chromium 相关
└── Uninstall Aegis-Immune.exe
```

运行数据仍在 `%ProgramData%\Aegis-Immune`（S3 布局不变）：

```
%ProgramData%\Aegis-Immune\
├── config\engine-config.json + engine-config.baseline.json
├── state\heartbeat.json、watchdog.disabled
└── logs\engine.log、installer.log、alerts.jsonl、engine-setup-*.json
```

## 服务

| 项 | 值 |
| :--- | :--- |
| 服务名 | `AegisEngine`（`Aegis-Immune Engine`）+ `AegisWatchdog`（独立映像名，引擎掉线拉起/告警） |
| `BINARY_PATH_NAME` | `"C:\Program Files\Aegis-Immune\resources\engine\AegisEngine.exe"` / `...\AegisWatchdog.exe` —— **零参数、只有安装目录** |
| 账户 / 启动 | `LocalSystem` / `AUTO_START`（Session 0，不依赖用户登录） |
| 失败恢复 | restart **1s / 2s / 5s**，reset 86400s |
| 自启动方式 | 仅 SCM；**不写注册表 Run、不建自启动计划任务** |

S3 的开发期布局是「解释器副本 + `service\winservice.py` 入口脚本」，`BINARY_PATH_NAME`
里带着工作副本路径（`C:\Ops-wt\S3\...`）。S6 改为冻结 exe 后，SCM 里不再有任何脚本
参数或工作副本路径 —— 打包与验收都用 `build-package.py --check-release` 扫一遍发布
产物，确保不含 `Ops-wt` 字样（文件内容级检查，不只是路径级）。

冻结后 `service.paths.resolve_layout()` 的「仓库根必须含 `service/`」不变量由
`--add-data` 把 `service/*.py` 放进 `_internal\service\` 来满足，`engine_entry.py`
再把 `AEGIS_REPO_ROOT` 固定指向 `_internal`（不读环境变量里的遗留值）。

## 安装 / 卸载流程

```
安装：customInit   （若本目录已有引擎：先停 AegisWatchdog，再停 AegisEngine/AegisConsole 并等进程退出）
      ↓ 解包文件、建快捷方式（electron-builder）
      customInstall: AegisEngine.exe --install-service
        → 运行时自检 7/7 → 只读检查 Sysmon → 写配置/基线 → 写看门狗禁用标记
        → 注册 AegisEngine（AUTO_START/LocalSystem，零参数）→ 恢复动作 → 启动
        → 校验 BINARY_PATH_NAME → 移除看门狗禁用标记
        → 注册/启动 AegisWatchdog（独立映像名，恢复动作 1/2/5s）→ 校验 BINARY_PATH_NAME
        → --install-console（生成令牌、注册并启动 AegisConsole）
卸载：customUnInstall → customInit 停看门狗 → 停/删 AegisWatchdog、AegisConsole、AegisEngine
        → Sysmon：只算计划、**不执行** → 清 AegisV2* 计划任务 → 保留数据目录
      ↓ RMDir $INSTDIR（文件已释放）
```

## 红线（改这个目录前必读）

1. **不执行 `sysmon64 -u`**。Sysmon 是本机唯一检测源。卸载器的 Sysmon 分支默认走
   「只算计划」；真跑要 `--remove-sysmon --confirm-remove-sysmon=REMOVE-SYSMON`，
   NSIS 钩子**永不传**这两个参数。可用 `--uninstall-service --remove-sysmon --dry-run`
   核对计划命令（只打印，不执行）。
2. 不写注册表 `Run` 自启动项、不建自启动计划任务（任务卡红线 2）。
3. 卸载停/删 `AegisEngine`、`AegisConsole`、`AegisWatchdog` 与 `AegisV2*` 命名空间；
   `%ProgramData%\Aegis-Immune` 默认保留（配置/告警/日志是证据），要删加 `--purge-data`。

## 已知未完成项（S6 未覆盖）

- **干净机验收未执行**：本机已装 v1、Sysmon 与多个计划任务，且无第二台干净 Windows。
- **Sysmon 不随包安装**：仓库里没有 `Sysmon64.exe` 二进制；安装器只做只读检测，
  缺 Sysmon 时引擎会在日志里报「Sysmon 服务不可用」，检测源需另行部署。
- **看板数据面未接通**：`Aegis-Immune.exe` 只渲染本地面板，数据来自
  `http://127.0.0.1:8808`；该 HTTP API（任务书 §3.2 的「AegisEngine 内置 HTTP 服务端」）
  属 S3/S4 未实现范围，S6 不打包 `web/console.py`，因此装完看板显示「控制台不可用」。
- **自保护仍是用户态恢复，不是防 taskkill**：`AegisWatchdog` 已随包安装并配置
  1/2/5 秒 SCM 恢复；循环 taskkill 仍可能反复打断服务。内核 `ObRegisterCallbacks`
  自保护需要 WDK 与受信任驱动签名，当前环境不具备，不能宣称“防住 taskkill”。
