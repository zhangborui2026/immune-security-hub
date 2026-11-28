# Aegis-Immune v2 重构 · 交办指令（修订版）

> **修订版：2026-11-28，DSH lead。**
> 原文的架构/S 阶段/S8/S9 验收设计保留；以下事实已按当前仓库更新，**新会话以本文件为准**：
>
> - 代码基线：`95606f2`（已合 PR #2 + 4 个 P0 修复）；当前 main/v2 = `71d41b1`（仅追加本任务书与 41 条回放 fixture，不改业务代码）；行为对比可用 tag `v1.4.8` = `31d2587`。
> - 测试基线：**Pester 254 全过 + Python 616 全过 = 870**；不是原文的 Pester 48 / pytest 566。
> - `tests/fixtures/sysmon-evasion-cases.xml` 已从 PR #3 导入主分支，S0 可直接回放。
> - 4 个 P0 在 v1 已修（95606f2）；v2 必须**不回退**，P0-3 的“每日锚点”仍按本文件要求实现。
> - 原文行号会漂移；改代码时以函数名/源码为准，不要按行号改。
>
> 统计基线（2026-11-28）：
> `events=41`，`by_rule` 实际为：`R1:1,R2:3,R3:1,R4:2,R5:1,R6:1,R7:1,R8:1,R9:1,R10:1,R11:1,R12:1,R13:1,R14:1,R15:1,R16:1,R17:3,R18:1,R19:1`（共 24 次命中）。
> 其中 R2 由 2 变 3，是 **P0-4 CmdScan 取消 400 截断**带来的唯一预期差异；其余 12 条已知绕过仍保持绕过。


> **这份文件是任务书，不是讨论稿。**
> 文中出现的路径、行号、数字、命中分布，全部由人工在本机实测核对过，**直接采信，不要重新调研**。
> 若你的核对结果与本文不符，**先停下报告差异**，不要继继续执行。

---

## 0. 先读这一节：怎么使用本文件

### 0.1 两个层次，不要混着用

| 层次 | 给谁 | 内容 | 长度 |
|---|---|---|---|
| **主控任务书**（§1–§8） | lead / 主智能体 | 全局事实、硬约束、里程碑、验收口径 | 长，可全文加载 |
| **子任务卡**（§9） | 每个子智能体 | 单张卡自包含，**不要指望子智能体能读到本文件其他章节** | 短，40–60 行 |

### 0.2 关键机制：子智能体是「上下文孤岛」

DSH 的 Agent 团队里，**子智能体不会自动继承主智能体的对话与上下文**。它只看得到你派给它的那段任务描述。

因此：

- ❌ 错误做法：给子智能体写「按 §3.4 的约束做」「参考前面说的规则表」
- ✅ 正确做法：把该子任务需要的**全部事实**（路径、行号、规则条件、验收命令）复制进任务卡
- ✅ 任务卡里必须写明「你可以读哪些文件」，让它自己去读源码拿细节，而不是靠你转述

**这条是最容易翻车的地方。** 一张卡没写清，子智能体会自己发明一套规则，然后你要花十倍时间返工。

### 0.3 先把这份文件落到仓库里

建议把它拆成两份放进新分支 `v2/` 的根目录：

```
AGENTS.md                    ← 从 §9 的「AGENTS.md 骨架」生成，随仓库走
docs/v2/TASKBOOK.md          ← 本文件全文（人工决策依据）
```

`AGENTS.md` 是 DSH 读取的项目级指令入口，**每次会话开始都会加载**。任务书太长不适合常驻，所以只把「硬约束 + 目录结构 + 禁止事项」精简进 `AGENTS.md`。

### 0.4 尽量用智能体团队（怎么拆由你决定）

这件事的并行度确实高：采集层、规则层、接口加固、Electron 壳、打包卸载彼此不阻塞。

**建议尽量用智能体团队并行推进，但具体拆几个、谁负责什么、worktree 怎么分，你自己定。** 你比我清楚自己的调度能力和上下文预算，硬套一套分工表反而会打架。

只提三条经验：

- 串行硬啃的代价不是慢，而是**在一个巨大上下文里把关键细节揉糊**——尤其 19 条规则的判定条件，揉糊一条就是漏报。
- 每个子智能体给**独立 worktree**，避免互相覆盖。
- 子任务必须**自包含**（见 §0.2）。§9 里那几张卡可以当素材用，要不要改、怎么拆，你判断。

**冲突规则**：子智能体之间不得修改同一文件；任何文件冲突回到 lead 处理，不允许互相覆盖。

---

## 1. 一句话任务

把 Aegis-Immune 从「PowerShell 为主的源码包」重构为「**Windows 服务化 Python 引擎 + Electron 桌面客户端**」的可安装产品。

**功能等价优先。不得降低任何一条检测规则的现有能力。**

---

## 2. 已核实的事实基线（禁止重新调研）

### 2.1 仓库与版本

| 项 | 值 |
|---|---|
| 仓库 | `https://gitee.com/zhangborui_2026/immune-security-hub` |
| 主线版本 | v1.4.8；对比 tag `v1.4.8` = `31d2587`；当前 main/v2 = `71d41b1`（代码基线 `95606f2`） |
| 产品定位 | 主机侧免疫防御系统（HIDS），Windows 走 Sysmon，Linux 走 auditd |
| 分支保护 | **已开启**。仅仓库所有者与授权管理员可合并；Agent 只能建分支、提 PR，不能合并 |
| Release 现状 | 附件 `Aegis-Immune-v1.4.8-Release.zip`，4.4 MB，378 个文件 |

**关键事实：该发行包里 `.exe` / `.msi` / `.dll` / `.sys` 数量为 0。**

它本质是 `git archive` 出来的源码快照（sdist），不是二进制发行包。用户下载后要：自己装 Python → 解压到固定目录 `C:\Ops` → 右键管理员运行 `install.cmd`。这就是「为什么别人下载的是软件、我下载的是一堆脚本」的根因，v2 要解决的就是这个。

### 2.2 代码构成（v1.4.8）

| 类型 | 数量 | 说明 |
|---|---|---|
| `.ps1` | 79 | **当前权威实现**：采集、19 条规则、自愈、安装器 |
| `.py` | 63 | `console.py`、`core/`、`adapters/` |
| `.md` | 99 | 文档（发行包里不该出现） |

关键文件与职责：

```
computer/Sysmon-Collector.ps1       19 条规则的权威实现（$script:Rules），CmdScan 在第 550 行
computer/Register-SysmonTasks.ps1   计划任务注册（第 39 行：-Once -Minutes 20 -Quiet）
computer/Guardian.ps1               守护/自愈（第 175-190 行：nssm install + Start-Service）
computer/Load-Immunity.ps1          免疫耐受白名单加载
computer/immune-tolerance.json      白名单数据
Install-Aegis.ps1                   一键安装（8 项验收）
install.cmd                         安装入口
core/rules.py                       Python 规则子集，仅 140 行，只镜像 R1/R2/R3/R6/R16
core/receipts.py                    AI-CAP 哈希链
core/civ.py                         CIV 诊断（免疫指数、五档分期、C1–C6 毒株）
web/console.py                      本地 HTTP 控制台，127.0.0.1:8808
web/Get-Status.ps1                  状态采集（单次约 4 秒，有 TTL 缓存）
adapters/                           Linux / 各平台适配
build/Aegis-VM-Validation-Kit-*/    Sysmon 配置与验证工具
tests/fixtures/sysmon-evasion-cases.xml  41 条对抗回放用例
tools/Compare-Adapters.ps1          双跑对比工具（同一批事件比两套适配器输出）
```

### 2.3 检测规则与事件依赖（19 条，语义不可变更）

| 规则 | Sysmon 事件 | ATT&CK | 判定摘要 |
|---|---|---|---|
| R1 | 1 | T1059.001 / T1566 | 父进程属 Office/脚本宿主，子进程属脚本解释器 |
| R2 | 1 | T1059.001 / T1027 | `-enc` / `FromBase64String` / `IEX(` / `-w hidden` 等 7 个串 |
| R3 | 1 | T1105 / T1071 | `DownloadString` / `certutil -urlcache` / `bitsadmin` / `curl http` |
| R4 | 1 | T1053.005 / T1547.001 | `schtasks /create`、`sc create`、`reg add …\Run` |
| R5 | 11 | T1547.001 | 敏感目录 + 可执行扩展名落盘 |
| R6 | 3 | T1041 / T1571 | 9 个固定端口 + 进程名黑名单（不含 system/svchost/lsass/services） |
| R7 | 7 | T1055 | `Temp` / `Downloads` 下 DLL 加载 |
| R8 | 1 | T1562.001 | `Set-MpPreference -Disable`、`netsh advfirewall … off` |
| R9 | 1 | T1070.001 | `wevtutil cl`、`Clear-EventLog` |
| R10 | 1 | T1490 | `vssadmin delete shadows` 等 |
| R11 | 1 | T1087 / T1033 | `net user` / `whoami /priv` / `nltest` / `dsquery` |
| R12 | 1 | T1003.001 | `procdump.*lsass` / `mimikatz` / `MiniDumpWriteDump` |
| R13 | 1 | T1021 / T1569.002 | `psexec` / `wmic /node:` / `sc \\` / `Enter-PSSession` |
| R14 | 1 | T1218 | `regsvr32 /i:scrobj` / `mshta http` / `wmic process call create` |
| R15 | 1 | T1564.001 / T1070.006 | `attrib +h +s`、`SetFileTime` |
| R16 | 13 | T1547.001 | 注册表自启动路径正则（Run/RunOnce/Winlogon/IFEO） |
| R17 | 8 | T1055.002 | 源在 Temp/Downloads，或目标属 lsass/winlogon/services/csrss |
| R18 | 10 | T1003.001 | 目标 lsass + `GrantedAccess` 正则 `0x1410/0x1010/0x10$` |
| R19 | 25 | T1055.012 | `TamperType` 含 replaced / locked for access |

**必须订阅的 Sysmon 事件集合：`1, 3, 7, 8, 10, 11, 13, 25`。**

少一个，对应规则永久不可达。这不是理论问题——v1 的生产调度用 `-Once`，而 `Invoke-Once` 只拉 `1,3,11,13,22`，导致 **R17/R18/R19 在实际部署中从未生效**，PR #2 已落地 main（`29b2de6`）；R17–R19 的采集已修。

**Python 侧现状**：`core/rules.py` 只镜像 R1/R2/R3/R6/R16 五条，文件头明确写着「语义以 PowerShell 侧为准」。

> 所以 v2 的迁移大头是**补 14 条规则**，不是改架构。任何把它描述成「加个壳」的估计都是错的。

### 2.4 现有测试资产（验收基准，必须复用）

| 资产 | 现状 |
|---|---|
| `tests/`（当前 unittest；v2 迁 pytest） | **616 passed / 0 skipped（Windows）** |
| `tests/Sysmon-Collector.Tests.ps1`（Pester 3.4） | **254 通过 / 0 失败（Windows）** |
| Pester 环境说明 | 当前 Windows 上 254 条全部通过；原文的 Linux 失败是历史环境差异，v2 以 Windows 结果为准。 |
| `tests/fixtures/sysmon-evasion-cases.xml` | 41 个事件：19 条对照（应命中）+ 13 条绕过（当前会漏）+ 9 条补充 |
| 回放命令 | `pwsh -NoProfile -File computer/Sysmon-Collector.ps1 -ReplayXml tests/fixtures/sysmon-evasion-cases.xml` |
| **回放实测基线（95606f2）** | `events=41`，命中 **24 次**；19 条规则全部有对照命中；R2=3（P0-4 取消 400 截断后多命中 1 条） |
| 基线 `by_rule` 分布 | `R1:1,R2:3,R3:1,R4:2,R5:1,R6:1,R7:1,R8:1,R9:1,R10:1,R11:1,R12:1,R13:1,R14:1,R15:1,R16:1,R17:3,R18:1,R19:1`（合计 24；R2 的 +1 是 P0-4 预期差异） |

**13 条绕过中，12 条保持绕过；依赖 400 字符截断的 1 条因 P0-4 变为命中。**

除 P0-4 的预期差异外，v2 必须保持行为一致；不要在迁移途中顺手修好其余绕过，否则会破坏对比基准。修复这些是 v3 的事，单独排期。

### 2.5 已知 P0 缺陷（v1 已在 95606f2 修复；v2 不得回退）

> 下表保留的是 **v1 修复前的漏洞描述**，用于说明 v2 的安全目标与验收背景。
> 当前 main 已修复 4 个 P0；v2 如果重写相关模块，必须继续满足下面“修复目标”，并补 S8 的反向验证（回滚变红）。

| 编号 | 缺陷 | 位置 | 实测证据 |
|---|---|---|---|
| P0-1 | **命令注入** | `web/console.py:618-635` `act_proc_kill` 把 `name` 直接格式化进 `taskkill /F /IM "%s.exe"`，仅比对 `HARD_PROTECT` | 传入 `x"; touch /tmp/pwned; echo "` → 文件落地，等价任意命令执行 |
| P0-2 | **零认证 + CSRF** | `_auth_ok()` 在 `TOKEN` 为空时返回 True；无 Origin 校验 | 伪造 `Origin: http://evil.example` + `Content-Type: text/plain` 的跨站 POST 被受理；token 走 URL 且写入 `console.log`，可通过 `/api/logs?name=console.log` 读回明文 |
| P0-3 | **哈希链无外部锚定** | `core/receipts.py` | 改事件后整链重算仍返回 `CHAIN_OK`；删链尾 2 条仍 `CHAIN_OK`；删链文件保留 `.chain_pos` 会静默重建 genesis；删 `.chain_pos` 让事件重复入链仍 `CHAIN_OK`；抢占 flock 导致静默 skip 且退出码 0 |
| P0-4 | **`CmdScan` 截断** | `computer/Sysmon-Collector.ps1:550` 只取命令行**前 400 字符** | 填充 400 字符即绕过全部命令行类规则 |

### 2.6 已知的架构缺陷（v2 要根除的）

1. **自白名单冲突**：监测器自己用 `powershell.exe -WindowStyle Hidden` 跑，为了让自身不被 R2 抓，不得不在 `processNames` 白名单里放行 `powershell` —— 历史注释写着这导致「R2 完全失明」。**为了让防御能跑而削弱防御**，这是结构性矛盾，不是 bug。
2. **轮询采集**：`-Once -Minutes 20` 每 20 分钟拉一次，注入类事件（E8/E10/E25）在轮询窗口里抓不到。
3. **被动守护**：`WatchdogSvc` 被停后靠 `Guardian.ps1` 重装拉起，但守护进程自己被停时无闭环。
4. **计划任务提权**：靠勾「最高权限」绕过 UAC，代价是计划任务列表本身成为攻击面——攻击者禁用任务即静默失效。

---

## 3. v2 目标形态

### 3.1 安装后的目录结构（对标 DeepSeek Harness 桌面版）

```
Aegis-Immune/
├── Aegis-Immune.exe             ← 用户双击的主程序（Electron 壳）
├── resources/
│   ├── app.asar                 ← 前端页面（不可见源码）
│   └── engine/                  ← Python 引擎（PyInstaller --onedir 产物）
│       ├── AegisEngine.exe
│       └── _internal/           ← 内嵌 Python 运行时，用户无需装 Python
├── locales/
├── *.dll                        ← chromium 相关
└── Uninstall Aegis-Immune.exe
```

另需注册：

- Windows 服务 `AegisEngine`（LocalSystem，开机自启，崩溃自动重启）
- Sysmon 服务与配置 `aegis-sysmon.xml`
- 桌面快捷方式 + 开始菜单项 + 托盘图标
- 卸载程序：停服务 → 删服务 → 卸载 Sysmon → 清计划任务 → 删残留

### 3.2 进程与权限模型（硬性，不得更改）

```
┌──────────────────────────────────────────────┐
│  Session 0（无人登录也在跑）                    │
│  ┌────────────────────────────────────────┐  │
│  │ AegisEngine.exe  ← Windows 服务         │  │
│  │ LocalSystem                             │  │
│  │ ├─ EvtSubscribe 订阅 Sysmon 通道         │  │
│  │ ├─ 19 条规则引擎                         │  │
│  │ ├─ 自愈巡检（服务/配置/通道）             │  │
│  │ ├─ AI-CAP 收据链（含外部锚定）            │  │
│  │ └─ HTTP 服务端（仅 127.0.0.1 + Token）    │  │
│  └────────────────────────────────────────┘  │
└──────────────────▲───────────────────────────┘
                   │ 127.0.0.1 + Token / 命名管道 + ACL
┌──────────────────┴───────────────────────────┐
│  用户会话（普通权限）                          │
│  Aegis-Immune.exe（Electron）                 │
│  └─ 只读看板 / 告警浏览 / 证据链 / 受控操作     │
└──────────────────────────────────────────────┘
```

三条设计理由，必须写进代码注释，不接受再讨论：

1. **引擎不能是 Electron 的子进程。** UI 关闭后防护必须继续；用户未登录时防护必须工作。
2. **UI 不继承引擎权限。** Electron 以普通用户运行，通过 Token 访问接口。UI 被 XSS 拿下，攻击面止步于接口层。
3. **权限只在安装时申请一次。** 不允许每次启动弹 UAC，不允许用计划任务「最高权限」绕过。

> **为什么不能照抄 DSH 的权限模型（这条必须理解，否则会做错方向）**
>
> DSH 桌面版是 Electron + 内嵌运行时 + **托盘常驻**，权限是**用户态 + 沙箱审批**（`workspace-write` / `ask`），没有用 Windows 服务。
> 原因很简单：**它不需要**。coding agent 的操作边界是工作区，改文件、跑命令用户态就能做，要放宽就逐次审批。
> Aegis-Immune 的边界是内核对象：订阅 Sysmon 通道、读 `ProcessAccess` 的 `GrantedAccess`、控制服务生命周期、在锁屏界面就在场。**这几件事在 Windows 上没有用户态方案。**
>
> 结论：**交付形态照抄 DSH，权限模型反着来。**

### 3.3 用户视角的三个动作（验收标准）

1. 双击 `Setup.exe` → 一路下一步（最多 UAC 一次）→ 桌面出现图标
2. 双击图标 → 直接出看板（无黑窗、无地址栏、无二次弹框）
3. 关闭窗口 → 托盘还在，告警继续记录；右键托盘 → 退出才真正关 UI

---

## 4. 硬约束（违反即返工，编号供审核引用）

### C1 · 功能等价

- 19 条规则的判定条件、正则、端口集合、名单**逐字保持**。不「优化」、不调阈值、不合并规则。
- 13 条已知绕过保持绕过状态。
- 白名单语义保持：按**路径 + 命令行**双比对，**不对进程名整体放行**。

### C2 · 运行路径零 PowerShell

- 服务进程、采集、规则、自愈、安装逻辑，全部 Python 实现。
- **允许**保留少量 `.ps1` 作为运维排障脚本，但**不得被服务、计划任务、安装包调用**。
- 不得要求放宽执行策略，不得使用 `-ExecutionPolicy Bypass`。

### C3 · 打包

- Python 侧用 PyInstaller `--onedir`（**不用 `--onefile`**：启动要解压到临时目录，慢且易误报）。
- Electron 侧用 electron-builder，通过 `extraResources` 把 `engine/` 复制进 `resources/`。
- 安装包必须自带 Python 运行时，用户机器**不需要**预装 Python。
- 发布包内**不得包含**：`.github/`、`.gitee/`、`tests/`、`archive/`、`docs/`、`.editorconfig`、`PSScriptAnalyzerSettings.psd1`。

### C4 · Electron 安全基线（不可协商）

UI 要渲染**攻击者可控**的 `CommandLine`、`TargetObject`、`Image`。任何渲染缺陷都可能变成 RCE，而这个产品装完是管理员环境。

```js
webPreferences: {
  nodeIntegration: false,
  contextIsolation: true,
  sandbox: true,
  preload: path.join(__dirname, 'preload.js')
}
```

- 只通过 `contextBridge.exposeInMainWorld` 暴露白名单方法，**不暴露 `ipcRenderer` 本体**。
- 所有攻击者字段渲染前转义，**禁止用 `innerHTML` 拼接**。
- 页面加 CSP：禁止 `unsafe-inline`、禁止远程脚本。

### C5 · 接口安全

- 默认仅监听 `127.0.0.1`。
- Token 走 Header，**不走 URL**；日志脱敏。
- 校验 `Origin` / `Sec-Fetch-Site`；只接受 `application/json`。
- 所有外部输入进 shell 前必须白名单校验，禁止字符串拼接命令行。

### C6 · 不做自动更新

更新包是这类产品最大的供应链攻击面，且需要管理员权限。只做「检查版本 → 提示 → 跳转下载页 → 人工安装」。

### C7 · 不改检测语义（含"顺手改进"）

任何看起来"更合理"的修改（比如把 `0x1410` 改成位运算判权），都属于 v3。**v2 只做等价迁移 + 四个 P0。**

---

## 5. 里程碑与验收

每个里程碑**独立 PR**，合并到 `v2/` 分支，**不直接进 main**。上一阶段验收通过才开下一阶段。

> 分支命名：`v2/S1-collector`、`v2/S2-rules`、`v2/S3-service`、`v2/S4-security`、`v2/S5-shell`、`v2/S6-package`、`v2/S7-soak`、`v2/S8-tests`、`v2/S9-report`
>
> **S8 是合并前置条件，S9 是项目收尾条件。** S1–S7 全绿但 S8 不过，`v2/` 不进 `main`；没有 S9 的 PDF 报告，这个项目不算交付完。
>
> PR 标题：`[v2/S2] 规则迁移：19 条等价实现 + 41 条回放对比`

### S0 · 基线冻结与度量（必须先做，半天）

> **本修订版已把 PR #2、4 个 P0 和 fixture 合入 main（代码基线 `95606f2`；任务书/fixture 提交 `71d41b1`）；S0 先确认 HEAD 与 `docs/v2/baseline/replay.json` 的实际值，不要再用原文的 23 次/R2:2。**

**任务**

1. 克隆仓库，确认 `HEAD` 为 `71d41b1`（或其后；代码基线 `95606f2`）。
2. 在 **Windows** 上复跑三项基线，把输出存档到 `docs/v2/baseline/`：
   - `python -m unittest discover -s tests -p "test_*.py"`
   - `pwsh -File computer/Sysmon-Collector.ps1 -SelfTest`
   - `pwsh -File computer/Sysmon-Collector.ps1 -ReplayXml tests/fixtures/sysmon-evasion-cases.xml`（输出 JSON 存 `baseline-replay.json`）
3. 确认回放 `by_rule` 分布与 §2.4 完全一致，不一致即停下报告。

**验收**

```
docs/v2/baseline/pytest.txt
docs/v2/baseline/selftest.txt
docs/v2/baseline/replay.json      ← 后续所有对比的唯一基准
docs/v2/baseline/pester.txt
```

**这一阶段不做任何代码改动。** 它的价值是：后面每一步都能拿它当标尺。

---

### S1 · 采集层迁移（Python 读事件）

**任务**

- 用 `pywin32` 的 `win32evtlog` / `EvtSubscribe` 实现 Sysmon 通道读取，支持**实时订阅**与**增量读取**两种模式。
- 事件规范化输出必须与 `ConvertFrom-SysmonEventData` 等价（字段名、类型、时间格式全部对齐）。
- 必须能读全 8 类事件：`1, 3, 7, 8, 10, 11, 13, 25`。
- 服务化后必须在 **Session 0** 能读到 `Microsoft-Windows-Sysmon/Operational`。

**验收**

- 同一时间段、同一台机器上，Python 与 PS 版读到的事件：数量一致、EventID 分布一致、关键字段逐条一致（**差异为 0**）。
- 提供 `tools/compare-collectors.py`，能输出差异报告（缺哪些事件、哪个字段不一致）。
- 提供 `tests/test_collector_contract.py`：断言规范化后的字段集合与类型，作为 S2 的输入契约。

---

### S2 · 规则层迁移（19 条）

**任务**

- 把 `computer/Sysmon-Collector.ps1` 的 19 条规则逐条移植到 `core/rules_win.py`，判定逻辑与 PS 版**逐行对应**（注释里标注对应的 PS 行号）。
- `CmdScan` 取消 400 字符截断（P0-4）。**这是唯一允许的行为偏离**，必须在 PR 里单独标注，并给出截断前后的命中差异。

**验收（核心）**

```powershell
# 必须与 baseline/replay.json 逐条对齐
python -m pytest tests -q
python tools/replay.py --xml tests/fixtures/sysmon-evasion-cases.xml --out docs/v2/replay-v2.json
python tools/diff-replay.py docs/v2/baseline/replay.json docs/v2/replay-v2.json
```

完成定义（全部满足才算过）：

1. `diff-replay.py` 输出 `by_rule` **完全一致**：`R1:1,R2:3,R3:1,R4:2,R5:1,R6:1,R7:1,R8:1,R9:1,R10:1,R11:1,R12:1,R13:1,R14:1,R15:1,R16:1,R17:3,R18:1,R19:1`（R2 的 +1 为 P0-4 预期差异）
2. 逐事件命中集合一致；唯一允许的差异是 CmdScan 相关的用例，且必须在报告中逐条列出。
3. `python -m unittest discover -s tests -p "test_*.py"` 全绿，测试数量 **不少于 616**。
4. 19 条规则每条至少有 1 条对照用例证明能命中。

---

### S3 · 服务化 + 自愈 + 安装/卸载

**任务**

- `AegisEngine.exe` 注册为 Windows 服务：
  - 首选 `pywin32` 的 `win32serviceutil`（少一个第三方依赖）
  - 过渡方案可用 NSSM（注意携带 license，且它是第三方 exe，会进杀软视野）
- 迁移 `Guardian.ps1` 自愈逻辑：服务被停 → 拉起；配置被改 → 按基线回滚；Sysmon 配置异常 → 重装配置。
- 迁移 `Install-Aegis.ps1` 的 8 项验收为 Python 实现。
- 卸载流程：`sc stop` → `sc delete` → `sysmon64 -u` → 清计划任务（如有残留）→ 删残留目录。

**验收**

```powershell
sc.exe query AegisEngine                    # STATE: RUNNING
sc.exe qc AegisEngine                       # START_TYPE: AUTO_START, SERVICE_START_NAME: LocalSystem
```

- 强杀进程后 **30 秒内自动恢复**（SCM 恢复策略生效）。
- **锁屏/无人登录状态下仍产生告警**（用计划任务触发一个 R2 事件验证）。
- **关闭 Electron 窗口后，告警继续写入**。
- 卸载后三项检查干净：

```powershell
sc.exe query AegisEngine                                    # 应报 1060（服务不存在）
schtasks /query /fo LIST | Select-String -Pattern "Aegis"   # 应为空
& "$env:ProgramFiles\Sysmon\sysmon64.exe" -c                # 应报未安装
```

---

### S4 · 接口加固（四个 P0）

| 任务 | 要求 |
|---|---|
| P0-1 命令注入 | `act_proc_kill` 改为 **PID + 镜像路径**双重校验，绝不把外部字符串拼进命令行；`name` 参数只允许 `[A-Za-z0-9_.-]`，长度上限 64 |
| P0-2 鉴权/CSRF | 非 `127.0.0.1` 强制 Token；校验 `Origin` / `Sec-Fetch-Site`；只接受 `application/json`；Token 走 Header；日志脱敏 |
| P0-3 链锚定 | 每日把链头摘要写入独立锚点文件（带 HMAC），整链重算后返回 `CHAIN_ANCHOR_MISMATCH` |
| P0-4 CmdScan | 全量读取（S2 已完成，此处补测试） |

**验收**

- 复现四个原始 PoC，**全部失效**：
  - 命令注入：`name` 传 `x"; calc; echo "` → 被拒（400），无文件落地
  - 无 Token 请求 → 401
  - 伪造 `Origin: http://evil.example` → 403
  - 整链重算 → `CHAIN_ANCHOR_MISMATCH`
- 每条 PoC 至少 1 个回归测试用例，测试文件 `tests/test_console_security.py`。

---

### S5 · Electron 壳

**任务**

- 建 Electron 工程（`desktop/`），前端**复用** `web/console.py` 里的页面结构（移植为静态资源 + fetch 接口），不重画视觉设计。
- 托盘常驻：关闭窗口不退出，可从托盘恢复；右键菜单含「打开控制台 / 服务状态 / 退出」。
- 实现 C4 的全部安全基线。
- 与服务握手：启动时校验服务存活与 API 版本号，不匹配时给出明确提示而不是白屏。

**验收**

- `desktop/` 下能 `npm start` 起窗口，界面能读到服务真实数据。
- 安全基线自测：在 DevTools 里执行 `require('child_process')` → 必须报错（`nodeIntegration:false` 生效）。
- 输入一个含 `<img src=x onerror=alert(1)>` 的伪造告警 → 必须原样显示为文本，不弹窗。

---

### S6 · 打包与安装验收

**任务**

- `electron-builder` 配置：`extraResources` 打包 `engine/`、NSIS 安装器、图标、版本信息、卸载钩子。
- 卸载钩子处理服务与 Sysmon 清理（不能依赖 electron-builder 默认行为）。
- 产出：`dist/Aegis-Immune-Setup-x.y.z.exe`

**验收（在一台干净 Windows 10/11 上从零做一遍）**

1. 安装 → 桌面图标出现 → 双击打开看板（无黑窗、无地址栏、无二次 UAC）
2. 任务管理器里 `Aegis-Immune.exe` 与 `AegisEngine.exe` **分属不同会话**（前者 Console/用户会话，后者 Services）
3. 目录结构与 §3.1 一致
4. 卸载后三项检查干净（同 S3）
5. 体积记录在案（预期 200 MB 量级），PR 里说明构成

---

### S7 · 双跑长稳

**任务**

- v1（PS）与 v2（Python）在同一台机器并行 24 小时，输入同一份 Sysmon 事件流。
- 复用 `tools/Compare-Adapters.ps1` 的思路，产出对齐报告。

**验收**

- 24 小时告警条数差异 **≤ 1%**（边界时差需逐条说明）。
- 无内存泄漏（工作集 24h 增长 < 10%）。
- 产出 `docs/v2/soak-report.md`。

---

### S8 · 单元测试总验收（**合并进 main 前的最后一道闸门**）

**定位**：S1–S7 证明「做出来了」，S8 证明「没改坏」。这一阶段**不写业务代码**，只写测试、跑测试、出证据。任何一项不过，`v2/` 分支不允许合并进 `main`。

#### S8.0 先定测试分层，否则测试根本跑不起来

这是本阶段最容易走歪的地方：如果不分层，所有测试都要求管理员 + 真实 Sysmon，那么在任何 CI、任何沙箱里都跑不了，最后只能靠「我在本机试过了」交差。

| 层 | 标记 | 依赖 | 可运行环境 | 占比 |
|---|---|---|---|---|
| **L1 纯单元** | 无标记 | 无，边界全部 mock | 任意机器 / CI / DSH 沙箱 / 无特权 | ≥ 70% |
| **L2 契约集成** | `@pytest.mark.requires_admin` | 真实 Sysmon 通道、服务、注册表 | 提权后的 Windows，集中一次跑完 | ≤ 30% |
| **L3 回放** | 无标记 | 仅文件（XML in → 命中 JSON out） | 任意机器 | 必须存在 |

两条强制命令，**都要绿**：

```powershell
# 1) 无特权环境：这条绿了，才算代码本身没坏
python -m pytest -m "not requires_admin" -q --strict-markers

# 2) 提权环境：集中一次跑完 L2（脚本见附录 B）
tools\verify-elevated.ps1 -RunTests
```

> **判绿标准里最关键的一条**：第 1 条命令的输出中 **`skipped` 必须为 0**（平台极端相关项除外，且必须逐条列出原因）。
>
> v1 的基线是 `616 passed / 0 skipped（Windows）`；v2 要保证测试数量不减少、无特权环境 skipped=0。

以下写法一律打回：

- 用 `@pytest.mark.skip` / `pytest.skip()` 让难测的地方消失
- 用 `try: ... except: pass` 包住断言
- 断言写成 `assert result is not None` 这类恒真式
- 用 `time.sleep(5)` 等异步

#### S8.1 覆盖率硬门槛

```powershell
python -m pytest -m "not requires_admin" --cov=. --cov-report=term-missing --cov-fail-under=85
```

| 模块 | 行覆盖门槛 | 为什么是它 |
|---|---|---|
| `core/rules_win.py` | **≥ 95%** | 检测逻辑是产品本体，漏一行就等于漏一类攻击 |
| `core/receipts.py` | **≥ 95%** | 哈希链，静默通过即等于失效（P0-3） |
| `collector/` | ≥ 85% | 事件解析分支多，异常路径必须覆盖 |
| `web/`（含 console） | ≥ 85% | 四个 P0 全在这里 |
| 整体 | ≥ 85% | |

`# pragma: no cover` 只能用于 `if __name__ == "__main__"` 与平台不可达分支，每处都要写注释说明；不得用于业务逻辑分支。

#### S8.2 19 条规则的正负样本矩阵（本阶段核心，不许省）

每条规则**至少 2 个用例**：

- **正样本**：构造事件 → 必须命中，且命中理由字段与 v1 一致
- **负样本**：同形但只差一个条件的事件 → **必须不命中**

为什么必须测负样本：HIDS 的主要失败模式不是漏报，是**误报淹没**——日志被刷满之后运维就不看了。只测命中，等于只验证了一半，而且验证的是不重要的那一半。

矩阵写进 `docs/v2/rule-matrix.md`，19 行必须填满：

| 规则 | 事件ID | 正样本 | 负样本 | 负样本差在哪一个条件 |
|---|---|---|---|---|
| R1 | 1 | ✅ | ✅ | `-enc` 改成明文参数 |
| R2 | 1 | ✅ | ✅ | `-w hidden` 改成可见窗口 |
| R17 | 8 | ✅ | ✅ | `GrantedAccess` 从 `0x143a` 改成 `0x1000` |
| R19 | 25 | ✅ | ✅ | 目标进程不是 `lsass.exe` |
| …（19 行全部） | | | | |

另需 5 组**边界用例**，缺一不可：

1. **`CmdScan` 长度边界**：399 / 400 / 401 / 4096 / 1 MB —— 断言 400 之后的内容仍被扫描（P0-4 回归，这是唯一允许的行为偏离）
2. **`GrantedAccess` 取值**：`0x1410`（命中）/ `0x143a`（命中）/ `0x1000`（不命中）/ 十进制与十六进制两种字面量写法结果等价
3. **端口集合边界**：集合内 / 集合外 / 边界值各一条
4. **正则 ReDoS**：1 MB 恶意构造字符串，单条规则判定耗时 **< 100 ms**（`time.perf_counter` 断言，不是肉眼观察）
5. **脏数据**：空 `CommandLine` / 字段为 `None` / 非法 XML —— 不得抛未捕获异常

#### S8.3 四个 P0：正向挡住 + 反向验证

正向，**断言副作用不存在，而不是「没报错」**：

```python
resp = client.post("/api/proc/kill", json={"name": 'x"; touch /tmp/pwned; echo "'})
assert resp.status_code == 400
assert not os.path.exists("/tmp/pwned")      # ← 这条才是关键断言
```

反向（**必做，否则无法证明测试有效**）：

> 把四个 P0 的修复逐个回滚（`git revert` 或临时改回旧实现），**对应测试必须变红**。把变红的输出贴进 `docs/v2/p0-reverse.md`。

若某个 P0 回滚后测试仍然绿，说明那条测试写错了，重写，不要解释。

#### S8.4 测试本身的质量检查

| 检查项 | 做法 | 门槛 |
|---|---|---|
| 无顺序依赖 | `--random-order` 与默认顺序各跑一次 | 结果一致 |
| 无 flaky | 全量连跑 20 次 | 20/20 一致（`tools/flaky-check.py`） |
| 无外网 | 断网后跑 L1 + L3 | 全绿 |
| 无端口占用 | 测试用 `port=0` 动态分配 | 不许写死 8808 |
| 无慢测试 | 单用例 < 3 s（`slow` 标记 ≤ 5 条） | |
| 静态检查 | `ruff check .`、`mypy core collector web` | 0 error |
| 产物冒烟 | 在**未装 Python** 的机器上跑 `AegisEngine.exe --version` | 正常输出版本 |

#### S8.5 CI 门禁（务实版，不许装作已自动化）

- 在 `.workflow/`（Gitee Go）加任务：`pytest -m "not requires_admin"` + `ruff` + `mypy`。
- **Gitee Go 若没有 Windows runner**，按下面退化，不要卡在这一步：
  - Linux runner 跑 L1 + L3（这两层本来就不该依赖 Windows，如果跑不起来说明分层没做对）
  - L2 由 `tools/verify-elevated.ps1 -RunTests` 在 Windows 本机执行，**输出原文**贴进 PR
  - 必须在 PR 里明确写「L2 未进 CI，靠人工证据」，不能含糊
- 分支保护里把该任务设为必需检查（若需人工在网页操作，申请接管后由人工点）

#### S8.6 交付物

| 文件 | 内容 |
|---|---|
| `docs/v2/test-report.md` | 下列六项，缺一不可 |
| `docs/v2/coverage.txt` | `--cov-report=term-missing` 输出原文 |
| `docs/v2/rule-matrix.md` | 19 条 × 正负样本矩阵 |
| `docs/v2/p0-reverse.md` | 四个 P0 回滚后变红的证据 |

`test-report.md` 必含六项：

1. 两条强制命令的**完整输出原文**（不是摘要、不是「已通过」）
2. 覆盖率表格，含 `Missing` 列
3. 与 S0 基线的对比：v1 `616 passed / 0 skipped（Windows）` → v2 `N passed / M skipped`。**N 只增不减**；删任何一条 v1 已有测试，必须在报告里单列一行说明理由
4. `skipped` 清单：M 条，逐条写原因
5. flaky check 20/20 的结果
6. **已知未测项**：诚实列出，不许留白。留白视为隐瞒

#### S8.7 完成定义（checklist，全部打勾才算过）

- [ ] `pytest -m "not requires_admin" -q` → 0 failed，**skipped = 0**
- [ ] `--cov-fail-under=85` 通过；`rules_win.py` ≥ 95%、`receipts.py` ≥ 95%
- [ ] 19 条规则正负样本矩阵 19 行全 ✅
- [ ] 四个 P0：正向挡住 + 反向回滚变红，双份证据齐全
- [ ] 5 组边界用例全过（含 ReDoS 性能断言）
- [ ] flaky 20/20、乱序通过、断网通过
- [ ] `ruff` / `mypy` 0 error
- [ ] 未装 Python 的机器上 `AegisEngine.exe --version` 正常
- [ ] `docs/v2/test-report.md` 六项齐全

**S8 不过，`v2/` 不许合 main。** 这不是流程洁癖——v2 是安全产品，装完就是管理员权限；没有测试证据的重构，交付的是风险不是软件。

---

### S9 · 最终报告（HTML → PDF）

**定位**：把前面所有证据收成一份能直接发给别人看的 PDF。这是项目的收尾交付物，不是可选项。

**为什么用 HTML 转 PDF**：数据源全是 JSON / 文本，模板化最省事；表格和代码块用 CSS 就能控制好排版；同一份 HTML 既能浏览器里看，也能转 PDF；**不依赖 Office**。

#### S9.1 数据必须自动生成（这一条是 S9 的命门）

报告里的**每个数字**都要来自文件，不许手敲。

理由很直接：手抄的数字在代码改动之后就失真了，而报告是给人看的最后一环——它错了，前面 S0–S8 全部白做，而且错得很体面，没人看得出来。

| 数据 | 来源 |
|---|---|
| 测试结果 | `docs/v2/pytest-L1.txt`、`pytest-L2.txt` |
| 覆盖率 | `docs/v2/coverage.txt`（或 `coverage.json`） |
| 19 条规则正负样本 | `docs/v2/rule-matrix.md`（或直接读测试用例元数据） |
| 回放对比 | `docs/v2/baseline/replay.json` vs `docs/v2/replay-v2.json` |
| P0 反向验证 | `docs/v2/p0-reverse.md` |
| flaky 检查 | `tools/flaky-check.py` 输出 |
| 长稳 | `docs/v2/soak-report.md` |
| 体积/安装 | S6 的实测记录 |

**硬要求：任一输入文件缺失，脚本必须报错退出，不许用占位符凑一份「看起来完整」的报告。** 一份空报告比没有报告危险得多——它会被当成证据用。

#### S9.2 HTML 的技术要求

- **单文件**，CSS 内联，不引任何 CDN（离线必须能渲染）
- 打印样式：

```css
@page { size: A4; margin: 18mm 16mm; }
thead { display: table-header-group; }        /* 长表格每页重复表头 */
tr, .card, pre { break-inside: avoid; }        /* 行/代码块不被切断 */
h1 { break-before: page; }                     /* 每章另起页 */
```

- **中文字体必须显式指定**，否则某些渲染器出方块：
  `font-family: "Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC", sans-serif;`
  代码块用 `Consolas, "Courier New", monospace`
- 长表格（19×2 矩阵、41 条回放）允许缩字号或横向滚动，**不允许溢出被裁切**
- 目录：不要为自动页码折腾太久。`target-counter` 支持不稳，写章节名不带页码也能交付，页码不是验收项

#### S9.3 转换工具（按优先级，前一条跑不通再换）

**1. 系统自带 Edge —— 首选，零依赖**

```powershell
$html = (Resolve-Path .\docs\v2\report.html).Path.Replace('\','/')
$pdf  = (Join-Path $PWD 'docs\v2\Aegis-Immune-v2-报告.pdf')
& "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" `
  --headless --disable-gpu --no-pdf-header-footer `
  --print-to-pdf="$pdf" "file:///$html"
```

页眉页脚参数在不同版本名字不一样（`--no-pdf-header-footer` / `--print-to-pdf-no-header`），跑不通就两个都试。那个默认页眉会印上文件路径和日期，很难看，一定要去掉。

**2. 项目自带的 Electron —— 版本可控**

v2 本来就有 Electron，用 `printToPDF` 生成，零新增依赖，页边距和背景色都能精确控制：

```js
const win = new BrowserWindow({ show: false });
await win.loadFile('docs/v2/report.html');
const pdf = await win.webContents.printToPDF({
  printBackground: true,
  pageSize: 'A4',
  margins: { marginType: 'custom', top: 0.7, bottom: 0.7, left: 0.6, right: 0.6 }
});
fs.writeFileSync('docs/v2/Aegis-Immune-v2-报告.pdf', pdf);
```

**3. Playwright / Puppeteer** —— 能跑，但要下 Chromium（100 MB+），只为出一份报告不值当。

**绝对不许**：截图后拼成 PDF。文字不可选、不可搜索，等于交了一张图，没法当证据用。

#### S9.4 报告章节（照这个顺序，别自己发挥）

1. **摘要**（一页）：做了什么、v1→v2 的关键变化、测试结论一句话
2. **架构**：进程与权限模型（ASCII 图或内联 SVG，不依赖外部图片）
3. **检测能力**：19 条规则 × Sysmon 事件 × ATT&CK 矩阵
4. **等价性证明**：回放 `by_rule` 对比表 + 差异逐条说明
5. **测试证据**：pytest 输出原文、覆盖率表、正负样本矩阵、P0 反向验证
6. **性能与资源**：启动耗时、内存占用、事件吞吐
7. **安装与卸载**：干净机器实测记录、安装包体积构成
8. **已知未完成项与残余风险**：诚实列，不许留白
9. **附录**：复现步骤——别人照着能跑出同样的数字

#### S9.5 验收

- [ ] `python tools/build-report.py` 一条命令从零生成 PDF，**无手工步骤**
- [ ] 输入缺失时脚本报错退出，不生成半成品
- [ ] 中文无方块、无乱码
- [ ] 长表格不被裁切，表头每页重复
- [ ] 文字可选中、可搜索（`Ctrl+F` 搜得到规则编号）
- [ ] 页数合理（预期 15–30 页）
- [ ] 文件 < 20 MB
- [ ] 报告里每个数字都能在仓库文件中找到出处，附录给对应关系

#### S9.6 完成定义

PDF 放 `docs/v2/Aegis-Immune-v2-报告.pdf`，同时提交 `report.html` 和 `tools/build-report.py`。

**PDF 是产物，HTML + 脚本才是证据。** 只交 PDF，下次代码一改就再也生成不出同样的报告。

---

## 6. DSH 运行环境注意事项（务必先看，否则会白折腾）

### 6.1 沙箱会拦住什么

DSH 的沙箱/审批模式**以当前会话实际配置为准**（本机可能是 `danger-full-access`，也可能启用了审批；不要把某种模式写死）。
本任务有大量操作会越过普通工作区边界：

| 操作 | 沙箱结果 | 处理 |
|---|---|---|
| 写 `C:\Program Files\`、`C:\Ops` | 被拒 | `sandbox_permissions: require_escalated` + `justification` |
| `sc.exe create/delete`、`sc config` | 被拒 | 同上 |
| `sysmon64.exe -i / -u` | 被拒 | 同上 |
| 改注册表 `HKLM` | 被拒 | 同上 |
| 读 `Microsoft-Windows-Sysmon/Operational` | 可能被拒（需管理员） | 同上 |
| `npm install`、`pip install`（网络） | 视网络策略 | 需要时显式说明 |

**建议**：把「需要提权的验证」集中成一个脚本，一次提权跑完，避免反复弹窗：

```powershell
# tools/verify-elevated.ps1 —— 一次性执行全部需要管理员的检查
```

### 6.2 提权失败的判定

如果命令返回 `EPERM` / `Permission denied` / 退出码 5，**不要改写命令绕过去**，按上面表格申请提权。

如果提权被拒绝，**停下来报告**，不要假装测试通过——这是本任务里最严重的诚信问题。

### 6.3 长任务

24 小时 soak、`npm install`、PyInstaller 打包都可能超时。用后台任务 + 定期检查，不要用单次阻塞调用等结果。

### 6.4 上下文管理

- 19 条规则的判定细节**以源码为准**，需要时去读 `Sysmon-Collector.ps1`，不要凭压缩后的记忆复述规则条件。
- 每个阶段的产出都要落成文件（`docs/v2/`），不要只留在对话里——子智能体和后续会话都读不到你的对话记忆。

---

## 7. 严禁事项

1. 不修改任何检测规则的判定条件、正则、名单、端口集合。
2. 不修复 13 条已知绕过（v3 范围，会破坏对比基准）。
3. 不引入需要用户自行安装 Python / Node / PowerShell 模块的依赖。
4. 不使用计划任务「最高权限」提权。
5. 不在渲染进程启用 `nodeIntegration`，不关闭 `contextIsolation`。
6. 不删除 v1 的 `.ps1` 实现，直到 S7 验收通过（它是对比基准）。
7. 不做自动更新。
8. 不擅自扩大范围：不改 UI 视觉设计、不加新功能、不重构无关模块。
9. 不直接推送 `main`，不自行合并 PR（分支保护已开，合并需人工审核）。
10. 不让测试虚绿：不许用 `skip` / `xfail` / 注释掉断言 / `except: pass` 让测试通过；不许靠减少测试数量来抬高覆盖率；不许在测试里断言恒真式。
11. 不写 `try/except: pass`。v1 的蜜罐链已经踩过这个坑（抢锁失败静默 skip、退出码仍为 0）。
12. 不在 S8 之前宣称「已完成」。没有测试证据的重构，等于没有重构。

---

## 8. 质量红线（「能跑」不算完成）

任意一条不满足，都视为未完成，**不要提交 PR**：

1. **可复现**：任何结论都要附命令与输出。不接受「已验证」「测试通过」这类无证据表述。
2. **可回滚**：每阶段分支独立，能单独回退；禁止把多个阶段混进一个 PR。
3. **可对照**：与 v1 的任何行为差异必须显式列出并解释，**隐藏差异视同缺陷**。
4. **可安装**：S6 之后必须在一台干净 Windows 上从零装一遍，装机过程本身就是验收项。
5. **可卸载**：三项检查（`sc query` / `schtasks` / `sysmon64 -c`）必须干净。
6. **无静默失败**：异常路径必须有日志和退出码。
7. **不欠债交差**：做不完的写进「已知未完成项」，不要用 TODO 注释糊过去。
8. **可证伪**：每个修复都要有「回滚后测试变红」的记录。只证明「测试绿」，不证明「测试有效」，等于没证明。这是 S8 的准入条件。

**代码质量要求**（"优质"的具体含义）：

- 全部模块有类型注解（`from __future__ import annotations`），公开函数有 docstring。
- 日志用结构化 JSON Lines，字段固定（`ts, level, module, event, detail`），便于机器解析。
- 配置外置（TOML/JSON），**不硬编码路径**；v1 的 `$script:OpsRoot = 'C:\Ops'` 这类硬编码要消除。
- 版本号语义化，`CHANGELOG.md` 每个里程碑一条。

一句话标准：**别人拿到这个仓库，不看你的说明也能装起来、跑起来、复现出同样的结果。**

---

## 9. 子任务卡（直接分发给子智能体）

> **重要**：每张卡都要**整段复制**给对应的子智能体。它们看不到本文件其余部分。
> 卡里的路径是相对于仓库根目录的。

---

### 任务卡 S1 · 采集层迁移

**你的唯一产出**：一个能在 Windows 上以服务身份读取 Sysmon 事件通道的 Python 模块，输出与 PS 版逐字段一致。

**背景（必读，不需要你去调研）**
- 仓库：`gitee.com/zhangborui_2026/immune-security-hub`，基线 `95606f2`
- 现有实现：`computer/Sysmon-Collector.ps1`，事件规范化函数是 `ConvertFrom-SysmonEventData`
- 必须支持 8 类事件：`1, 3, 7, 8, 10, 11, 13, 25`

**允许修改**：`collector/`（新建）、`tools/compare-collectors.py`（新建）、`tests/test_collector_contract.py`（新建）
**禁止修改**：任何 `.ps1`、`core/rules.py`、`web/console.py`

**任务**
1. 用 `pywin32` 的 `win32evtlog` / `EvtSubscribe` 实现实时订阅 + 增量读取两种模式
2. 事件规范化输出字段名、类型、时间格式与 `ConvertFrom-SysmonEventData` 完全一致
3. 在 Session 0（服务上下文）下也能读到 `Microsoft-Windows-Sysmon/Operational`

**验收（必须贴命令与输出）**
```powershell
python -m pytest tests/test_collector_contract.py -q
python tools/compare-collectors.py --duration 60   # 与 PS 版对比 60 秒，差异必须为 0
```

**完成定义（全部满足）**
- 事件数量、EventID 分布、关键字段逐条一致，差异 = 0
- 8 类事件全部能读到，缺一类即不通过
- 提供差异报告脚本，能输出「缺哪些事件、哪个字段不一致」

**卡住时**：输出 `BLOCKED` + 阻塞点 + 3 个备选方案，等人工决定。不要自己改检测语义。

---

### 任务卡 S2 · 19 条规则迁移

**你的唯一产出**：`core/rules_win.py`，19 条规则的 Python 实现，行为与 PS 版逐条等价。

**背景（必读）**
- 权威实现：`computer/Sysmon-Collector.ps1` 的 `$script:Rules`（19 条，R1–R19）
- Python 现状：`core/rules.py` 只有 140 行，只镜像 R1/R2/R3/R6/R16 五条，**你要补 14 条**
- 回放用例：`tests/fixtures/sysmon-evasion-cases.xml`（41 个事件）
- 基线输出：`docs/v2/baseline/replay.json`（S0 产出，你是唯一基准）

**规则与事件对应**
`R1,R2,R3,R4,R8~R15 → 事件1；R5 → 11；R6 → 3；R7 → 7；R16 → 13；R17 → 8；R18 → 10；R19 → 25`

**允许修改**：`core/rules_win.py`（新建）、`tools/replay.py`、`tools/diff-replay.py`、`tests/test_rules_v2.py`
**禁止修改**：任何 `.ps1`、`core/rules.py`（保留作对照）、判定条件本身

**关键约束**
- 判定条件、正则、端口集合、名单**逐字照抄**，不优化、不调阈值、不合并
- **13 条已知绕过必须保持绕过**（迁移后仍然漏）。顺手修好 = 破坏基准 = 返工
- 唯一允许的偏离：`CmdScan` 取消 400 字符截断（PS 版在 `Sysmon-Collector.ps1:550`）。必须单独标注并给出前后差异

**验收（必须贴命令与输出）**
```powershell
python tools/replay.py --xml tests/fixtures/sysmon-evasion-cases.xml --out docs/v2/replay-v2.json
python tools/diff-replay.py docs/v2/baseline/replay.json docs/v2/replay-v2.json
python -m pytest tests -q
```

**完成定义（全部满足）**
- `by_rule` 分布与基线**完全一致**：`R1:1,R2:3,R3:1,R4:2,R5:1,R6:1,R7:1,R8:1,R9:1,R10:1,R11:1,R12:1,R13:1,R14:1,R15:1,R16:1,R17:3,R18:1,R19:1`（R2 的 +1 为 P0-4 预期差异）
- 逐事件命中集合一致；除 CmdScan 相关外无任何差异
- `pytest` 全绿且用例数 ≥ 616

**卡住时**：规则语义有歧义 → 以 PS 实现为准，不做「更合理」的解读；必须改行为才能实现 → 停下报告，不要自己选。

---

### 任务卡 S3 · 服务化 + 自愈 + 安装卸载

**你的唯一产出**：`AegisEngine.exe` 能作为 Windows 服务安装、自启、崩溃自恢复、可干净卸载。

**背景（必读）**
- 现有自愈逻辑：`computer/Guardian.ps1`（第 175-190 行有 `nssm install` + `Start-Service`）
- 现有安装器：`Install-Aegis.ps1`（8 项验收）
- 服务必须以 **LocalSystem** 运行，`START_TYPE: AUTO_START`
- 必须能在 **Session 0**（无人登录）工作

**允许修改**：`service/`（新建）、`installer/`（新建）、`tools/verify-elevated.ps1`
**禁止修改**：检测规则、`.ps1`（保留作基准）

**任务**
1. 服务注册：首选 `pywin32` 的 `win32serviceutil`；过渡可用 NSSM（注意 license 与杀软误报）
2. 迁移自愈：服务被停 → 拉起；配置被改 → 按基线回滚；Sysmon 配置异常 → 重装
3. 迁移 8 项安装验收
4. 卸载：`sc stop` → `sc delete` → `sysmon64 -u` → 清计划任务 → 删残留

**验收（需要管理员权限，先申请再跑）**
```powershell
sc.exe query AegisEngine    # STATE: RUNNING
sc.exe qc AegisEngine       # START_TYPE: AUTO_START / LocalSystem
# 强杀后 30 秒应自动恢复
Stop-Process -Name AegisEngine -Force; Start-Sleep 35; sc.exe query AegisEngine
# 卸载后三项检查
sc.exe query AegisEngine
schtasks /query /fo LIST | Select-String "Aegis"
& "$env:ProgramFiles\Sysmon\sysmon64.exe" -c
```

**完成定义**
- 服务 RUNNING 且 30 秒内自恢复
- 锁屏/无人登录时仍产生告警
- 卸载后三项检查干净

**卡住时**：提权被拒 → 停下报告，不要用计划任务绕过。

---

### 任务卡 S4 · 四个 P0 加固

> **现状提醒**：4 个 P0 已在 v1 `95606f2` 修复；本卡描述的是“修复前问题 + v2 目标”，不是“当前 main 仍未修”。
> v2 重写 `web/console.py`/`core/receipts.py` 时不得回退；行号会漂移，以函数名为准。

**你的唯一产出**：四个已实测的漏洞全部失效，并各有回归测试。

**背景（必读，行号已核实）**

| 编号 | 文件:行 | 问题 |
|---|---|---|
| P0-1 | `web/console.py:618-635` | `act_proc_kill` 把 `name` 拼进 `taskkill /F /IM "%s.exe"`，实测 `x"; touch /tmp/pwned; echo "` 可落地文件 |
| P0-2 | `web/console.py` `_auth_ok()` | `TOKEN` 为空时返回 True；无 Origin 校验；伪造 `Origin: http://evil.example` + `text/plain` 的 POST 被受理；token 走 URL 且写入 `console.log` |
| P0-3 | `core/receipts.py` | 改事件后整链重算仍 `CHAIN_OK`；删链尾仍 OK；删 `.chain_pos` 重复入链仍 OK；抢 flock 静默 skip 且退出码 0 |
| P0-4 | `Sysmon-Collector.ps1:550` | `CmdScan` 只取前 400 字符 |

**允许修改**：`web/console.py`、`core/receipts.py`、`tests/test_console_security.py`（新建）
**禁止修改**：接口路径与返回结构（Electron 要依赖它）、检测规则

**要求**
- P0-1：改用 **PID + 镜像路径**双校验，禁止拼字符串；`name` 只允许 `[A-Za-z0-9_.-]{1,64}`
- P0-2：非 127.0.0.1 强制 Token；校验 `Origin`/`Sec-Fetch-Site`；只收 `application/json`；Token 走 Header；日志脱敏
- P0-3：每日链头摘要写入独立锚点（带 HMAC），整链重算返回 `CHAIN_ANCHOR_MISMATCH`
- P0-4：全量读取（S2 已完成，此处补测试）

**验收**
```powershell
python -m pytest tests/test_console_security.py -q
```
四类 PoC 全部失效，每条至少 1 个用例。

**卡住时**：改接口结构会影响 Electron → 先报告，不要单方面改协议。

---

### 任务卡 S5 · Electron 壳

**你的唯一产出**：`desktop/` 工程，双击出看板，托盘常驻，安全基线达标。

**背景（必读）**
- 现有页面在 `web/console.py` 里（内嵌 HTML），可直接移植为静态资源
- 接口约定来自 S4 的产物；**不要自行改接口**
- 引擎是**独立 Windows 服务**，不是 Electron 的子进程。Electron 只是客户端

**允许修改**：`desktop/`（新建）
**禁止修改**：`web/console.py` 接口协议、`core/`

**硬性安全基线（违反即返工）**
```js
webPreferences: {
  nodeIntegration: false,
  contextIsolation: true,
  sandbox: true,
  preload: path.join(__dirname, 'preload.js')
}
```
- 只用 `contextBridge.exposeInMainWorld` 暴露白名单方法，不暴露 `ipcRenderer`
- 攻击者可控字段（`CommandLine`/`TargetObject`/`Image`）渲染前转义，**禁止 `innerHTML` 拼接**
- 页面加 CSP：禁 `unsafe-inline`、禁远程脚本

**行为**
- 托盘常驻：关窗不退出，右键菜单含「打开控制台 / 服务状态 / 退出」
- 启动时校验服务存活 + API 版本号，不匹配给明确提示，不要白屏

**验收**
- `npm start` 能起窗口并读到真实数据
- DevTools 里 `require('child_process')` → 报错（说明 nodeIntegration 已关）
- 注入 `<img src=x onerror=alert(1)>` 的伪造告警 → 原样显示为文本，不弹窗

**卡住时**：接口不够用 → 提需求给 S4，不要自己在 Electron 里另开一条系统调用路径。

---

### 任务卡 S6 · 打包与安装验收

**你的唯一产出**：`Aegis-Immune-Setup-x.y.z.exe`，在干净 Windows 上一次装成。

**背景（必读）**
- Python 产物：PyInstaller `--onedir`（不用 `--onefile`）
- Electron：electron-builder + NSIS
- 目标目录结构见任务书 §3.1

**允许修改**：`desktop/electron-builder.yml`、`installer/nsis/`
**禁止**：把 `tests/`、`docs/`、`.github/`、`.gitee/` 打进安装包

**任务**
1. `extraResources` 把 `engine/` 复制进 `resources/`
2. NSIS 安装器：图标、版本信息、快捷方式
3. **卸载钩子**：停服务 → 删服务 → `sysmon64 -u` → 清计划任务 → 删残留（不能依赖默认行为）

**验收（干净 Windows 10/11 从零做）**
1. 装 → 桌面图标 → 双击出看板（无黑窗/无地址栏/无二次 UAC）
2. 任务管理器：`Aegis-Immune.exe` 与 `AegisEngine.exe` **分属不同会话**
3. 目录结构与 §3.1 一致
4. 卸载后三项检查干净
5. 记录安装包体积与构成

**卡住时**：卸载钩子跑不通 → 优先保证「不留服务、不留 Sysmon」这两条，其余可留 TODO 但必须写进「已知未完成项」。

---

### 任务卡 S8 · 单元测试总验收

**你的唯一产出**：一套能在无特权环境跑全绿的测试，加上一份能被审核采信的 `docs/v2/test-report.md`。**不写业务代码。**

**背景（必读）**
- 基线：v1 `616 passed / 0 skipped（Windows）`，全量测试在 `tests/`
- 回放用例：`tests/fixtures/sysmon-evasion-cases.xml`（41 事件）
- 基线命中：`docs/v2/baseline/replay.json`（S0 产出）
- 四个 P0 的修复位置：`web/console.py` 的 `act_proc_kill` / `_auth_ok`、`core/receipts.py`、`cmdscan` 相关
- 19 条规则的权威定义：`computer/Sysmon-Collector.ps1` 的 `$script:Rules`（需要细节就去读源码）

**允许修改**：`tests/`、`tools/flaky-check.py`（新建）、`tools/verify-elevated.ps1`（扩充）
**禁止修改**：`core/`、`collector/`、`web/`、`desktop/` 的任何业务代码。**发现 bug 要开 Issue，不许自己顺手修**——这会让「测试失败」和「代码被改」两件事混在一起，无法判断到底是哪个修好了。

**分层（先做这个）**
| 层 | 标记 | 依赖 | 环境 |
|---|---|---|---|
| L1 纯单元 | 无标记 | 全 mock | 任意机器，无需管理员 |
| L2 契约集成 | `@pytest.mark.requires_admin` | 真实 Sysmon / 服务 / 注册表 | 提权 Windows |
| L3 回放 | 无标记 | 仅文件 | 任意机器 |

L1 + L3 合计不少于全部用例的 70%。**L1 必须能在 DSH 沙箱内直接跑绿**。

**任务**
1. 补齐 19 条规则 × (正样本 + 负样本) 矩阵，写进 `docs/v2/rule-matrix.md`
2. 补 5 组边界用例：CmdScan 400 字符边界（399/400/401/4096/1MB）、GrantedAccess 取值与字面量等价、端口集合边界、1MB 输入下单规则 <100ms、空/None/非法 XML 不抛未捕获异常
3. 四个 P0 各至少 1 条回归用例，断言**副作用不存在**（`assert not os.path.exists(...)`），不是断言「没报错」
4. **反向验证**：逐个回滚四个 P0 的修复，确认对应测试变红，输出贴 `docs/v2/p0-reverse.md`
5. `tools/flaky-check.py`：全量连跑 20 次，输出一致性报告
6. 覆盖率门槛：整体 ≥85%，`core/rules_win.py` ≥95%、`core/receipts.py` ≥95%
7. 静态检查：`ruff check .`、`mypy core collector web` 均 0 error

**验收（必须贴命令与完整输出原文）**
```powershell
python -m pytest -m "not requires_admin" -q --strict-markers
python -m pytest -m "not requires_admin" --cov=. --cov-report=term-missing --cov-fail-under=85
ruff check .
mypy core collector web
python tools/flaky-check.py --runs 20
```

**完成定义（全部满足）**
- 第一条命令：**0 failed，skipped = 0**（有 skip 必须逐条说明，不接受「环境不允许」作为理由）
- 覆盖率达标，且 `Missing` 列里没有 `rules_win.py` / `receipts.py` 的业务分支
- 19 行矩阵全 ✅
- 四个 P0 正向挡住 + 反向变红，双份证据
- flaky 20/20
- `test-report.md` 六项齐全：完整输出、覆盖率表、与 S0 基线对比（测试数只增不减）、skipped 清单、flaky 结果、已知未测项

**绝对禁止**
- 用 `skip` / `xfail` / 注释断言 / `except: pass` 让测试变绿
- 写 `assert x is not None` 这类恒真断言
- `time.sleep` 等异步
- 删掉 v1 已有测试来提升覆盖率
- 为了测试通过去改业务代码（改了就说明这是 bug，开 Issue）

**卡住时**：某条测试在无特权环境测不了 → 标 `requires_admin` 并说明原因，**同时**在 `test-report.md` 的「已知未测项」里列出。不要静默跳过。

---

### 任务卡 S9 · 最终报告（HTML → PDF）

**你的唯一产出**：一条命令能从零生成 `docs/v2/Aegis-Immune-v2-报告.pdf` 的构建链路。

**背景（必读）**
- 需要汇总的产物全在 `docs/v2/`：`baseline/replay.json`、`replay-v2.json`、`coverage.txt`、`rule-matrix.md`、`p0-reverse.md`、`soak-report.md`、`pytest-L1.txt`、`pytest-L2.txt`
- 系统有 Edge（`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`），可无头模式转 PDF
- 项目本身有 Electron（`desktop/`），也可用 `printToPDF`

**允许修改**：`tools/build-report.py`（新建）、`docs/v2/report.html`（生成物）、`docs/v2/templates/`（新建）
**禁止修改**：任何业务代码、测试代码、其他人的报告文件（只读）

**任务**
1. `tools/build-report.py`：读上列产物 → 渲染单文件 HTML（CSS 内联）→ 调 Edge 无头转 PDF
2. 每条数据的来源写进 HTML 注释或脚注，便于核对
3. 打印样式按任务书 §5 的 S9.2 写：A4、`thead` 重复、行与代码块不跨页、每章另起页
4. 中文字体显式声明 `"Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC"`
5. 章节按 S9.4 的九节顺序，不要自己增删

**绝对要求**
- **数字必须来自文件，不许手敲**。发现某文件缺失就报错退出，不许用占位符生成一份看起来完整的报告
- 不许截图拼 PDF（文字要可选中、可搜索）
- 不许引外链 CDN，报告必须离线可渲染

**验收（贴命令与结果）**
```powershell
python tools/build-report.py            # 一条命令从零出 PDF
```
- 中文无方块乱码
- `Ctrl+F` 能搜到 `R17` 这类规则编号
- 长表格（19×2 矩阵、41 条回放）不被裁切，表头每页重复
- 页数 15–30 页，文件 < 20 MB
- 故意删一个输入文件再跑 → **必须报错退出**，不能静默生成

**完成定义**
PDF + `report.html` + `tools/build-report.py` 三者全部提交。只交 PDF 不算完成。

**卡住时**：Edge 无头转换出空白页或乱码 → 换 Electron `printToPDF`；两个都不行再报告，不要退回截图方案。

---

## 10. 启动语（第一条回复请照此开头）

> 已读取任务书。我先做三件事，做完就停，等确认：
>
> 1. 拉取仓库，确认 `HEAD` 与 §2.1 的基线一致（代码基线 `95606f2`；当前 main/v2 = `71d41b1`）；
> 2. 跑 S0 的三项基线（`pytest` / `-SelfTest` / `-ReplayXml`），把输出存到 `docs/v2/baseline/`，确认 `by_rule` 分布与 §2.4 一致；
> 3. 按 §0.4 拆出子任务（怎么拆你定），为每个子任务准备**自包含任务卡**（照 §9 的格式），并说明各自需要的权限（是否需要 `require_escalated`）。
>
> 另外先确认一件事：`v2/` 最终要过 **S8 单元测试**闸门（无特权环境 `skipped = 0`、19 条规则正负样本矩阵、四个 P0 反向验证），收尾要交 **S9 PDF 报告**（HTML 转 PDF，数据从测试产物自动生成）。如果你判断其中任一项在当前环境下做不到，**现在就说**，不要做到最后才说。
>
> 以上任一项与任务书不符，**先报告差异，不要继续执行**。

---

## 附录 A · AGENTS.md 骨架（放进 `v2/` 分支根目录）

```markdown
# Aegis-Immune v2 · 项目级指令

## 这个仓库在做什么
把 v1 的 PowerShell 实现重构为「Windows 服务化 Python 引擎 + Electron 客户端」，
功能等价优先，不新增功能，不修改检测语义。

## 目录
- `collector/`  Sysmon 事件订阅与规范化（S1）
- `core/`       规则引擎、收据链、CIV
- `service/`    服务宿主、自愈巡检（S3）
- `desktop/`    Electron 客户端（S5）
- `web/`        本地 HTTP 接口（S4 加固）
- `docs/v2/`    基线与验收报告

## 硬约束（摘要，详见 docs/v2/TASKBOOK.md）
1. 19 条规则的判定条件、正则、端口、名单逐字保持
2. 13 条已知绕过保持绕过，不在本阶段修复
3. 引擎是 Windows 服务（LocalSystem），**不是 Electron 的子进程**
4. Electron：nodeIntegration=false / contextIsolation=true / sandbox=true / CSP
5. 不自动更新；不用计划任务「最高权限」提权
6. 不推 main，不自行合并 PR
7. 测试不许虚绿：禁 `skip`/`xfail`/`except: pass`/恒真断言；无特权环境 `pytest -m "not requires_admin"` 必须 `skipped = 0`
8. 每个 PR 自带测试；测试失败先开 Issue，不许顺手改业务代码把测试修绿
9. 合入 main 前必须过 S8（单元测试）；项目收尾必须交 S9（PDF 报告）
10. 报告数据必须从测试产物自动生成，禁止手抄数字

## 提交规范
`[v2/Sx] 简述`；每个 PR 必含：变更清单 / 测试证据（命令+输出原文）/ 对比报告 / 已知未完成项

## 拿不准时
规则语义以 `computer/Sysmon-Collector.ps1` 为准；需要改变行为才能实现时，停下报告，不要自己选。
```

---

## 附录 B · 一次提权跑完全部验证的脚本骨架

```powershell
# tools/verify-elevated.ps1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$results = [ordered]@{}

# 1. 服务状态
$svc = Get-Service -Name AegisEngine -ErrorAction SilentlyContinue
$results.ServiceState = if ($svc) { "$($svc.Status)" } else { 'MISSING' }

# 2. 服务配置
$qc = sc.exe qc AegisEngine
$results.StartType = ($qc | Select-String 'START_TYPE').ToString().Trim()

# 3. Sysmon 通道可读
try {
    Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 | Out-Null
    $results.SysmonChannel = 'OK'
} catch { $results.SysmonChannel = "FAIL: $($_.Exception.Message)" }

# 4. 计划任务残留
$tasks = schtasks /query /fo LIST | Select-String 'Aegis'
$results.ScheduledTasks = if ($tasks) { $tasks.Count } else { 0 }

# 5. 端口监听（应仅 127.0.0.1）
$listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
          Where-Object { $_.LocalPort -eq 8808 }
$results.Listen = ($listen | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }) -join ';'

$results | ConvertTo-Json | Set-Content .\docs\v2\verify-elevated.json -Encoding UTF8
$results | Format-Table -AutoSize

# 6. L2 测试（S8 用，需加 -RunTests）
if ($RunTests) {
    python -m pytest -m "requires_admin" -q --strict-markers 2>&1 |
        Tee-Object -FilePath .\docs\v2\pytest-L2.txt
    $results.L2Pytest = if ($LASTEXITCODE -eq 0) { 'PASS' } else { "FAIL($LASTEXITCODE)" }
}
```

> 建议在脚本顶部加 `param([switch]$RunTests)`，这样一次提权既能做环境查验，也能跑完所有需要管理员的测试，避免反复弹 UAC。

一次 UAC 跑完，输出 JSON 存进仓库，作为 S3/S6/S8 的验收证据。


---

## 附录 C · 修订后的 S0 快速命令（95606f2）

```powershell
cd C:\Ops
git rev-parse --short HEAD           # 期望 71d41b1（文档提交；代码基线 95606f2）
python -m unittest discover -s tests -p "test_*.py" -q   # 期望 616 OK
powershell -NoProfile -File computer/Sysmon-Collector.ps1 -SelfTest   # 16/0
powershell -NoProfile -File computer/Sysmon-Collector.ps1 -ReplayXml tests/fixtures/sysmon-evasion-cases.xml
```

把最后一条的 JSON 保存为 `docs/v2/baseline/replay.json`；预期 `events=41`、`by_rule` 中 `R2:3`（其余同前）。

> 若实际输出与本节不一致，先停下报告，不要继续 S1。
