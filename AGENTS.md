# AGENTS.md — 给 AI 智能体的安装与操作说明书

> **读者是谁**：AI 编程智能体（DeepSeek Harness / WorkBuddy / Trae / Claude Code / Cursor 等）。
> **目标**：让一个不熟悉本项目的智能体，在没有人工逐步指点的情况下，把 Aegis-Immune 装好、验证通过、并能安全地日常操作。
> **人类读者**请读 [`Aegis-Immune-使用指南.pdf`](dist/materials/Aegis-Immune-使用指南.pdf) 或 [`docs/使用指南.md`](docs/使用指南.md)。

---

## 0. 一句话任务

在 Windows 10/11 机器上部署 Aegis-Immune（双沙箱免疫安全中枢），使其**检测、告警、自愈、白名单、控制台**五项能力可用，并输出一份可核验的验收报告。

---

## 1. 环境前置检查（缺一不可）

| 项 | 要求 | 检查命令 | 不满足时 |
| :--- | :--- | :--- | :--- |
| 操作系统 | Windows 10/11 | `[Environment]::OSVersion.Version.Major` ≥ 10 | 停止，告知用户不支持 |
| 权限 | 管理员 | `([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')` | 以管理员重开终端；不要强行降级运行 |
| PowerShell | 5.1+ | `$PSVersionTable.PSVersion` | 安装/切换到 Windows PowerShell 5.1 |
| 磁盘 | ≥ 500 MB 可用 | `Get-PSDrive C` | 清理后重试 |
| 网络 | 可选（仅克隆需要） | `git clone` 能通 | 用离线 zip 解压到 `C:\Ops` |
| 已装冲突软件 | 360/其他安全套件 | `Get-Process | ? ProcessName -match '360|ZhuDong'` | **先走第 7 节「冲突处置」**，不要直接装 |

> 管理员 + Windows + PowerShell 是本项目**唯一的硬依赖**。没有 Python 也能跑（控制台用系统 Python 或换纯命令行模式）。

---

## 2. 一键安装（首选路径）

```powershell
# 若已有代码目录：
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1

# 若从零开始：
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1 -RepoUrl https://gitee.com/zhangborui_2026/immune-security-hub.git
```

`Install-Aegis.ps1` 会顺序执行：**目录准备 → 检查权限 → 检查/安装 Sysmon（下载时验签）→ 部署 9 个组件与计划任务 → 注册 WatchdogSvc 服务 → 运行内置自测 → 验收检查 → 打开控制台（可选）**。
Windows 原生防护是可选项：只有显式传入 `-EnableNativeProtection`（或 `-StrictNativeProtection`）才会编排 Defender ASR/CFA/云保护/PUA/网络保护；默认不改 Defender。
它是**幂等**的：重复运行只会覆盖同名文件与任务，不会重复注册。

**成功判据（全部满足才算装好）**：

| # | 判据 | 命令 | 期望 |
| ---: | :--- | :--- | :--- |
| 1 | 守护进程在线 | `Get-CimInstance Win32_Process -Filter "Name='powershell.exe'"` 命令行匹配 Guardian/PopupBlocker/Monitor/Watchdog | 至少 3 个不同组件 |
| 2 | 计划任务已注册 | `Get-ScheduledTask \| Where-Object { $_.TaskName -match '^(Aegis\|Guardian\|PopupBlocker\|Monitor\|Watchdog\|Cleaner\|Honeypot)' }` | ≥ 8 个，State=Ready |
| 3 | Sysmon 服务运行 | `Get-Service Sysmon64` | Running |
| 4 | 白名单已加载 | `computer\Sysmon-Collector.ps1 -SelfTest` | 16/16 PASS |
| 5 | 检测可运行 | `computer\Sysmon-Collector.ps1 -Once -Minutes 5 -Quiet` | 输出「统计：采集 N 条 / …」且无异常 |
| 6 | 测试全绿 | `tests\Run-Tests.ps1` | 以实际输出的 Passed/Failed 为准，Failed 必须为 0 |
| 7 | 供应链完整 | `tools\New-Sbom.ps1 -Mode Verify` | 0 篡改 / 0 缺失 |
| 8 | 控制台可访问 | `C:\Ops\web\启动控制台.bat` → `http://127.0.0.1:8808` | 首页返回 200 |
| 9 | 原生防护（仅显式启用时验收） | `computer\Enable-NativeProtection.ps1` | 先预览；`-Apply` 后才改 Defender；未启用时验收报告记 SKIP |
| 10 | 自保护巡检 | `computer\Watchdog.ps1 -NoHeal` | 输出「自保护巡检：… 异常 0 项」 |

> 原生防护**默认只是预览**，不会静默改 Defender；`SubmitSamplesConsent` 仅在显式
> `-AllowSampleSubmission` 时才会被改。v2.0.5 不包含内核驱动，不能宣称防 `taskkill`。
> 自保护巡检的异常事件写入 `C:\Logs\SelfProtect.jsonl`。

---

## 3. 安装后的验收报告格式（必须按此输出给用户）

```markdown
## Aegis-Immune 安装验收报告
- 时间：<ISO8601>
- 主机：<hostname> / <OS 版本> / PowerShell <版本>
- 部署路径：C:\Ops

| 检查项 | 结果 | 证据 |
| :--- | :--- | :--- |
| 守护进程 | ✅ 3/4 | PID 列表 |
| 计划任务 | ✅ ≥8 个 | 任务名列表 |
| Sysmon | ✅ Running | 服务状态 |
| 自测 | ✅ 16/16 | 命令输出摘要 |
| 检测 | ✅ 采集 N 条 / 0 告警 | 统计行原文 |
| Pester | ✅ 以实际输出为准（Failed=0） | 结果行 |
| SBOM | ✅ 一致 | 校验摘要 |
| 原生防护 | ⏭ SKIP / ✅ | 未显式启用时记 SKIP |
| 自保护巡检 | ✅ 异常 0 项 | 命令输出摘要 |

未做/失败项及原因：<如实列出，不得省略>
后续建议：<如"开发目录加白：computer\Add-ImmuneTolerance.ps1 -Name <进程名>" >
```

---

## 4. 操作目录（按风险分级）

### 4.1 只读操作（可直接执行）

| 目的 | 命令 |
| :--- | :--- |
| 环境体检 | `tools\Demo-Aegis.ps1 -Quick` |
| 跑一次检测 | `computer\Sysmon-Collector.ps1 -Once -Minutes 15` |
| 只看统计 | `computer\Sysmon-Collector.ps1 -Once -Minutes 15 -Quiet` |
| 规则自测 | `computer\Sysmon-Collector.ps1 -SelfTest` |
| 读告警 | `Get-Content C:\Logs\Sysmon-Alerts.jsonl -Tail 50` |
| 查白名单 | `Get-Content C:\Ops\computer\immune-tolerance.json -Raw` |
| 完整性校验 | `tools\New-Sbom.ps1 -Mode Verify` |
| 回执链校验 | `tools\AI-CAP-Receipt.ps1 -Mode Verify` |
| 版本一致性 | `tools\Check-Version.ps1` |
| 跨平台检测（标准事件） | `python -m core.cli detect --events ev.jsonl`（退出码 2 = 有告警） |
| 回执链校验（跨实现） | `python -m core.cli verify-receipts --file docs\AI-CAP-receipts.jsonl` |
| 本地 CI | `tools\Run-Local-CI.ps1` |
| 自动查杀决策（只读） | `computer\Auto-Respond.ps1 -DecideOnly -SimulateAlerts <file>` |
| 查看 v1 自动查杀待确认 | `computer\Confirm-Quarantine.ps1 -List` |
| 读自动查杀日志 | `Get-Content C:\Logs\AutoRespond.jsonl -Tail 20` |
| 查看待确认处置 | Web/桌面「待确认处置」面板（`GET /api/response/pending`） |
| 读处置审计 | `Get-Content C:\ProgramData\Aegis-Immune\logs\response-audit.jsonl -Tail 20` |
| 原生防护现状（只预览） | `computer\Enable-NativeProtection.ps1` |
| 自保护巡检（只读） | `computer\Watchdog.ps1 -NoHeal` |
| 读自保护事件 | `Get-Content C:\Logs\SelfProtect.jsonl -Tail 20` |

### 4.2 需要用户确认后执行（会改系统状态）

| 目的 | 命令 | 确认要点 |
| :--- | :--- | :--- |
| 加白名单 | `computer\Add-ImmuneTolerance.ps1 -Name <进程名> -Category devTools` | 先 `-Preview` 看影响 |
| 撤销白名单 | `computer\Add-ImmuneTolerance.ps1 -Undo -Name <进程名>` | — |
| 开启原生防护（安全档） | `computer\Enable-NativeProtection.ps1 -Apply` | 改 Defender ASR/PUA/云保护/网络保护；首次会留下回滚状态 |
| 开启原生防护（严格档） | `computer\Enable-NativeProtection.ps1 -Strict -Apply` | 受控文件夹访问改为拦截，可能影响不常见软件 |
| 回滚原生防护 | `computer\Enable-NativeProtection.ps1 -Revert -Apply` | 恢复首次 Apply 前的快照 |
| 自保护巡检（会自愈） | `computer\Watchdog.ps1` | 会重建缺失计划任务、启用被禁用任务、拉起掉线服务 |
| 重启守护进程 | 控制台按钮 / `WatchdogSvc -Restart` | 会短暂中断监控 |
| 金丝雀轮换 | `computer\Rotate-Canaries.ps1 -Root D:\ -Count 6` | 会在目标盘生成诱饵文件 |
| 应急响应（演练） | `computer\Guerrilla-Response.ps1 -Phase Retreat -Target <进程> -WhatIf` | **先演练** |
| 自动查杀：冻结现场 | `computer\Auto-Respond.ps1 -Apply -ContainOnly` | 会挂起进程树；需用户同意 |
| 自动查杀：执行查杀 | `computer\Confirm-Quarantine.ps1 -Approve <id>` | 隔离文件+杀进程；必须用户确认 |
| 确认 v2 待处置项 | Web/桌面「待确认处置」→「确认执行」 | 会实际终止进程树/隔离文件；必须用户明确同意，禁止代点 |
| 拒绝 v2 待处置项 | Web/桌面「待确认处置」→「拒绝」 | 不执行任何动作 |
| 开启自动查杀 | 写 `computer\auto-respond.local.json`（enabled=true）+ 注册计划任务 | 先向用户说明流程与风险 |

### 4.3 禁止由智能体自行执行（必须人类明确同意）

| 操作 | 为什么 |
| :--- | :--- |
| `Guerrilla-Response.ps1` 不带 `-WhatIf` | 会挂起进程、断网、取证，影响系统 |
| `Uninstall-Aegis.ps1 -Confirm` | 会移除任务/服务，等于停用防护 |
| `Uninstall-Aegis.ps1 -Confirm -RemoveFiles` | 会删除 `C:\Ops` 与 `C:\Logs`，不可逆 |
| `Deep-Cleaner.ps1 -Execute` | 会真删文件 |
| 修改 `SYSTEM`/`SECURITY` 注册表、`bcdedit`、`netsh` 全局策略 | 可能影响启动与联网 |
| 卸载/停用 Sysmon | 会让检测失明 |
| `Auto-Respond.ps1 -Apply -AutoKill` | 跳过人工确认直接杀，违反"先询问"设计 |
| 点击/代替用户确认 v2 待确认处置 | 会真实终止进程或隔离文件；必须用户本人确认 |
| 对系统关键进程（lsass/csrss/winlogon/services/svchost）执行任何处置 | 会造成系统不稳定 |

> 判定原则：**只读随意；改系统先预览；不可逆必须先问人。**

---

## 5. 故障树（按顺序排查）

```
装完不对？
├─ 控制台打不开
│  ├─ 端口被占 → netstat -ano | findstr 8808；换 --port
│  ├─ 未装 Python → 用 `python --version` 检查；或直接用命令行模式
│  └─ 提示"未连接/只读视图" → 加 --ops-root C:\Ops
├─ 守护进程不足 4 个
│  ├─ 任务被禁用 → Get-ScheduledTask Aegis* 看 State，Enable
│  ├─ 脚本被杀 → 重跑 Install-Aegis.ps1（幂等）
│  └─ WatchdogSvc 未运行 → Get-Service WatchdogSvc；sc start
├─ Sysmon 不运行
│  ├─ 服务不存在 → Install-Aegis.ps1 会重装
│  ├─ 配置非法 → Sysmon64.exe -c tools\sysmon\aegis-sysmon.xml 看报错
│  └─ 通道过大 → Get-WinEvent -LogName ... | Measure；清理通道
├─ 检测 0 告警且 0 事件
│  ├─ Sysmon 未采 → 检查事件通道是否有数据
│  └─ 时间窗太短 → 用 -Minutes 30
├─ 告警太多（误报）
│  ├─ 开发目录未加白 → Add-ImmuneTolerance（先 -Preview）
│  └─ 阈值过严 → 调 Sysmon-Collector 顶部速率参数
└─ 白名单不生效（压制数长期 0）
   └─ 检查 Load-Immunity.ps1 是否被正确 dot-source（v1.4.4 已修）
```

---

## 6. 项目地图（给智能体快速定位）

| 路径 | 内容 |
| :--- | :--- |
| `Install-Aegis.ps1` | 一键安装（本说明书的入口） |
| `computer/Deploy-All.ps1` | 底层部署（9 组件 + 计划任务） |
| `computer/Enable-NativeProtection.ps1` | 原生防护编排（默认预览；`-Apply` 才修改 Defender；支持 `-Revert` 回滚） |
| `computer/Watchdog.ps1` | 自保护巡检（进程/任务/服务/Sysmon；异常写入 SelfProtect.jsonl） |
| `computer/Sysmon-Collector.ps1` | 检测引擎（19 规则 / 23 ATT&CK） |
| `computer/Load-Immunity.ps1` | 白名单加载库（可 dot-source） |
| `computer/Add-ImmuneTolerance.ps1` | 白名单生命周期（预览/加白/撤销） |
| `computer/Guerrilla-Response.ps1` | 应急响应（四阶段） |
| `computer/Auto-Respond.ps1` | 自动查杀控制端：挂起进程树→取证→写待确认（默认干跑） |
| `computer/Confirm-Quarantine.ps1` | 处置确认端：弹窗/列表/批准/拒绝 |
| `computer/auto-respond.json` | 自动查杀配置（仓库默认 enabled=false） |
| `computer/auto-respond.local.json` | 本机覆盖（不入库；enabled=true 表示本机启用） |
| `computer/Uninstall-Aegis.ps1` | 卸载（默认预览） |
| `web/console.py` | Web 控制台（标准库） |
| `tools/Demo-Aegis.ps1` | 只读演示 |
| `tools/Run-Local-CI.ps1` | 本地 CI（6 步） |
| `tools/Build-Release.ps1` | 打包 |
| `core/` | 跨平台内核（Python 零依赖）：models/policy/rules/receipts/store/cli |
| `adapters/windows/` | Sysmon XML/JSONL → 标准事件（只读采集，动作干跑） |
| `adapters/freebsd/` | audit(4)/BSM → 标准事件（Tier 2，复用 macOS 解析器） |
| `adapters/android/` | ADB 旁路 → 标准事件（Tier 3，未在真机验证） |
| `adapters/macos/` | OpenBSM → 标准事件（Tier 2 只读，未在真机验证） |
| `adapters/linux/` | auditd → 标准事件（解析已离线验证，真实采集待 Ubuntu） |
| `tests/` | 自动化测试（数量以 `tests\Run-Tests.ps1` 实际输出为准） |
| `docs/` | 使用指南 / 设计蓝图 / PRR / 红队推演 / AI-CAP / 自动查杀-游击战模式 |
| `C:\Logs\` | 运行日志与告警（jsonl） |

---

## 6.5 自动查杀（游击战模式）操作要点

**设计约束（不可违反）**：先控制 → 报告并询问人 → 同意后才查杀。禁止跳过询问直接杀。

| 问题 | 答案 |
| :--- | :--- |
| 默认开吗？ | 仓库默认 `enabled=false`；本机启用看 `computer\auto-respond.local.json` |
| 哪些规则会"可查杀"？ | R16（注册表自启/IFEO 劫持）、R19（进程篡改） |
| 哪些规则只冻结？ | R2（编码命令）、R3（下载执行）——误报率高，只挂起包围 |
| 处置前会留证据吗？ | 会：`C:\Ops\quarantine\auto\evidence_*\processes.csv` + `net-tcp.csv` |
| 文件去哪了？ | 隔离区 `C:\Ops\quarantine\auto\`，带 SHA256；可人工搬回 |
| 怎么查看待处理？ | `computer\Confirm-Quarantine.ps1 -List` |
| 怎么人工确认？ | `-Interactive`（弹窗）/ `-Approve <id>`（批准）/ `-Deny <id>`（保持冻结） |
| 日志在哪？ | `C:\Logs\AutoRespond.jsonl`（冻结/查杀/拒绝全记录） |
| 自动化任务？ | `AegisAutoRespond`（Interactive+Highest，每 20 分钟；保证弹窗能显示） |

**智能体安全规则**：

1. 不要自己 `-Apply` 去挂起/杀用户进程——先说明"将冻结哪个进程/影响是什么"，等用户同意；
2. 不要把 `auto-respond.json` 改成 `enabled=true` 后提交（仓库默认必须关闭；本机启用用 local 文件）；
3. 测试决策用 `-DecideOnly -SimulateAlerts`（不碰真实进程）；
4. 用户问"为什么杀我程序"时，先读 `AutoRespond.jsonl` 与隔离区，再回答，不要猜；
5. 隔离文件默认**保留**（可恢复），不要自动删除隔离区。

## 7. 冲突处置：机器上已装 360 或其他安全套件

1. **不要直接安装本项目**——两个安全软件会争夺内核入口。
2. 检测：`Get-Process 360Tray,ZhuDongFangYu,safesvr -ErrorAction SilentlyContinue`
3. 若存在：先让用户决定是否卸载；卸载走官方卸载器，再用 `computer/Remove-360Leftovers.ps1 -Phase PreReboot` + 重启 + `-Phase PostReboot` 清残留。
4. 装上本项目后，可启用 `computer/Deny-360Install.ps1 -Apply`（SRP 策略）阻止再次安装。
5. **任何情况下不要自动删用户下载目录里的文件**（如 `D:\360Downloads` 可能含个人数据）。

---

## 8. 输出与汇报约定

- 所有命令输出**保留原文关键行**（如「统计：采集 …」），不要改写数字。
- 失败时**贴出完整错误 + 已尝试的命令**，不要猜。
- 涉及不可逆操作，先输出「将要执行什么 / 影响范围 / 回滚方式」，等用户确认。
- 不要编造未执行的验证结果。**没跑就是没跑。**

---

## 9. 一句话给智能体

> 这个项目强调可复核：以 `tests\Run-Tests.ps1` 实际输出、CI 与 SBOM 校验结果为准，不用宣传数字代替证据。
> 你要做的不是"帮它变好"，而是**如实安装、如实验证、如实汇报**；
> 遇到不确定的破坏性操作，停下来问人。
