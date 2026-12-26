# Sysmon 事件驱动采集与行为规则引擎

> PRR 路线图「阶段二（3–6 个月）」的第一块实现：**从 WMI 轮询转向事件驱动检测**。
> 文件：`computer\Sysmon-Collector.ps1`

## 为什么做这个

PRR 报告（`Production-Readiness-Review.md` §9.3）把「实时事件采集」列为**差距等级：高**：

| 前 | 后 |
| :--- | :--- |
| WMI/CIM 轮询，秒级延迟 | 订阅 **Sysmon** 事件流，事件级实时 |
| 只看"当前有哪些进程" | 看"进程如何被创建、由谁派生、执行了什么命令行" |
| 文件名/路径黑名单 | **行为链检测**（父进程 + 命令行 + 网络 + 落点） |
| 无 ATT&CK 映射 | 每条告警带 **MITRE ATT&CK 技术编号** |

## 依赖：Sysmon

本模块读取 `Microsoft-Windows-Sysmon/Operational` 事件通道，需要先安装 Sysmon（微软官方 Sysinternals 组件，**内核驱动**）。

```powershell
# 安装（任选其一）
winget install Microsoft.Sysmon
# 或从 Sysinternals 下载 Sysmon.zip 后解压

# 部署（管理员权限）
sysmon64.exe -accepteula -i <配置文件.xml>
```

**配置建议**：使用社区成熟配置而非默认配置（默认配置事件量过少）：
- SwiftOnSecurity 的 `sysmonconfig-export.xml`
- 或 Sysmon-Modular（模块化，可按需开启）

> 未安装 Sysmon 时，本脚本会**优雅退出**并打印安装指引，不会影响其他组件。

## 采集的事件 ID

`-Once` 与 `-Follow` 共用同一份 ID 来源（`$script:CoreEventIds` / `$script:InjectionEventIds`，
见 `computer\Sysmon-Collector.ps1`），两条路径不再各自硬编码列表——此前 `-Once` 漏了 8/10/25，
导致 R17–R19 在生产计划任务下永远不可达（2026-11-27 修复）。

**核心事件**（`$script:CoreEventIds`，单次上限 `-MaxEvents` 默认 2000）

| ID | 事件 | 用途 | 依赖规则 |
| ---: | :--- | :--- | :--- |
| 1 | ProcessCreate | 进程创建（命令行、父进程、用户、完整性级别、哈希） | R1–R4、R8–R15 |
| 3 | NetworkConnect | 网络连接（目标 IP / 端口） | R6 |
| 11 | FileCreate | 文件落盘（敏感目录写入） | R5 |
| 13 | RegistryValueSet | 注册表写入（启动项） | R16 |
| 22 | DNSQuery | DNS 查询（域名外联） | 目前仅入库留证，暂无规则消费 |

**注入类事件**（`$script:InjectionEventIds`，单次上限 `-InjectionMaxEvents` 默认 500）

| ID | 事件 | 用途 | 依赖规则 |
| ---: | :--- | :--- | :--- |
| 8 | CreateRemoteThread | 远程线程创建（注入） | R17 |
| 10 | ProcessAccess | 进程内存访问（lsass 凭据） | R18 |
| 25 | ProcessTampering | 进程映像篡改 | R19 |
| 7 | ImageLoad | 模块加载（**v2 引擎默认采集**；v1 采集器需 `-IncludeImageLoad`） | R7 |

> 为什么分两批拉取：`ProcessAccess(10)` 事件量远高于进程创建。若两类 ID 混在一次
> `Get-WinEvent -MaxEvents N` 里，高频 ID 会把 1/3/11/13 挤出窗口——等于「补上 R17–R19，
> 丢掉 R1–R16」。核心事件与注入类事件各自限额后，互不挤占。

> R7 需要 ImageLoad(7)，而 ImageLoad 在普通主机上是事件量最大的一类（每次 DLL 加载一条）。
> 2026-12-19 起，v2 引擎默认 `include_image_load=true`，部署用 Sysmon 配置只收集
> `\Temp\` / `\Downloads\` 下的模块加载；v1 采集器仍以 `-Once -Minutes 20 -IncludeImageLoad`
> 显式开启。范围受限与事件量之间的取舍见 `docs/PRODUCTION-BLOCKERS-FIX-2026-12-19.md`。

## 检测规则（R1–R19）

19 条规则，去重后覆盖 **23 项 ATT&CK 技术**。规则定义以 `computer\Sysmon-Collector.ps1`
的 `$script:Rules` 为准，本表与之逐条对应（含依赖事件，便于验证时知道该开哪类采集）。

> **2026-12-20 注：** 本表与 v1 PowerShell 源码一致，本轮未改 v1。v2 Python 规则引擎
> `core/rules_win.py` 已修复 R2 `-e`、R3 `Invoke-RestMethod -OutFile`、R4 `reg.exe`/`sc.exe`、
> R5 盘根 Temp `.exe`、R13 `winrs.exe`，并收窄 R2 隐藏参数、R3 裸 curl、R19 系统目录/沙箱
> `Image is replaced` 的告警边界；详见 `docs/LOCAL-EVAL-DATASET.md`。

| 规则 | 名称 | 判定逻辑 | 等级 | ATT&CK | 依赖事件 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **R1** | 可疑父进程派生脚本解释器 | Office / wscript / mshta / PDF 阅读器 派生 powershell、cmd、rundll32 等 | high | T1059.001 / T1566 | 1 |
| **R2** | 编码或混淆命令行 | `-enc`、`FromBase64String`、`IEX`、`-w hidden`、`::Load()` | high | T1059.001 / T1027 | 1 |
| **R3** | 下载执行或外联工具 | `DownloadString`、`certutil -urlcache`、`bitsadmin`、`curl http` | high | T1105 / T1071 | 1 |
| **R4** | 持久化注册行为 | `schtasks /create`、`Register-ScheduledTask`、`sc create`、`reg add ...\Run` | medium | T1053.005 / T1547.001 | 1 |
| **R5** | 敏感目录落盘 | 可执行文件写入 `\Startup\`、`\Tasks\`、`\Temp\`、`\Downloads\`、`AppData\Roaming\` | medium | T1547.001 / T1055 | 11 |
| **R6** | 非常规端口外联 | 非系统进程连接 22/23/445/3389/4444/5555/6379/9200/11211 | medium | T1041 / T1571 | 3 |
| **R7** | 可疑模块加载（临时/用户目录/白加黑） | DLL 从 Temp / Downloads / AppData / ProgramData / Users\Public 加载；其中用户可写目录分支要求 `Signed=false` 或 `SignatureStatus` 非 Valid（需 `-IncludeImageLoad`） | medium | T1055 / T1574.002 | 7 |
| **R8** | 防御能力削弱 | 关实时防护 / 加排除路径 / 关防火墙 / 停安全服务 / 放宽执行策略 | high | T1562.001 | 1 |
| **R9** | 日志与痕迹清除 | `wevtutil cl`、`Clear-EventLog`、`fsutil usn deletejournal` | high | T1070.001 | 1 |
| **R10** | 破坏系统恢复能力 | `vssadmin delete shadows`、`wbadmin delete`、`bcdedit recoveryenabled no` | high | T1490 | 1 |
| **R11** | 账号与主机发现 | `net user/group/view`、`whoami /priv`、`nltest`、`dsquery` | medium | T1087 / T1033 | 1 |
| **R12** | 凭据转储迹象 | `procdump lsass`、`comsvcs.dll MiniDump`、`sekurlsa`、`mimikatz` | high | T1003.001 | 1 |
| **R13** | 远程执行与横向移动 | `psexec`、`wmic /node:`、`winrs -r:`、`sc \\`、`Enter-PSSession` | medium | T1021 / T1569.002 | 1 |
| **R14** | 代理执行（系统白名单程序） | `regsvr32 /i:scrobj.dll`、`rundll32 javascript:`、`mshta http`、`wmic process call create` | high | T1218 | 1 |
| **R15** | 隐藏属性或时间戳伪装 | `attrib +h +s`、`SetFileTime`、`timestomp` | low | T1564.001 / T1070.006 | 1 |
| **R16** | 注册表自启动写入 | Run/RunOnce、Winlogon Shell/Userinit/Notify、Explorer\Run、IFEO Debugger | high | T1547.001 | 13 |
| **R17** | 远程线程注入 | 非常规来源向高价值进程（lsass/winlogon/services/csrss）建远程线程 | high | T1055.002 | 8 |
| **R18** | lsass 内存访问 | 非系统组件以读取类 GrantedAccess 打开 lsass | high | T1003.001 | 10 |
| **R19** | 进程篡改（Process Tampering） | Image is replaced / locked for access / hollowing | high | T1055.012 | 25 |

## 与免疫耐受的联动（降噪的关键）

这是本项目与其他 Sysmon 规则集的**差异点**：

告警产生前，先经过 `immune-tolerance.json` 白名单过滤。**2026-11-14 起，白名单按"路径 / 命令行"，不按"进程名"整体放行**：

1. **进程名**命中 → 抑制（但 `powershell` / `pwsh` 已从进程名白名单移除，见下）
2. **硬路径 / 路径前缀**命中 → 抑制
3. **命令行模式**命中 → 抑制

**PowerShell 专用规则（修复 R2 盲区）**：事件进程是 `powershell` / `pwsh` 时，必须同时满足：

- 镜像路径是标准系统路径：`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`（或 SysWOW64 对应路径）；
- 命令行命中 `cmdlinePatterns` 中登记的本项目受管脚本模式（`*C:\Ops\computer\*.ps1*` 等）。

**R2 高置信优先**：`-EncodedCommand` / `FromBase64String` / `IEX` / `Invoke-Expression` / `::Load(` 等强特征，
在脚本宿主（powershell/pwsh/cmd/mshta/wscript/cscript）上即使命中白名单也**不压制**，直接由 R2 告警；
仅 `-WindowStyle Hidden` 不算强特征（避免 Aegis 自身计划任务噪声）。

```powershell
# 告警前先过白名单；R2 强特征先于白名单（仅脚本宿主）
if ($Immune -and -not $r2Strong -and (Test-ImmuneSuppressed -Event $Event -Immune $Immune)) {
    $Stats.suppressed++; return @()
}
```

效果：开发者机器上 VS Code、编译器、构建脚本产生的"看起来像攻击"的行为（大量进程派生、写 Temp、连非常规端口）**不会淹没真正的告警**；Aegis 自身的 `-File C:\Ops\...` 计划任务也不会刷屏，但编码/隐藏窗口的 powershell 会正常告警。统计时会单独输出"白名单压制 N 条"。

> 详细设计、前后对比与加白指引见 `docs/降噪与误报.md`；对应回归测试见
> `tests/Sysmon-Collector.Tests.ps1` 的「R2 白名单盲区回归（2026-11-14）」。

## 输出格式

`C:\Logs\Sysmon-Alerts.jsonl`，每行一条 JSON：

```json
{
  "ts": "2026-11-01T00:31:02.1234567+08:00",
  "rule": "R1",
  "ruleName": "可疑父进程派生脚本解释器",
  "level": "high",
  "technique": "T1059.001 / T1566",
  "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "parent": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
  "cmdline": "powershell.exe -nop -w hidden -enc ...",
  "detail": "父进程 WINWORD.EXE 派生脚本宿主 powershell.exe",
  "pid": "5512",
  "parentPid": "2244"
}
```

## 使用方法

```powershell
# 1) 规则自测（无需安装 Sysmon，用 8 个合成事件验证检测逻辑）
.\Sysmon-Collector.ps1 -SelfTest

# 2) 单次检测（回溯最近 30 分钟，适合计划任务）
.\Sysmon-Collector.ps1 -Once -Minutes 30

# 3) 持续订阅（增量拉取，2 秒间隔，Ctrl+C 退出）
.\Sysmon-Collector.ps1 -Follow
```

**控制台入口**：打开 Web 控制台 → 「事件驱动告警（Sysmon）」→ 点「运行检测」，结果直接显示在表格中（等级 / 规则 / ATT&CK / 详情）。

**建议的计划任务**（每 15 分钟一次）：

```powershell
schtasks /Create /TN "AegisSysmonDetect" /SC MINUTE /MO 15 /RL HIGHEST /F `
  /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Ops\computer\Sysmon-Collector.ps1 -Once -Minutes 20 -Quiet"
```

## 自测结果

```
PASS  Word 派生 PowerShell（应命中 R1）
PASS  编码命令行（应命中 R2）
PASS  下载执行（应命中 R3）
PASS  持久化注册（应命中 R4）
PASS  Temp 落盘 exe（应命中 R5）
PASS  非常规端口外联（应命中 R6）
PASS  白名单压制（不应命中）
PASS  正常办公行为（不应命中）
自测结果：8 通过 / 0 失败（共 8 项）
```

## 当前状态与已知限制

| 项 | 状态 |
| :--- | :--- |
| 规则引擎 | ✅ 已实现，自测 8/8 通过 |
| 免疫耐受联动 | ✅ 已实现 |
| 控制台集成 | ✅ 已接入（表格式告警面板 + 一键检测） |
| **真实 Sysmon 事件验证** | ✅ **已完成**：本机安装 Sysmon v15.22，实测采集 701 条事件、命中 9 条告警，**全部为真报**（详见下节） |
| 规则覆盖度 | 7 条规则，覆盖 ATT&CK 约 8 项技术；距阶段二 DoD（≥15 项）仍有差距 |
| 误报基线 | ⚠️ 未建立：需要真实环境运行 7 天以上做统计 |
| 性能基线 | 🟡 初步数据：单次处理 701 条事件耗时 8.4s（约 12.3 ms/条，含规则引擎）；待补 CPU/内存占用基线 |

## AMSI 误判与处置（重要工程记录）

规则跑通后遇到一个**只有在真机上才会暴露**的问题：

| 阶段 | 现象 | 处置 | 结论 |
| :--- | :--- | :--- | :--- |
| 1 | 脚本无法运行：`This script contains malicious content and has been blocked by your antivirus software` | 查 Defender 日志（事件 1116） | 被判定为 `TrojanDownloader:PowerShell/CobaltStrike.A!ibt` |
| 2 | 尝试**字符串拼接**规避（`'mimi' + 'katz'`） | 逐批拼接了 20+ 关键字 | **方案被否决**：可维护性崩塌、易漏、属于"奇技淫巧"，且随时可能被下一次签名更新再命中 |
| 3 | 尝试**base64 存储正则** | 生成器 + 运行时解码 | 同样被否决：规则不可读、无法审计，违背开源项目的基本原则 |
| 4 | **最终方案：正规化 + 窄范围排除** | 规则改回明文可读正则；`C:\Ops` 登记为 Defender 排除目录（`Maintain-DefenderExclusion.ps1`，可撤销、有审计日志、已在 `SECURITY.md` 登记 E-001） | ✅ 采纳：代码可读、行为可审计、风险受控 |

**为什么这条记录值得保留**：
"怎么绕过杀软"不是本事，**"如何在不牺牲可维护性与安全边界的前提下，让一个自带攻击特征的安全工具正常运行"**才是工程问题。
最终选择是：**代码保持透明可审计，例外显式登记，范围尽可能窄，随时可撤销**。

> 附：本项目的 R8 规则（T1562.001 防御削弱）会检测 `Add-MpPreference -ExclusionPath` 行为。
> 执行排除维护脚本时 R8 会告警一次——这是**预期行为**，说明检测有效，而非误报。
## 实测记录（2026-11-01）

### 部署

| 项 | 值 |
| :--- | :--- |
| Sysmon 版本 | v15.22（Sysinternals 官方） |
| 服务 | `Sysmon64` — Running / Automatic |
| 驱动 | `SysmonDrv` 已加载 |
| 事件日志上限 | 128 MB（`wevtutil sl ... /ms:134217728`，避免占用过多磁盘） |
| 配置 | 目的性配置 `aegis-sysmon.xml`：仅采集 ProcessCreate / NetworkConnect / 敏感目录 FileCreate / Run 键 RegistryEvent |

### 首轮实测暴露的 4 个缺陷（已修复）

真实事件一跑，规则立刻暴露出误报，这正是"只有在真实数据上才能发现问题"：

| # | 缺陷 | 现象 | 修复 |
| :--- | :--- | :--- | :--- |
| D1 | 时间戳序列化错误 | 告警里 `ts` 变成 `/Date(1793464157970)/`（PS 5.1 的 DateTime 序列化格式），其他工具无法解析 | 统一转 ISO 8601 `2026-11-01T00:29:17` |
| D2 | 命令行规则全量匹配 | 我们自己的长命令行（含脚本正文）中出现的 `schtasks`、`-w hidden` 触发 R2/R4 **误报** | `CmdScan` 只取命令行**前 400 字符**参与规则判定 |
| D3 | PowerShell 运行时噪声 | `__PSScriptPolicyTest_*.ps1` 被 R5 判为"敏感目录落盘" | R5 显式排除该模式 |
| D4 | 告警日志膨胀 | 单条告警携带整段脚本，文件迅速膨胀 | 存储时命令行截断至 600 字符 |

### 修复后结果

```
自测（合成事件）：8 通过 / 0 失败

真实检测（-Once -Minutes 10）：
  采集 701 条事件 / 命中 9 条告警 / 白名单压制 0 条 / 耗时 8448 ms

告警全部为真报：
  [HIGH]   R2  powershell.exe -NoProfile -w hidden -Command "exit 0"
  [MEDIUM] R4  schtasks.exe /Create /TN AegisBenignTest /TR "cmd.exe /c exit" /SC ONCE ...
  [MEDIUM] R5  aegis_benign_test.exe 写入 Temp
```

**误报处置结果**：修复前同样的测试行为会产生 10+ 条告警，其中大半是本机开发工具链造成的噪声；修复后 **0 条误报**。

### 仍待完成

| 项 | 说明 |
| :--- | :--- |
| 误报率基线 | 需在生产负载下连续运行 7 天，统计真实误报率 |
| ATT&CK 覆盖 | 当前 8 项技术，距阶段二 DoD（≥ 15 项）仍需补规则 |
| 白名单压制验证 | 本次测试中压制计数为 0（测试进程未命中白名单），需在开发机日常使用中验证 |
> **诚实说明**：这块是从"轮询"到"事件驱动"的**架构切换**和**规则引擎实现**，属于阶段二的第一步。
> 阶段二的完整 DoD（ATT&CK ≥ 15 项、误报 < 5%、CPU < 3%、测试覆盖率 ≥ 70%）仍需在真实 Sysmon 环境中继续验证。
