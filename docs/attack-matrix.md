# Aegis-Immune · 检测规则对抗矩阵（19 条规则修正版）

- 对应代码：`computer/Sysmon-Collector.ps1` 的 `$script:Rules`（19 条，commit `e1756b5` 及其后）
- 对应配置：`build/Aegis-VM-Validation-Kit-v1.4.8/tools/sysmon/aegis-sysmon.xml`
- 对抗验证：`tests/fixtures/sysmon-evasion-cases.xml`（41 个事件，逐条可回放）
- 回放命令：`pwsh -NoProfile -File computer/Sysmon-Collector.ps1 -ReplayXml tests/fixtures/sysmon-evasion-cases.xml`

> 说明：本矩阵与旧版"ATT&CK 命中矩阵"的差别在于多了两列——**已知规避**与**加固方向**。只写"我覆盖了 T1055"没有意义，要写"攻击者用哪种变体我抓不到、我打算怎么补"。
>
> **2026-12-20 v2 修复说明：** 本页仍是 v1 PowerShell 源码/历史审计矩阵。v2 Python 规则引擎已修复
> R2 `-e`、R3 `Invoke-RestMethod -OutFile`、R4 `reg.exe`/`sc.exe`、R5 盘根 Temp `.exe`、
> R13 带引号 `winrs.exe`，并调整了 R2 隐藏参数、R3 裸 curl、R19 系统目录/沙箱
> `Image is replaced` 的误报边界。当前证据见
> [`LOCAL-EVAL-DATASET.md`](LOCAL-EVAL-DATASET.md) 与
> [`FP-REVIEW-2026-12-20.md`](FP-REVIEW-2026-12-20.md)；v1 PowerShell 规则源本轮未同步修改。

---

## 一、规则 × 事件 × 对抗

| 规则 | 事件 | ATT&CK | 当前触发条件（摘要） | 已知规避（实测） | 加固方向 |
| --- | --- | --- | --- | --- | --- |
| R1 | 1 | T1059.001 / T1566 | 直接父进程属 Office/脚本宿主，子进程属脚本解释器 | WMI 拉起（父 `WmiPrvSE.exe`）；`Word → cmd → powershell` 两跳 | 改用祖先链判定，并对 `WmiPrvSE` 派生的解释器单独设规则 |
| R2 | 1 | T1059.001 / T1027 | 命令行含 `-enc`/`FromBase64String`/`IEX(`/`-w hidden` 等 7 个串 | `-e`（官方简写）；400 字符填充；`iex $x`（无括号） | 去掉 400 字符截断；对 PowerShell 用 `-e/-ec/-encodedcommand` 全别名；改用脚本块日志（4104）做语义匹配 |
| R3 | 1 | T1105 / T1071 | `DownloadString`/`certutil -urlcache`/`bitsadmin`/`curl http` | `Invoke-RestMethod -OutFile`；`certutil -decode`；`System.Net.Http.HttpClient` | 转向网络侧（事件 3/22）关联"下载 → 立即执行"行为链，而非依赖命令行关键字 |
| R4 | 1 | T1053.005 / T1547.001 | `schtasks /create`、`sc create`、`reg add …\Run` | `sc.exe create`、`reg.exe add`、`New-ItemProperty`、WMI `Win32_Service::Create` | 改用事件 13（注册表语义）+ 事件 1 的参数化解析（按 argv 而非整串匹配） |
| R5 | 11 | T1547.001 / T1055 | 敏感目录 + 可执行扩展名 | 落 `C:\ProgramData`、`C:\Users\Public` | 扩 FileCreate 订阅路径；按"写入 → 后续被执行"关联 |
| R6 | 3 | T1041 / T1571 | 9 个固定端口，且进程名不含 system/svchost/lsass/services | 进程改名 `svchost64.exe`；C2 走 443/8080/53 | 端口改白名单（只放行已知业务），进程名不参与判定；加入签名/路径校验 |
| R7 | 7 | T1055 / T1574.002 | `Temp`/`Downloads` 任意 DLL；`AppData`/`ProgramData`/`Users\Public` 中未签名或签名无效 DLL（白加黑可疑） | 签名有效或缺少 `Signed`/`SignatureStatus` 字段；Program Files 等安装目录未扩；宿主签名仍需智能体复核 | 2026-12-26 扩展 R7：采集用户可写路径，按被加载 DLL 的签名状态过滤新分支；v1 采集器仍需 `-IncludeImageLoad`；事件量增加，需实测 |
| R8 | 1 | T1562.001 | `Set-MpPreference -Disable`、`netsh advfirewall … off` 等 | 注册表写 `Windows Defender\DisableAntiSpyware`；`bcdedit /set` | 增加事件 13 对 Defender/防火墙注册表键的监控 |
| R9 | 1 | T1070.001 | `wevtutil cl`、`Clear-EventLog` | 直接删 `Security.evtx`；`Remove-EventLog` | 订阅事件 23/26（文件删除）+ 通道状态巡检（`Verify-SysmonIntegrity.ps1` 已有雏形） |
| R10 | 1 | T1490 | `vssadmin delete shadows` 等 | `wmic shadowcopy delete`；PowerShell `Win32_ShadowCopy.Delete()` | 增加 WMI 调用面；对卷影服务状态做资产巡检 |
| R11 | 1 | T1087 / T1033 | `net user`/`whoami /priv`/`nltest`/`dsquery` | `net1 user`（官方别名） | 按可执行文件哈希/签名判定，而非命令行子串 |
| R12 | 1 | T1003.001 | `procdump.*lsass`/`mimikatz`/`MiniDumpWriteDump` 等关键字 | 自写转储器，命令行无关键字 | 真正的抓手是 R17/R18（句柄与进程访问），关键字只能当辅助信号 |
| R13 | 1 | T1021 / T1569.002 | `psexec`/`wmic /node:`/`sc \\`/`Enter-PSSession` | Impacket `wmiexec.py`/`smbexec`/`atexec` 无关键字 | 转向事件 3 + 事件 1 的"远程创建 → 立即执行"关联；监控服务创建（7045） |
| R14 | 1 | T1218 | `regsvr32 /i:scrobj`/`mshta http`/`wmic process call create` | `mshta C:\Users\Public\a.hta`（本地） | 对 LOLBin 做"参数形态"判定（是否加载本地脚本、是否无签名组件） |
| R15 | 1 | T1564.001 / T1070.006 | `attrib +h +s`、`SetFileTime` 等 | `(Get-Item x).Attributes='Hidden,System'` | 转向事件 2（文件时间变更）与事件 11 的属性组合判定 |
| R16 | 13 | T1547.001 | 注册表自启动路径正则（Run/RunOnce/Winlogon/IFEO） | COM 劫持 `CLSID\{…}\InprocServer32`；`\Services\` 服务键 | 扩注册表监控面：CLSID、Services、Shell Folders、AppInit_DLLs |
| R17 | 8 | T1055.002 | 源在 Temp/Downloads，或目标属 lsass/winlogon/services/csrss | `C:\ProgramData` 源注入 `explorer.exe` | 源位置改为"非系统目录即可疑"，目标改为"非同类进程即可疑" |
| R18 | 10 | T1003.001 | 目标 lsass + `GrantedAccess` 正则 `0x1410/0x1010/0x10$` | `GrantedAccess=0x143a`（含读权限但不匹配正则） | 改为位运算判权（`acc & 0x10` 且 `acc & 0x1000`），不做字符串匹配 |
| R19 | 25 | T1055.012 | `TamperType` 含 replaced/locked for access | 未找到（Sysmon 25 类型有限） | 保持；补"篡改后进程无签名/映像路径不一致"的二次校验 |

---

## 二、采集面覆盖（配置层盲区）

| Sysmon 事件 | 是否订阅 | 消费规则 | 缺口 |
| --- | --- | --- | --- |
| 1 ProcessCreate | 全量 | R1–R4, R8–R15 | 量极大（163 MiB/h 的主因之一） |
| 2 FileCreateTime | 否 | R15 期望它，但未订阅 | 时间戳伪装不可见 |
| 3 NetworkConnect | 全量 | R6 | 缺目的端口白名单，误报与漏报并存 |
| 7 ImageLoad | 是（v2，Temp/Downloads + 用户可写目录） | R7 | v1 采集器仍默认不拉；2026-12-26 扩展用户可写路径用于白加黑检测，事件量需实测 |
| 8 CreateRemoteThread | 是（本次修复后） | R17 | — |
| 10 ProcessAccess | 仅 lsass | R18 | 其他注入目标不可见；`is` 精确路径易被变体绕过 |
| 11 FileCreate | 仅 4 个路径 | R5 | ProgramData/Public/Windows 落盘不可见 |
| 12/13/14 Registry | 仅 3 类路径 | R16 | Services/CLSID/AppInit 不可见 |
| 22 DnsQuery | 是 | **无** | 采集了没人用 |
| 23 FileDelete | 否 | — | 删日志/删工具不可见 |
| 25 ProcessTampering | 是 | R19 | — |
| 19/20/21 WmiEvent | **否** | — | T1546.003 WMI 订阅持久化完全不可见 |
| 6 DriverLoad | **否** | — | BYOVD（T1014/T1068）不可见 |
| 17/18 PipeEvent | **否** | — | 命名管道 C2 不可见 |
| 15 FileCreateStreamHash | **否** | — | ADS 藏载荷不可见 |
| 9 RawAccessRead | **否** | — | 直接读盘绕过文件锁不可见 |
| 5 ProcessTerminate | 否 | — | 进程被杀（含防御进程）不可见 |
| ArchiveDirectory | 未配置 | — | 主通道被清/被停时无副本 |

---

## 三、覆盖度怎么算才诚实

- 规则数：19 条，去重 ATT&CK 技术 23 项
- **有对照命中证据**：19/19（`sysmon-evasion-cases.xml` 里每条规则都有一发即中的对照事件）
- **有抗规避能力**：6/19（R2 部分、R5 部分、R16 部分、R17 部分、R18 部分、R19）
- **完全靠关键字、改个写法就失效**：13/19（见上表"已知规避"列）
- **采集层可观测**：13/26 个 Sysmon 事件类别，WMI/驱动/管道/ADS/RawAccessRead 全缺

建议把上面三行当季度指标跟踪：`规则数` 增长没有意义，`抗规避规则数` 和 `采集覆盖类别数` 才有。

---

## 四、验证流程（建议固化到 CI）

1. **回归**：`-ReplayXml tests/fixtures/sysmon-evasion-cases.xml`，断言"对照全命中、绕过全漏" —— 一旦某条绕过被修好，把它从"绕过"挪到"应命中"，用例即变成回归测试
2. **实机**：Windows VM 上跑 `Invoke-ARTValidation.ps1`（仓库已有），把回放用例里的手法真实执行一遍，比对告警产出
3. **红队**：`docs/Threat-Model-APT-红队推演.md` 的 5 条路径，每条至少给一条"能绕过现有规则"的 PoC，否则该路径的加固无法验收
