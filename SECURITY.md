# 安全策略（Security Policy）

## 支持的版本

| 版本 | 支持状态 |
| :--- | :--- |
| v1.2.x | ✅ 活跃维护 |
| < v1.2 | ❌ 不再维护 |

## 报告漏洞

**请勿通过公开 Issue 报告安全漏洞。** 请发送邮件至 `m13899938033@163.com`，并包含：

- 影响组件（Guardian / PopupBlocker / Monitor / Cleaner / Watchdog / gdrive-immunity / 服务端）；
- 复现步骤与 PoC；
- 影响范围（本地提权 / 绕过白名单 / 持久化 / 证据破坏）。

我们会在 **72 小时内**确认，并在修复后致谢。

## 设计层面的已知边界（视为特性而非漏洞）

- 白名单基于路径 + 命令行，**不依赖进程名**；
- 默认 `RansomAutoKill=false`（仅告警，不自动查杀）；
- 免疫耐受清单以 Git 为唯一审计源，手改 JSON 会被 FIM 自动还原。

## 安全基线

- 不提交任何密钥、令牌、`.env`、日志；
- `.gitignore` 已排除 `*.key` / `*.pem` / `*.ppk` / `tools/`（NSSM 等本地二进制）；
- 服务端（server/）与本地（computer/）为**物理隔离**的两套沙箱。
## 已知例外登记（Known Exceptions）

以下例外经评估后主动登记，长期接受审计，不视为缺陷。

### E-001 · Windows Defender 目录排除 `C:\Ops`

| 项 | 内容 |
| :--- | :--- |
| 类型 | 防病毒扫描排除（AV Exclusion） |
| 范围 | **仅目录** `C:\Ops`（不含磁盘根、不含系统目录） |
| 登记日期 | 2026-11-01 |
| 审计日志 | `C:\Logs\DefenderExclusion.log` |
| 维护脚本 | `computer\Maintain-DefenderExclusion.ps1`（`-Apply` / `-Revert` / `-Status`） |
| 复审周期 | 每季度，或每次大版本发布前 |

**为什么需要**：本项目的检测规则文件内必然包含 `mimikatz`、`IEX`、`WebClient` 等黑客工具特征串。
这些字符串是**检测目标**（用于匹配恶意命令行），不是执行动作。但 Windows Defender 的 AMSI
会把含这些串的脚本判为 `TrojanDownloader:PowerShell/CobaltStrike` 并拒绝加载，导致防御系统自身无法运行。
商业 EDR 同样要求客户为其安装目录添加 AV 排除——这是行业惯例，不是特权。

**风险与限制**：

- 排除后，写入 `C:\Ops` 的文件不再被 Defender 实时扫描。攻击者若能把恶意文件写入该目录并执行，可绕过防病毒。
  缓解：`C:\Ops` 仅管理员可写；`Verify-ImmuneTolerance.ps1` 对目录做完整性监控；日志留存。
- **未**排除 `powershell.exe` 进程。排除进程会关闭全机 PowerShell 扫描（等于给攻击者打开 T1562.001 后门），
  该选项需显式 `-IncludePowerShell` 才会启用，本机未启用。
- 本项目自身的 R8 规则会检测 `Add-MpPreference -ExclusionPath` 行为（T1562.001）。执行维护脚本时
  R8 会触发一次告警，属预期现象——请在审计日志中核对后视为已知事件。

**撤销方式**：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\computer\Maintain-DefenderExclusion.ps1 -Revert
```
## R5 上下文降噪（Contextual Noise Reduction）

R5（敏感目录落盘）是误报重灾区：开发机的编译、解压、下载、IDE 临时文件会持续在与敏感目录同名的路径下写入可执行文件。
**实测优化前：10 分钟窗口产生 51 条 R5 告警，误报率约 89%**——真告警被淹没，等于没有防护。

因此 R5 采用两级上下文降噪：

### 一、路径白名单（放行"高噪声但低风险"目录）

| 白名单目录 | 理由 |
| :--- | :--- |
| `%TEMP%` / `%TMP%` / `C:\Windows\Temp` | 编译器、解压工具、安装包的默认临时区 |
| `%LOCALAPPDATA%\Temp`、`INetCache`、`Packages` | 浏览器与 UWP 缓存 |
| `%USERPROFILE%\Downloads` | 用户主动下载目录 |
| `C:\Ops\tools`、`C:\Ops\web\data` | 本项目自带工具与运行数据 |

**保持零容忍的位置**：`\Startup\`、`\Tasks\`——这两个目录是持久化的执行链关键点，任何可执行文件落盘都必须告警。

### 二、速率限制（抑制同一行为的刷屏）

| 项 | 规则 |
| :--- | :--- |
| 窗口 | 5 分钟 |
| 阈值 | 同一维度超过 10 次 |
| 聚合维度 | ① 父进程（进程类事件） ② 目标目录（文件创建事件，因 FileCreate 无父进程字段） ③ 目标文件/映像（兜底） |
| 超阈值行为 | 不再逐条输出，改为**一条低危汇总**："已进入静默模式" |

日志中的 `统计：… 速率抑制 N 条` 可核验抑制数量；静默汇总条目 `level=low`、`ruleName` 带"（已进入静默模式）"后缀，便于与真实告警区分。

### 效果

**实测（同机、20 分钟窗口）**：

| 指标 | 数值 |
| :--- | ---: |
| Sysmon FileCreate 事件总数 | 1,373 条 |
| 其中写入 `D:\Temp\`（白名单放行） | **1,150 条** |
| 优化前：10 分钟内由 `D:\Temp` 产生的 R5 告警 | 51 条 |
| 优化后：由 `D:\Temp` 产生的 R5 告警 | **0 条** |
| 其中写入 Startup / Tasks / Roaming | 2 条 → **仍逐条告警** |

结论：**噪声被抑制，关键检测面未削弱**。速率限制另行验证——同目录连续落盘 15 次，输出 10 条 + 1 条"已进入静默模式"低危汇总，`统计：… 速率抑制 10 条`。
## 红队推演与检测源完整性（Self Red-Team）

本项目主动以定向 APT 视角对自身建模，推演 5 条攻击路径并逐条给出加固与残余风险，详见
[`docs/Threat-Model-APT-红队推演.md`](docs/Threat-Model-APT-红队推演.md)。

已落地的两项关键加固：

| 加固 | 脚本 | 说明 |
| :--- | :--- | :--- |
| 检测源完整性 | `computer/Verify-SysmonIntegrity.ps1` | 比对 Sysmon **配置哈希 / 二进制哈希 / 服务与驱动状态 / 事件通道是否被禁用 / 注册表服务参数**；首次 `-Init` 建基线，之后任何漂移即告警（`C:\Logs\SysmonIntegrity.jsonl`）。计划任务 `AegisSysmonIntegrity` 每 30 分钟执行 |
| 金丝雀反侦察 | `computer/Rotate-Canaries.ps1` | 每小时轮换时随机化 **文件名 / 大小(1–10MB) / 文件头 Magic / 修改时间**，避免被勒索软件的"反蜜罐"逻辑按统计特征跳过 |

**已知限制**：Sysmon 的"内存中配置被篡改"无法通过上述哈希发现（哈希只能证明磁盘文件未变）；
对抗内存注入需 HVCI / WDAC，本机 `VirtualizationBasedSecurityStatus=0`，**内核隔离尚未启用**，已登记为路线图项。
