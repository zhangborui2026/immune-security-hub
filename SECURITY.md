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
