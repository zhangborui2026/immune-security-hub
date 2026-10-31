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

| ID | 事件 | 用途 |
| ---: | :--- | :--- |
| 1 | ProcessCreate | 进程创建（命令行、父进程、用户、完整性级别、哈希） |
| 3 | NetworkConnect | 网络连接（目标 IP / 端口） |
| 11 | FileCreate | 文件落盘（敏感目录写入） |
| 13 | RegistryValueSet | 注册表写入（启动项） |
| 22 | DNSQuery | DNS 查询（域名外联） |

## 检测规则（R1–R7）

| 规则 | 名称 | 判定逻辑 | 等级 | ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| **R1** | 可疑父进程派生脚本解释器 | Office / wscript / mshta / PDF 阅读器 派生 powershell、cmd、rundll32 等 | high | T1059.001 / T1566 |
| **R2** | 编码或混淆命令行 | `-enc`、`FromBase64String`、`IEX`、`-w hidden`、`::Load()` | high | T1059.001 / T1027 |
| **R3** | 下载执行或外联工具 | `DownloadString`、`certutil -urlcache`、`bitsadmin`、`curl http` | high | T1105 / T1071 |
| **R4** | 持久化注册行为 | `schtasks /create`、`Register-ScheduledTask`、`sc create`、`reg add ...\Run` | medium | T1053.005 / T1547.001 |
| **R5** | 敏感目录落盘 | 可执行文件写入 `\Startup\`、`\Tasks\`、`\Temp\`、`\Downloads\`、`AppData\Roaming\` | medium | T1547.001 / T1055 |
| **R6** | 非常规端口外联 | 非系统进程连接 22/23/445/3389/4444/5555/6379/9200/11211 | medium | T1041 / T1571 |
| **R7** | 从临时目录加载模块 | DLL 从 Temp / Downloads 加载 | medium | T1055 |

## 与免疫耐受的联动（降噪的关键）

这是本项目与其他 Sysmon 规则集的**差异点**：

告警产生前，先经过 `immune-tolerance.json` 白名单过滤：

1. **进程名**命中 → 抑制
2. **硬路径 / 路径前缀**命中 → 抑制
3. **命令行模式**命中 → 抑制

```powershell
# 告警前先过白名单
if (Test-ImmuneSuppressed -Event $Event -Immune $Immune) { $Stats.suppressed++; return @() }
```

效果：开发者机器上 VS Code、编译器、构建脚本产生的"看起来像攻击"的行为（大量进程派生、写 Temp、连非常规端口）**不会淹没真正的告警**。统计时会单独输出"白名单压制 N 条"。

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
| **真实 Sysmon 事件验证** | ⚠️ **未完成**：本机尚未安装 Sysmon，仅在合成事件上验证了规则逻辑 |
| 规则覆盖度 | 7 条规则，覆盖 ATT&CK 约 8 项技术；距阶段二 DoD（≥15 项）仍有差距 |
| 误报基线 | ⚠️ 未建立：需要真实环境运行 7 天以上做统计 |
| 性能基线 | ⚠️ 未建立：需要在生产负载下测量 CPU/内存开销 |

> **诚实说明**：这块是从"轮询"到"事件驱动"的**架构切换**和**规则引擎实现**，属于阶段二的第一步。
> 阶段二的完整 DoD（ATT&CK ≥ 15 项、误报 < 5%、CPU < 3%、测试覆盖率 ≥ 70%）仍需在真实 Sysmon 环境中继续验证。
