<p align="center">
  <img src="assets/aegis-logo-readme.svg" width="340" alt="Aegis-Immune logo">
</p>

<h1 align="center">Aegis-Immune</h1>

<h3 align="center">双沙箱免疫安全中枢 · Immune Security Hub (ISH)</h3>

<p align="center"><strong>分层 · 特异 · 自愈 · 有记忆 · 可审计</strong></p>

<p align="center">
  <a href="https://microsoft.com/powershell"><img src="https://img.shields.io/badge/PowerShell-5.1-5391FE?logo=powershell&logoColor=white" alt="PowerShell 5.1"></a>
  <a href="https://www.microsoft.com/windows"><img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?logo=windows&logoColor=white" alt="Windows 10/11"></a>
  <a href="#"><img src="https://img.shields.io/badge/Architecture-Dual--Sandbox-8A2BE2" alt="Dual-Sandbox"></a>
  <a href="https://github.com/zhangborui2026/immune-security-hub/actions"><img src="https://img.shields.io/badge/tests-CI%20results-informational" alt="Test results in CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="Apache-2.0"></a>
</p>

<p align="center"><strong>当前 v2.0.5</strong> · Apache-2.0 · Windows 10/11 已验证 · Linux 已验证 · macOS / Android / FreeBSD 分级适配</p>

> **数据口径**：测试数量会随提交变化，本 README **不固化滚动测试总数**。当前结果以目标提交的 CI 日志和下方“测试”命令的实际输出为准。带日期/报告的评测、压测和发布记录属于历史口径，不代表当前分支。

## 实战数据（2026-11，真实日志）

> **单月诱捕 33 万次公网攻击；本机完成 6 次高危处置演练。** 数据来自真实蜜罐与 Sysmon 日志，口径如实：服务器月报覆盖 20/30 天（11-01~11-20，330,842 事件）；6 次为自建演练样本，不是真实木马；R-360 误报已修复。

- **服务器蜜罐**：220,222 次攻击（99.6% 打在 SSH 伪装端口 2222），单日峰值 38,389，Top1 攻击源 `139.162.171.111` 单月 37,693 次；
- **本机处置**：6 次高危处置全链路演练（挂起 → 弹窗询问 → 隔离 → 提取 SHA256 → AI-CAP 回执），能力真实可用；
- **降噪**：R-360 的 225 条告警经取证为误报（华硕签名 `IOMap64.sys` + 360 卸载残留 `ScanCache`），已改为"仅变化才告警"；R14 的 WPS `regsvr32` 已确认正常并加入 `trustedProxy` 白名单；
- **情报联动**：服务器月报 Top20 攻击源已同步 Windows 防火墙入站/出站阻断（"云端挨打，本地拉黑"，可一键回滚）；分析见 [`server/攻击日报/月报/攻击面分析-2026-11.md`](server/攻击日报/月报/攻击面分析-2026-11.md)；
- **CIV 受控根除**：持久化（注册表/服务/计划任务）先备份再删、内存靶向（挂起→Dump→SHA256→强杀）、`-RollbackEradication` 回滚、本地哈希黑名单；内核级见 [微PE 离线根除指南](docs/PE-Eradication-Guide.md)。
- **报告**：`docs/ppt/Aegis-月度安全态势感知报告-2026-11.pptx`。

---

## 目录

- [一句话](#一句话)
- [响应模型](#响应模型)
- [它是什么，不是什么](#它是什么不是什么)
- [v2.0.5 更新](#v205-更新2026-12-26)
- [v2.0.4 更新](#v204-更新2026-12-20)
- [3 步跑起来](#3-步跑起来)
- [下载与发布状态](#下载与发布状态2026-12-26)
- [v2.0.4 发布时验证](#v204-发布时验证历史记录2026-12-20)
- [常用操作](#常用操作)
- [核心能力](#核心能力)
- [和别的方案比](#和别的方案比)
- [效果展示](#效果展示)
- [架构](#架构)
- [组件清单](#组件清单)
- [平台支持](#平台支持)
- [可核验证据](#可核验证据)
- [Benchmark](#benchmark)
- [控制台](#控制台)
- [测试](#测试)
- [工程化与治理](#工程化与治理)
- [文档导航](#文档导航)
- [目录结构](#目录结构)
- [安全边界](#安全边界)
- [FAQ](#faq)
- [贡献 / 致谢 / License](#贡献--致谢--license)

---

## 一句话

> **把人体免疫系统，装进你的电脑。**
> 分层防御、特异性识别、免疫自稳、免疫记忆——且**绝不"免疫失调"**（宁可漏报，不可误杀）。

## 响应模型

```
检测 → 智能体自动分析（关联上下文、给出结论） → 结论确定后先通知用户
     → 用户确认 → 直接查杀 / 隔离（确认后不再做二次干跑）
```

- **未确认不执行破坏性动作**：查杀、隔离、断网这类不可逆动作，必须由用户确认；
- 智能体负责"分析到结论、把结论讲清楚"，不替用户拍板；结论不确定时只提醒，不动手；
- 确认之后的执行**不再二次干跑**，避免"已经确认了还在演练"的拖沓；
- 标记为"规则级只告警"的规则（如自动查杀里的中/低危规则）仍是例外，按规则本身执行。

> **当前实现状态（v2.0.5）**：`AegisEngine` 已把 high/medium 检测告警自动送入智能体分析，恶意候选进入“待确认处置”，用户确认后才终止进程/隔离文件；AI 不可用时高等级规则与 R7 按规则降级。v1 的 `computer/auto-respond.json` 仍是 `enabled=false`、`Auto-Respond.ps1` 默认 dry-run。两套链路适用范围不同，不能合并描述成“已自动查杀”。


## 它是什么，不是什么

| | 内容 |
| :--- | :--- |
| **是** | 个人/小团队可自托管、可审计、可回滚的**终端安全体系**：检测 + 降噪 + 自愈 + 蓝队加固 + 控制台 |
| **是** | 开源（Apache-2.0）、单机可跑、不依赖云、白名单与规则变更都走 Git |
| **不是** | 独立杀毒引擎 / 云查杀 / EDR 替代品；当前版本调用系统 Defender 做扫描与查杀，不自建病毒库 |
| **不是** | "绝对防御"：不承诺对抗 root/管理员级对手（Sysmon/auditd 可被管理员停用） |
| **不是** | 无确认的自动处置工具：目标流程是**检测 → 智能体自动分析 → 结论确定后通知 → 用户确认 → 直接查杀/隔离**；未确认不执行破坏性动作 |

---

## v2.0.5 更新（2026-12-26）

- **检测后的用户态处置**：`AegisEngine` 把 high/medium 告警自动送入 AI 分析；AI 不可用时高等级规则与 R7 规则降级；恶意候选进入 Web/桌面“待确认处置”，用户确认后才终止进程树/隔离文件，审计写 `response-audit.jsonl`。未确认不执行；这不是执行前阻断。
- **自保护与安装**：独立 `AegisWatchdog` 服务、SCM 恢复、重启熔断与安装失败回滚；不包含内核自保护，不承诺防 `taskkill`。
- **雪豹（陈卓）的 PR !6 新贡献并入**：Windows 原生防护编排（ASR/CFA/云保护/PUA/网络保护）、Watchdog 自保护巡检、组件降级修复、AMSI 安全的 v1 规则字符串与可选 `.ps1` 扩展开关已合并。合并后的 v1 `Sysmon-Collector.ps1 -SelfTest` 在本机 **16 通过 / 0 失败**；AMSI 修复前该脚本会被拒绝解析。原生防护默认仍为预览式/显式启用，样本上报仍需显式开关，避免安装时静默改 Defender。**v1 `Invoke-CIVResponse.ps1` 在本机仍被 AMSI 拦截，`CIV.Tests.ps1` 因此失败；不要自行加全机 `.ps1` 排除。**
- **R7**：白加黑 DLL 加载检测（Sysmon EID 7 Signed/SignatureStatus）。
- **发布状态**：已生成 **未签名** v2.0.5 安装器并发布到 GitHub Release；Gitee Release 只放源码包。干净机安装/升级/卸载复测尚未执行，CIV 脚本的 AMSI 拦截也未修复；不能据此宣称生产就绪。详细清单见 [v2.0.5 发布说明](docs/RELEASE-NOTES-v2.0.5.md) 与 [干净机复测清单](docs/v2/CLEAN-MACHINE-RETEST-v2.0.5.md)。

## v2.0.4 更新（2026-12-20）

本版以真实本机遥测为准修规则、补回归；响应逻辑以智能体自动分析为前置，破坏性动作仍以用户确认为闸门：

- 修复 **5 个已确认漏报**（R2 / R3 / R4 / R5 / R13），收敛 **3 类真实背景误报**（R3 / R19 / R2）；
- 新增 **813 条真实本机评估集**与 **267 条最终留出验证**：同一调参集从 5 FN / 26 FP 修到 **0 / 0**，留出集 **FP=0 / TN=267**；
- v2 Python 规则已更新；**v1 PowerShell 规则源未同步**；**R7 未扩展**；**自动查杀仍关闭**。

**口径**：这是单机本机数据，不是第三方生产基准，不能把修复后的 100% 说成生产泛化准确率。数据与逐条复核见 [LOCAL-EVAL-DATASET](docs/LOCAL-EVAL-DATASET.md)、[FP-REVIEW-2026-12-20](docs/FP-REVIEW-2026-12-20.md)；变更见 [CHANGELOG](CHANGELOG.md) 与 [v2.0.4 发布说明](docs/RELEASE-NOTES-v2.0.4.md)。

### 检测规则修复

| 规则 | 类型 | 修复点 |
| :--- | :--- | :--- |
| R2 | 漏报修复 + 误报收敛 | 补 `powershell -e` / `-ec` 编码别名；`-WindowStyle Hidden` 只在顶层参数区判断，`-Command` 负载内文本不再误读 |
| R3 | 漏报修复 + 误报收敛 | 补 `Invoke-RestMethod -OutFile`；合法 API `curl` 的 `NUL` 输出/HEAD 查询不再命中，只保留落盘或管道执行上下文 |
| R4 | 漏报修复 | `reg.exe add …\Run` 纳入，并覆盖同类 `sc.exe create`；支持带引号可执行路径 |
| R5 | 漏报修复 | 盘根 `X:\Temp` 的 `.exe` 可执行落盘不再排除；`AppData\Local\Temp`、`Windows\Temp`、`Downloads` 仍按原设计排除，盘根 Temp 的 `.dll`/`.ps1` 仍过滤 |
| R13 | 漏报修复 | 带引号的 `winrs.exe` / `wmic.exe` 纳入 |
| R19 | 误报收敛 | `System32` 与已知沙箱运行时的 `Image is replaced` 降噪；锁定 / herpaderping / hollowing 仍告警 |

---

## 3 步跑起来

### v2.0.5（推荐：服务化安装包）

**下载安装器（120.56 MiB，未签名）**：[Aegis-Immune-Setup-2.0.5.exe](https://github.com/zhangborui2026/immune-security-hub/releases/download/v2.0.5/Aegis-Immune-Setup-2.0.5.exe)

> Windows SmartScreen 可能提示未知发布者；当前构建未签名，仅供内部验证/受控试点。

```powershell
# 1) 运行安装包（需管理员；默认装到 Program Files）
.\Aegis-Immune-Setup-2.0.5.exe

# 2) 打开 Aegis-Immune 桌面端；控制台服务自动启动
# 3) 设置 → AI Provider（可选），或在桌面端「内置智能体」/「杀毒」两个独立面板使用
```

服务：`AegisEngine` + `AegisConsole`（127.0.0.1:8808，LocalSystem）；安装包不含 Sysmon，沿用系统已有 Sysmon。

> **签名提示**：当前 v2.0.5 安装器**未签名（NotSigned）**，没有受信任代码签名证书；仅供内部验证，不能宣称已签名或生产就绪。详见 [RELEASE-SIGNING](docs/RELEASE-SIGNING.md)。

### v1 源码方式（兼容旧流程）

```powershell
# 1) 一键安装（环境检查 → 部署 → 10 项验收；默认不改 Defender），约 2 分钟
git clone https://gitee.com/zhangborui_2026/immune-security-hub.git C:\Ops
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1

# 2) 只读演示（不改系统，展示检测/降噪/自愈/白名单）
powershell -ExecutionPolicy Bypass -File C:\Ops\tools\Demo-Aegis.ps1

# 3) 控制台
python C:\Ops\web\console.py --no-open     # 浏览器打开 http://127.0.0.1:8808
```

| 需求 | 命令 |
| :--- | :--- |
| 只部署不验收 | `computer\Deploy-All.ps1` |
| 卸载（默认预览） | `computer\Uninstall-Aegis.ps1`（加 `-Confirm` 才执行） |
| 重新部署 | 再跑 `Deploy-All.ps1`（幂等，覆盖注册） |

**环境要求**：Windows 10/11 + PowerShell 5.1（主功能不需要 Python/Node；跨平台内核需 Python 3.10+）。

> **原生防护是可选项**：`Enable-NativeProtection.ps1` 默认只预览，只有显式 `-Apply` 才改
> Defender ASR/CFA/云保护/PUA/网络保护；安装器需显式传 `-EnableNativeProtection`。
> 云端样本上报还需 `-AllowSampleSubmission`，默认不改 `SubmitSamplesConsent`。
> v2.0.5 不包含内核驱动，不承诺防 `taskkill`；内核级自保护属于需要受信任驱动签名的后续方案。

---

## 下载与发布状态（2026-12-26）

- GitHub Release：[v2.0.5](https://github.com/zhangborui2026/immune-security-hub/releases/tag/v2.0.5)
- Gitee Release（仅源码包）：[v2.0.5](https://gitee.com/zhangborui_2026/immune-security-hub/releases/tag/v2.0.5)
- 安装器（GitHub Releases 托管）：[Aegis-Immune-Setup-2.0.5.exe](https://github.com/zhangborui2026/immune-security-hub/releases/download/v2.0.5/Aegis-Immune-Setup-2.0.5.exe)（120.56 MiB），SHA-256 `AEA36D48044221A953BAE2E1C029D17C4DF9977EB5E6C5465887B247833726FD`
- 源码包：`Aegis-Immune-v2.0.5-Release.zip`，见上述 GitHub / Gitee Release 附件
- **签名状态**：当前 v2.0.5 构建未签名（NotSigned），没有受信任代码签名证书；未购买证书，也未用自签名冒充受信任签名。`--require-signing` 仍会失败。安装器仅供内部验证/受控试点，不能宣称已签名或生产就绪。详见 [RELEASE-SIGNING](docs/RELEASE-SIGNING.md)。
- **未完成**：干净机安装/升级/卸载复测；v1 `Invoke-CIVResponse.ps1` 仍被 AMSI 拦截。GitHub 镜像的默认分支、main、tag 与定时同步见仓库 Actions；本仓库 README 是主仓库链接入口。

---

## v2.0.4 发布时验证（历史记录，2026-12-20）

> 以下只保留**带日期的 v2.0.4 发版记录**；不把历史数字当成当前分支的测试总数。
> 具体测试数量看该 tag 对应的 CI 运行结果和 [v2.0.4 发布说明](docs/RELEASE-NOTES-v2.0.4.md)。

| 项 | 记录 |
| :--- | :--- |
| 回归与静态检查 | 以 v2.0.4 对应 CI / 发布说明为准；本 README 不再重复抄写测试计数 |
| 原地升级 | 2.0.3 → 2.0.4 静默安装成功，退出码 0；`AegisEngine`、`AegisConsole`、`Sysmon64` 均为 Running |
| 数据保留 | `engine-config.json` SHA-256 前后一致；原告警保留（未清空） |
| 新规则实机 | 升级后向 `D:\Temp` 写入无害 `.exe` 探针，R5 命中；探针已删除 |

这些是 v2.0.4 发布时的本机回归记录，不是第三方认证或生产基准。

---

## 常用操作

```powershell
# 白名单：预览 / 新增 / 回滚（自动 Git 提交 + 热生效）
computer\Add-ImmuneTolerance.ps1 windbg -Preview
computer\Add-ImmuneTolerance.ps1 windbg
computer\Add-ImmuneTolerance.ps1 windbg -Undo

# 规则自测（16 个合成事件，不需要 Sysmon）
computer\Sysmon-Collector.ps1 -SelfTest

# 单次检测（只读，输出 JSONL 告警）
computer\Sysmon-Collector.ps1 -Once -Minutes 15

# 只读回放（对导出的 Sysmon XML 跑规则，用于双跑对比）
computer\Sysmon-Collector.ps1 -ReplayXml events.xml

# 完整性校验 / 基线重建
computer\Verify-SysmonIntegrity.ps1
computer\Verify-SysmonIntegrity.ps1 -Init

# 安全深度清理（默认预览，-Execute 才删除）
computer\Deep-Cleaner.ps1 -ScanLargeFiles
computer\Deep-Cleaner.ps1 -Execute
```

---

## 核心能力

| 🧬 免疫概念 | 🛡️ 工程实现 |
| :--- | :--- |
| 三道防线 | 边界拦截 → 通用查杀 → 精准防御 |
| 免疫耐受 | `immune-tolerance.json` 统一白名单 + 生命周期工具 |
| 免疫自稳 | `Watchdog` 守护进程 / `WatchdogSvc` 服务，死即拉起 |
| 免疫监视 | `Monitor` + 服务器脚本审计 + FIM 完整性校验 |
| 免疫记忆 | Git 版本控制白名单与规则 |
| 防免疫失调 | 智能体自动分析到结论才通知；破坏性动作须用户确认；限定目录、可回滚 |

| 能力 | 说明 |
| :--- | :--- |
| **行为检测** | Sysmon 事件驱动 19 条规则（R1–R19，23 项 ATT&CK）：进程派生、编码命令、下载执行、持久化、敏感落盘、非常规端口、注入、lsass 访问、进程篡改… |
| **降噪** | 统一白名单 + 上下文白名单（开发目录/工具链）；先降噪再判断，不靠"先杀后问" |
| **自愈** | Windows 服务级自愈；Linux systemd 自愈（真机验证 inactive→active） |
| **自保护巡检** | 计划任务缺失/被禁用、守护进程或服务掉线时尝试恢复；审计写入 `C:\Logs\SelfProtect.jsonl` |
| **原生防护（可选）** | Defender ASR/受控文件夹访问/云保护/PUA/网络保护；默认预览，显式 `-Apply` 生效，可 `-Revert` 回滚；内核驱动不在 v2.0.5 内 |
| **蓝队加固** | SRP 拒绝安装、第三方组件软禁、启动项审计、FIM |
| **可回滚** | 白名单变更走 Git；动作先出计划、按确认执行；隔离文件可搬回；卸载可预览 |
| **跨平台** | 1 个内核（`core/`）+ N 个适配器；统一 `aegis-event/v1` / `aegis-alert/v1` |
| **控制台** | 本地 Web：状态/告警/白名单/日志/一键体检 |
| **AI 协作** | AI-CAP 回执哈希链：每次动作可审计、可追溯 |
| **自动查杀（可选）** | 目标流程：检测 → 智能体自动分析 → 结论确定后通知 → 用户确认 → 直接查杀/隔离（隔离+SHA256+终结，确认后不再二次干跑）；R16/R19 确认后可查杀，R2/R3 先冻结待人工判断；系统进程/白名单/`C:\Windows` 不碰。**当前实现**：仓库 `enabled=false`、`Auto-Respond.ps1` 默认 dry-run（`-Apply` 才动作） |
| **检测后处置（v2.0.5）** | `AegisEngine` 检测告警自动送智能体分析；AI 不可用时高等级规则与 R7 按规则降级。危险候选进入 Web/桌面「待确认处置」，**用户确认前绝不终止/隔离**；确认后执行终止进程树/隔离文件，拒绝即归档。审计写 `%ProgramData%\Aegis-Immune\logs\response-audit.jsonl`。这是用户态、确认后的处置，不是执行前阻断 |

---

## 和别的方案比

| | 商业 EDR | 360 类全家桶 | 纯脚本方案 | **Aegis-Immune** |
| :--- | :--- | :--- | :--- | :--- |
| 费用 | 按端点年费 | 免费但带广告与捆绑 | 免费 | **免费，Apache-2.0** |
| 白名单模型 | 厂商控制台 | 不透明 | 散落在各脚本 | **单一 JSON + 生命周期工具** |
| 部署 | Agent 下发 | 安装器 + 多个内核驱动 | 拷脚本 | **一条命令，9 个文件** |
| 依赖 | 重型 Agent | 600MB+ 残留、多驱动 | PowerShell | **PowerShell 5.1 + 标准库** |
| 可核验证据 | 厂商报告 | 无 | 无 | **CI 结果 · SBOM · 回执链 · 可复现测试命令** |
| 边界说明 | 少见 | 无 | 无 | **PRR + 红队推演写在仓库里** |

---

## 效果展示

<table>
<tr>
<td width="50%"><img src="docs/images/console.png" alt="控制台总览"></td>
<td width="50%"><img src="docs/images/console-r16-alert.png" alt="R16 IFEO 劫持告警"></td>
</tr>
<tr>
<td align="center"><sub><b>控制台总览</b>：CPU/内存/磁盘、守护进程、计划任务、白名单计数、最近事件、进程与自愈操作</sub></td>
<td align="center"><sub><b>检测效果</b>：真实 IFEO 劫持（sethc.exe Debugger）被 R16 命中，ATT&CK T1547.001</sub></td>
</tr>
</table>

<p align="center">
  <img src="docs/images/console-noise-zero.png" width="820" alt="降噪效果：2000 事件 → 0 告警">
</p>

<p align="center"><sub><b>降噪效果</b>：20 分钟窗口 2,000 条事件 → 0 条告警（白名单压制 1,505 条）——同一台机器、同一条命令，修复白名单加载前后对比</sub></p>

> 截图均为本机真实运行；告警与压制数字可在 `C:\Logs\Sysmon-Alerts.jsonl` 与 `docs/benchmark.md` 复核。


## 架构

```
┌──────────────────────────────────────────────────────────────┐
│  控制面：Web 控制台（127.0.0.1:8808） + CLI（core/cli.py）    │
└────────────────┬─────────────────────────────────────────────┘
                 │ 标准事件 aegis-event/v1 · 告警 aegis-alert/v1
┌────────────────▼─────────────────────────────────────────────┐
│  core/（纯 Python 标准库，跨平台）                             │
│  models · policy · rules · receipts（AI-CAP 哈希链）· store  │
└────────────────┬─────────────────────────────────────────────┘
                 │ 适配器契约：collect() / act(先出计划) / verify()
      ┌──────────┼──────────┬───────────┬──────────┬──────────┐
      ▼          ▼          ▼           ▼          ▼
   Windows     Linux      macOS       Android    FreeBSD
   Sysmon      auditd     OpenBSM     ADB 旁路   audit(4)
   Tier 1      Tier 1     Tier 2      Tier 3     Tier 2
```

- **采集**：Sysmon（EID 1/3/8/10/11/12/13/14/22）；auditd（`ausearch`，数字 syscall 映射）；OpenBSM；ADB；audit(4)
- **规则**：跨平台子集 R1/R2/R3/R6/R16（与 PowerShell 规则双跑一致），Windows 侧另有 R4/R5/R7–R19
- **动作**：先出计划（返回命令清单），执行需用户确认；确认后直接执行，不再二次干跑
- 详细设计见 [ARCHITECTURE](docs/ARCHITECTURE.md) 与 [设计蓝图](免疫型安全防御体系设计蓝图.md)

---

<p align="center">
  <img src="docs/images/immune-network.png" width="760" alt="神经-内分泌-免疫 调节网络与工程映射">
</p>

<p align="center"><sub>设计理念：把「神经—内分泌—免疫」的全局协同映射为 WatchdogSvc · Guardian/FIM · 免疫耐受 JSON+Git</sub></p>


## v2.0.3：内置智能体 + 威胁狩猎与资产加固（离线）

- **内置智能体**：桌面端「AI 分析（全系统）」更名为「内置智能体」；智能体权限仅开放「仅可查看」「工作区内修改」（完全权限、自动审查 EXP 暂时下线，旧配置按默认只读处理）。
- **威胁狩猎（同源聚类）**：读取本地 OpenCanary JSONL 与可选参照字典，按客户端指纹、端口集合、用户名/密码集合包含度与 Jaccard 聚类，输出同源簇、`/32` 封禁建议与 Abuse 邮件草稿；**只生成不执行、不联网**。
- **资产加固审计**：离线解析 `sshd -T`、`authorized_keys`、`ss -lntp`，检查 SSH 弱配置、公钥卫生与 22/2222/3306 监听进程（区分真实 MySQL 与 OpenCanary 诱饵）。
- **无需服务器**：两项能力全部打包进 Electron 桌面端与引擎，内置合成示例数据，没有服务器或蜜罐日志也能体验；与现有 CIV 诊断、完整性校验、杀毒、报告导出互不重复。
- **安全**：自包含渗透测试（`desktop/test/pentest-v203.js`）；威胁分析接口拒绝 UNC/设备路径；所有 POST 接口对非对象 JSON 统一返回 400。
- 文件格式与安全边界详见 [威胁狩猎与资产加固](docs/威胁狩猎与资产加固.md)。

## v2.0.2：AI Provider + 用户权限 + Defender 查杀

> 内置智能体与杀毒是两个独立功能。内置智能体只给建议，不直接执行；杀毒默认「扫描并查杀」，检出后由 Defender 实际清除/隔离，「仅检测」不删文件。

- **模型 Provider**：DeepSeek 为主，兼容 OpenAI、Anthropic Claude、Google Gemini、阿里云百炼 Qwen、智谱 GLM；
  - API Key 用 Windows DPAPI 加密保存，不写仓库/日志；
  - 只发送脱敏事件摘要，不上传原始日志/文件；
  - 输出 `verdict / confidence / evidence / recommended_action`，**执行仍由策略引擎与管理员确认**。
- **杀毒**：调用 Windows Defender `MpCmdRun.exe`；默认扫描并查杀，另有仅检测模式；
- **智能体权限**：仅可查看 / 工作区内修改（完全权限、自动审查 EXP 暂时下线），默认只读；
- **报告导出**：攻击日报/月报 PDF，日期/月份可选；
  - 「抚」：`-DisableRemediation` 只检测，保留证据，不删除；
  - 「剿」：管理员批准后才实际修正；路径使用参数数组、无 shell、无窗口；
  - 不自建病毒库，不替代 Defender。
- **接口**：`/api/ai/providers`、`/api/ai/key`、`/api/ai/analyze`、`/api/av/status`、`/api/av/scan`；写操作只接受管理令牌。

## 真实 SecOps 案例（脱敏）

不是演示数字，是一条走完的真实运营链：

- **蜜罐告警**：6 天 10.4 万+ 事件，日均约 1.7 万；99% 集中在 2222 端口 SSH 爆破；
- **证据固化**：3 个来源 IP；单日 **22,879** 次恶意尝试；保留时间、源地址、端口、行为日志；
- **外部举报**：通过 Akamai / Linode 滥用举报渠道提交，收到受理回执，形成外部闭环；
- **公开边界**：姓名、邮箱、密码、靶机地址全部不展示，只保留脱敏后的告警与回执。

![真实 SecOps 闭环：Canary 告警 → 证据固化 → Akamai/Linode 滥用举报受理](docs/images/secops-case-v2.png)

这条链对应 Aegis-Immune 的“看见 → 留证 → 处置 → 外部协同”；不是把数字做大，而是把证据做实、把闭环走完。

## 组件清单

**Windows 核心组件（`computer/`）**

| 组件 | 作用 |
| :--- | :--- |
| `Guardian.ps1` | 流氓进程查杀（白名单感知） |
| `PopupBlocker.ps1` | 弹窗拦截 |
| `Monitor.ps1` | 健康监控 |
| `Cleaner.ps1` / `Deep-Cleaner.ps1` | 定期清理 / 安全深度清理（预览 + 白名单） |
| `Watchdog.ps1` / `WatchdogService.ps1` | 进程级 / 服务级自愈 |
| `Deploy-All.ps1` | 一键部署 / 重装恢复（幂等） |
| `immune-tolerance.json` | 免疫耐受白名单（统一格式） |
| `Load-Immunity.ps1` | 白名单公共读取模块 |
| `Add-ImmuneTolerance.ps1` | 白名单生命周期（预览/新增/回滚/热生效/校验） |
| `Verify-ImmuneTolerance.ps1` | JSON 完整性监控（FIM，篡改告警并恢复） |
| `Scan-PromptInjection.ps1` | 提示词注入扫描（喂 AI 前先查） |
| `Guerrilla-Response.ps1` | 游击战响应（先控制现场→取证→通知，用户确认后执行查杀/隔离） |
| `Deny-360Install.ps1` | SRP 拒绝第三方安全软件安装（可撤销） |
| `Sysmon-Collector.ps1` | 事件驱动检测器（19 规则 / 16 自测 / `-ReplayXml`） |

**跨平台（`core/` + `adapters/` + `tools/`）**

- `core/`：模型 / 策略 / 规则 / 回执（AI-CAP）/ 存储 / CLI
- `adapters/`：Windows（Sysmon）· Linux（auditd + 自愈）· macOS（OpenBSM）· Android（ADB 旁路）· FreeBSD（audit(4)）
- `tools/`：本地 CI · SBOM · 发布 · 演示 · 双跑对比 · 压测 · 平台验证

---

## 平台支持

| 平台 | 等级 | 采集 | 状态 |
| :--- | :--- | :--- | :--- |
| Windows 11 | Tier 1 | Sysmon | ✅ 真机验证（双跑差异 0 + E2E） |
| Linux（Ubuntu 22.04） | Tier 1 | auditd + systemd 自愈 | ✅ 真机验证（采集/规则/自愈/压测/E2E） |
| macOS | Tier 2 | OpenBSM | 🟡 适配器就绪，未真机验证 |
| Android | Tier 3 | ADB 旁路 | 🟡 适配器就绪，未真机验证 |
| FreeBSD | Tier 2 | audit(4) | 🟡 适配器就绪，未真机验证 |

> 分级定义见 [跨平台改造方案](docs/跨平台改造方案.md)；**未验证会明确标注**。

---

## 可核验证据

> 本节保留的是**带日期、带报告链接**的证据；当前提交的测试数量不在此固化，见 CI 或“测试”章节的命令输出。历史报告里的数量只属于该报告覆盖的版本/时间。

| 验证 | 结果 | 位置 |
| :--- | :--- | :--- |
| Python 测试 | 以目标提交 CI 与 `pytest` 实际输出为准；本表不抄写滚动计数 | `tests/`、`service/tests/`、`installer/tests/` |
| 桌面端 / API 安全 | 以 `desktop/test/` 的实际命令输出为准 | `desktop/test/` |
| CI | GitHub/Gitee 已纳入 Python、Ruff、mypy、桌面端与 API 安全测试 | `.github/workflows/ci.yml`、`.workflow/ci.yml` |
| 发布签名 | 签名/验签门禁已落盘，**当前安装包仍未签名**（本机无证书，见下文） | [RELEASE-SIGNING](docs/RELEASE-SIGNING.md) |
| 生产阻断项修复 | 测试/CI 与 Sysmon 可达性已关闭；内核/签名/24h-7d 验证仍未关闭 | [修复记录](docs/PRODUCTION-BLOCKERS-FIX-2026-12-19.md) |
| Windows 双跑 | 3000 条真实 Sysmon 事件，PS 规则 vs Python core：**R1/R2/R3/R6/R16 差异 0** | [报告](docs/platforms/windows-dualrun.md) |
| Windows E2E | 真实事件 → R3 → 干跑（PID 未杀）→ AI-CAP 回执 → 篡改检出 | [记录](docs/platforms/windows-e2e.md) |
| Linux E2E | 真实 auditd 事件 → R3 → 干跑 → 回执链 → 篡改检出 | [记录](docs/platforms/linux-e2e.md) |
| Linux 真机采集 | 4,359 行原始日志 → 494 事件 → 16 条 R3 | [记录](docs/platforms/linux-verification.md) |
| Linux 压测（10 min） | 33 事件/s、**lost=0**、auditd CPU 0.5% | [记录](docs/platforms/linux-soak.md) |
| Linux 压测（**24 h**） | **2,862,111 事件 / 33.13 事件/s、lost=0（2,881 点全 0）、auditd CPU 0.51%、无中断** | [记录](docs/platforms/linux-soak-24h.md) |
| Linux 日志留存 | 40 MiB ≈14 分 42 秒 → **512 MiB×10 ≈31 小时 22 分**（7 天需外发，已如实标注） | [方案](docs/platforms/linux-soak-24h.md) |
| 性能 | `/api/status` 26.35s/13.1MB → **4.4s/5.5KB**；回执链追加 3000 条 14.37s → **0.09s** | [benchmark](docs/benchmark.md) |
| 安全修复 | 白名单 **fail-open → fail-closed**（关键进程不再依赖白名单） | `core/policy.py`、下方安全边界 |

---

## Benchmark

| 窗口 | 采集事件 | 命中告警 | 白名单压制 | 统计耗时 | 墙钟耗时 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 5 分钟 | 681 | **0** | 343 | 8.4 s | 10.0 s |
| 15 分钟 | 2000（触顶） | **0** | 1,213 | 22.4 s | 25.0 s |
| 30 分钟 | 2000（触顶） | **0** | 1,205 | 22.4 s | 25.4 s |

- 吞吐 ≈ **85–89 事件/秒**；Sysmon 内存 **19.1 MB**；单次 CPU 占空比 ≈ **1.2%**（PRR 目标 < 3% 达标）
- **诚实说明**：15/30 分钟窗口停在 2000 条 —— 是采集上限截断，不是处理不过来；改进项见 [benchmark.md](docs/benchmark.md)
- 回归阈值：回执 5000 条追加 < 3s、名单 10k×10k 查询 < 2s（单测锁死）

---

## 控制台

```powershell
python C:\Ops\web\console.py --no-open                    # 默认 127.0.0.1:8808
python C:\Ops\web\console.py --port 9000 --token <token>  # 自定义端口 + 鉴权
```

| 端点 | 说明 |
| :--- | :--- |
| `GET /` | 单页控制台 |
| `GET /api/status` | 全量状态（约 4.4s / 5.5KB；8 秒 TTL 缓存，`?refresh=1` 强制重采） |
| `GET /api/metrics` | CPU/内存/磁盘/进程数 |
| `GET /api/alerts?limit=N` | 告警列表 |
| `GET /api/tolerance` | 白名单结构 |
| `GET /api/logs?name=&lines=` | 日志尾部 |
| `POST /api/action` | 受控动作（需 token） |

---

## 测试

```powershell
computer\Sysmon-Collector.ps1 -SelfTest               # 16 项内置自测（无需 Sysmon）
tests\Run-Tests.ps1 -Detailed                         # Pester（v1 PowerShell 规则层）
python -m pytest -q -m "not requires_admin" --strict-markers  # 非管理员
python -m pytest -q -m "requires_admin" --strict-markers      # 只读，需服务/Sysmon
python -m ruff check core collector service web installer tests tools
python -m mypy core collector web
node --test desktop\test\unit\protocol.test.js desktop\test\unit\renderer-static.test.js desktop\test\unit\protocol-pentest.test.js
node desktop\test\pentest-v203.js --root . --python python     # API 安全
```

| 套件 | 运行方式 | 说明 |
| :--- | :--- | :--- |
| Python 非管理员（core / CLI / console + HTTP / 适配器 / 规则评估） | `pytest -m "not requires_admin"` | 结果以当前命令输出/CI 为准 |
| Python 管理员只读契约（真实 Sysmon / 服务 / 注册表） | `pytest -m "requires_admin"` | 需运行中的服务与 Sysmon |
| 桌面端 Node 单元与协议 | `node --test ...` | 结果以当前命令输出为准 |
| API 安全与边界 | `node desktop\test\pentest-v203.js ...` | 结果以当前命令输出为准 |
| Pester（v1 PowerShell 规则层） | `tests\Run-Tests.ps1 -Detailed` | 历史 v1 套件；本机 AMSI 可能拦截，不能据此声称全过 |

> 测试数量会随提交变化，README 不固化它们；请以目标提交的 CI 日志和上述命令的实际输出为准。
> 历史版本（如 v2.0.4）的固定测试数见对应 tag 的发布说明，不代表当前分支。
> 本地旧 CI 脚本 `tools\Run-Local-CI.ps1` 仍是 v1 六步口径；v2 门槛以 GitHub/Gitee 流水线为准。

---

## 工程化与治理

| 项 | 做法 |
| :--- | :--- |
| 版本 | 语义化版本 + annotated tag；`tools\Check-Version.ps1` 校验 CHANGELOG ↔ tag ↔ SBOM ↔ README |
| 发布 | **一键发布** `tools\Release.ps1`（版本对齐→提交→tag→CI→打包→Release 正文+SHA；tag 已存在拒绝、工作区不干净拒绝）；底层 `tools\Build-Release.ps1`（git archive + 瘦身 + POSIX zip + MANIFEST/SHA256）；二进制成品只放 Releases 附件 |
| 供应链 | `sbom.json`（`tools\New-Sbom.ps1` 生成，含文件哈希） |
| CI | 本地 6 步总闸（`tools\Run-Local-CI.ps1`） |
| 源与成品分离 | 源（HTML/MD/脚本）入库；PDF/PPTX/MP4/ZIP 不入库，可一键重建 |
| 治理文件 | LICENSE / NOTICE / CONTRIBUTING / GOVERNANCE / SECURITY / 行为准则 / Issue & PR 模板 |
| AI 协作 | [AI 协作安全边界](docs/AI-协作安全边界.md) + [AI-CAP 回执标准](docs/AI-CAP-v1.0.md) |

---

## 文档导航

| 想了解 | 文档 |
| :--- | :--- |
| 怎么用（安装 / AI 权限 / 杀毒 / 报告 / FAQ） | [使用指南 PDF](Aegis-Immune-使用指南.pdf) · [Markdown 源](docs/使用指南.md) |
| 介绍视频（5 分 29 秒，v2.0.4） | `Aegis-Immune-介绍视频.mp4`（本地交付；源码包不含视频） |
| 项目是什么（PDF 18 页 / PPT 30 页） | [项目介绍 PDF](Aegis-Immune-项目介绍.pdf) · [演示版 PDF](Aegis-Immune-项目介绍-演示版.pdf) · [PPTX](Aegis-Immune-项目介绍.pptx) · [HTML 源](Aegis-Immune-项目介绍.html) |
| 架构 / 设计取舍 | [ARCHITECTURE](docs/ARCHITECTURE.md) · [设计蓝图](免疫型安全防御体系设计蓝图.md) |
| 检测规则与扩展 | [规则说明](docs/Sysmon-事件驱动采集与规则.md) · [3 步加一条规则](docs/扩展规则.md) |
| 跨平台 | [改造方案](docs/跨平台改造方案.md) · [平台状态](docs/platforms/parity.md) |
| 测试与质量 | [TESTING](docs/TESTING.md) · [benchmark](docs/benchmark.md) |
| 安全边界 / AI 协作 | [AI 协作安全边界](docs/AI-协作安全边界.md) · [AI-CAP](docs/AI-CAP-v1.0.md) |
| 详细能力与工程故事 | [项目详解](docs/项目详解.md) |
| 路线图 | [ROADMAP](docs/ROADMAP.md) |
| v2.0.5 整合与干净机复测 | [发布说明](docs/RELEASE-NOTES-v2.0.5.md) · [复测清单](docs/v2/CLEAN-MACHINE-RETEST-v2.0.5.md) |
| AI Agent 操作手册 | [AGENTS.md](AGENTS.md) |

---

## 目录结构

```
core/        跨平台内核（models / policy / rules / receipts / store / cli）
adapters/    平台适配器（windows / linux / macos / android / freebsd）
computer/    Windows 组件（检测器 / 守护 / 自愈 / 加固 / 卸载 / 白名单）
web/         本地控制台（console.py + Get-Status.ps1）
tools/       构建与运维（CI / SBOM / 发布 / 演示 / 双跑对比 / 压测 / 平台验证）
tests/       Python 测试 + 真机/合成 fixture（Pester 为历史 v1 套件；计数以 CI 为准）
docs/        文档（使用 / 架构 / 平台 / 测试 / 发布记录）
schemas/     JSON Schema（aegis-event/v1、aegis-alert/v1）
assets/      Logo 与文档图片
server/      主机侧部署脚本（可选）
```

---

## 安全边界（重要）

| # | 边界 |
| :--- | :--- |
| 1 | **未确认不处置**：杀进程 / 隔离 / 断网等破坏性动作必须有用户确认；当前仓库默认 `enabled=false`、`Auto-Respond.ps1` 默认 dry-run（`-Apply` 才动作） |
| 2 | **白名单 fail-closed**：白名单缺失/损坏时，关键进程（lsass/csrss/winlogon/wininit/services）**仍是禁区**；动作路径被 `require_healthy()` 拒绝 |
| 3 | **不承诺对抗 root/管理员**：Sysmon / auditd 可被管理员停用；只保证可审计、可回滚 |
| 4 | **加白不误杀**：加白需人工执行，每次变更都有 Git 记录，可撤销 |
| 5 | **AI 协作边界**：危险操作必须人工确认，见 [AI 协作安全边界](docs/AI-协作安全边界.md) |
| 6 | **自身加固基线（9/10 通过）**：`computer\Test-SelfHardening.ps1` 只读审计 10 项（UAC/ACL/SMB 签名/NTLM/Defender 排除/服务二进制/账户策略/BitLocker…）；`computer\Harden-Self.ps1` 默认干跑、`-Apply` 才修；见 [自身加固基线](docs/自身加固基线.md) |

---

## FAQ

**Q1：它会误杀我的软件吗？**
默认不动你的文件与进程：先检测、先降噪，处置动作只出计划；白名单需人工添加，且可 `-Undo` 回滚。真要查杀/隔离，也必须经你确认后才执行。

**Q2：和 360/火绒能共存吗？**
可以，但建议二选一——本项目带 SRP 拒绝安装规则（`Deny-360Install.ps1`，可撤销），避免两套内核驱动/服务打架。

**Q3：需要联网吗？**
主功能完全本地；不云查杀、不上传文件。

**Q4：为什么还要我确认，而不是全自动？**
"宁可漏报，不可误杀"是设计约束：安全工具最坏的结果不是漏一次，而是把正常文件/进程干掉。所以流程是"智能体自动分析到结论 → 通知你 → 你确认 → 直接查杀/隔离"，确认之后不再二次干跑；没有确认就只保持告警或冻结。

**Q5：卸载干净吗？**
`Uninstall-Aegis.ps1` 默认预览，`-Confirm` 才执行；会备份计划任务、注销服务、清自启、撤销 SRP；文件默认保留（`-RemoveFiles` 才删）。

---

## 贡献 / 致谢 / License

**贡献**：提交前跑 `tools\Run-Local-CI.ps1`（6 步全绿）；规则/契约变更请附测试。见 [CONTRIBUTING](CONTRIBUTING.md)、[GOVERNANCE](GOVERNANCE.md)、[SECURITY](SECURITY.md)、[行为准则](CODE_OF_CONDUCT.md)。

**致谢**：

### 项目贡献者

| 姓名 / ID | 贡献 |
| :--- | :--- |
| **邓何子彦（子渊）** | PR #1：CIV（计算机免疫缺陷病毒）诊断与根除模块（`core/civ.py`、`adapters/windows/civ.py`、`Invoke-CIVResponse.ps1`、文档与 79 项测试）；"先抚后剿"设计的主要贡献者。另提出“截图质疑”，推动项目用可复核的真实运行截图和证据链说明能力；并要求讲清“能防住的拦截率是多少”“稳定性是多少”，以及面对 AI 自动化攻击能不能拦住。 |
| **雪豹（陈卓）** | 一句"单元测试呢"让测试从 62 项涨到 300+，并抓出 R16 IFEO 正则盲区；
"白皮书"命名纠正与 Star 支持。
提交 PR !6（Windows 原生防护编排、Watchdog 自保护巡检、组件降级修复、AMSI 安全的 v1 规则字符串与可选 `.ps1` 扩展开关）；
其代码内容已在 v2.0.5 中并入（PR !6 对象仍为关闭状态，Defender 默认策略保持 PR !7 的显式 opt-in）。
并针对 v2.0.5 提出“除了你自己，什么都防不住”的质询，推动补齐检测后的用户态处置闭环与诚实边界；
同时建议以严格的行业标准检查项目、评估技术创新度和生产环境可用性。 |
| **蒋平**（1993·吉大机械，TrueFellow/IAAP） | 安全理念与工程规范的启发。 |
| 第三方复现反馈者 | 指出白名单 fail-open，当天修复并补 7 项回归测试。 |

### 特别鸣谢

| 单位 | 支持 |
| :--- | :--- |
| **杭州深度求索人工智能基础技术研究有限公司（DeepSeek）** | 大模型与 AI 工程工具支持（AI 辅助编码、文档与测试生成）。 |
| **阿里巴巴集团控股有限公司（阿里云 ECS）** | 云服务器资源（蜜罐/攻击日报/24h 压测环境）。 |
| **北京奥思研工智能科技有限公司**（国内知名开源技术社区"开源中国"OSCHINA 及代码托管平台 Gitee 码云） | 代码托管、社区展示与协作基础设施。 |
| **中国电信** | 网络接入与连通性支持。 |
| **Python 软件基金会（PSF）/ Python 语言社区** | Python 语言与标准库（core/adapters/工具链的运行时与测试基础）。 |
| **Microsoft（微软）** | Windows 平台、Sysmon、PowerShell、Defender、.NET 等系统能力与文档。 |
| **北京奇虎科技有限公司（360）** | 安全行业实践与对抗样本对照（360 安装/残留行为为 R-360/R16 规则提供真实对照样本；本项目仍按安全策略禁止其安装）。 |

> 以上鸣谢按单位/个人对项目的实际支持如实列出；排名不分先后。

**License**：Apache License 2.0，见 [LICENSE](LICENSE) / [NOTICE](NOTICE)。
