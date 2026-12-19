# Aegis-Immune 开发者交接文档

> 适用版本：**v2.0.2**  
> 交接日期：2026-12-19  
> 读者：接手的开发者、维护者、安全审计者  
> 目标：不看历史聊天，也能安全地启动、修改、测试、发布和回滚 Aegis-Immune。

---

## 0. 先读这一页

### 0.1 项目是什么

Aegis-Immune 是一个 **可自托管、可审计、可回滚的 Windows 终端安全体系**，不是一个独立的杀毒引擎。

系统用“免疫系统”组织工程能力：

| 免疫概念 | 工程实现 |
| :--- | :--- |
| 三道防线 | 边界拦截 → 通用查杀 → Sysmon 行为检测 |
| 免疫耐受 | 统一白名单 + 上下文路径白名单 |
| 免疫自稳 | Watchdog / 服务恢复 / 完整性检查 |
| 免疫记忆 | Git、白名单、CIV 记忆、AI-CAP 回执 |
| 防免疫风暴 | 默认只告警、动作干跑、人工确认、分级闸门 |

核心原则：

> **先抚后剿、以抚为主、以剿为柱。宁可漏报，不可误杀。**

### 0.2 当前版本与仓库

```text
产品版本：v2.0.2
主要平台：Windows 10/11（Linux 也已有验证路径）
协议：Apache-2.0
Gitee：https://gitee.com/zhangborui_2026/immune-security-hub
GitHub：https://github.com/zhangborui2026/immune-security-hub
```

注意：

- Gitee 的 `main` 是中文主仓库，也是默认 `git push` 目标；
- GitHub 默认分支是 **`github`**，根 README 为英文，保留 `README.zh-CN.md` 中文版；
- GitHub 与 Gitee 的代码分支可能相差 README 语言提交，合并前先 `git log --oneline --all` 看清。

### 0.3 交接后最先做的四件事

```powershell
cd C:\Ops

# 1. 看工作区状态，不要盲目覆盖别人的改动
git status --short
git log --oneline -10

# 2. 看版本
powershell -File tools\Check-Version.ps1

# 3. 看当前服务和任务
Get-Service AegisEngine, AegisConsole
Get-ScheduledTask -TaskName 'Aegis*'

# 4. 跑最小回归
C:\Tools\Miniconda3\python.exe -m unittest discover -s tests -p 'test_*.py'
```

---

## 1. 系统边界与产品定位

### 1.1 它做什么

- 用 Sysmon/auditd 事件驱动行为检测；
- 用白名单降低误报；
- 用 CIV 把孤立告警解释为“免疫系统被拆”的诊断；
- 对高风险目标使用“先控制、留证、报告、人工确认”的流程；
- 通过本机 Web 控制台和 Electron 桌面端提供状态、告警、白名单、应急响应；
- 通过 AI 提供结构化分析建议，权限由用户选择；
- 通过 Windows Defender 做实际杀毒修正；
- 用 Git + 回执链 + SBOM 提供可审计、可回滚的依据。

### 1.2 它不做什么

- 不自建病毒库，不宣称替代 Defender；
- 不自动执行 AI 建议；
- 不对系统关键进程（lsass/csrss/winlogon/services 等）做危险处置；
- 不把“已检测”说成“已查杀”；
- 不用真实恶意样本做未经说明的验证；
- 不承诺“零误报”“100% 查杀”“绝对防御”。

### 1.3 当前版本的高风险待办

接手时优先处理：

1. **Defender 口径漂移**：v2.0.2 桌面端主按钮是「扫描并查杀」，而后端默认 `approved=false`，部分发布说明仍写“默认只抚、不删”；需要统一 UI、API、发布说明三者。
2. **线上/本地脚本版本漂移**：服务器 `weekly_audit.py`、`chain_log.py` 与 `C:\Ops` 归档哈希不一致；详见第 11 节。
3. **AI 摘要脱敏边界**：当前只保证“不上传完整原始日志”，告警摘要仍可能包含截断的 detail；不要把“脱敏”宣传成绝对匿名化。
4. **安装包未 Authenticode 签名**。
5. **未用真实恶意样本验证“剿”**，只验证流程、参数和边界。

---

## 2. 快速上手（半天）

### 2.1 运行环境

| 项 | 要求 |
| :--- | :--- |
| 操作系统 | Windows 10/11 |
| 权限 | 安装、服务、写 `C:\Ops` 需要管理员 |
| PowerShell | 5.1 或 7（生产脚本以 5.1 为基线） |
| Python | `C:\Tools\Miniconda3\python.exe`（当前本机） |
| Node/Electron | 桌面端开发需要 Node + Electron 依赖 |
| 端口 | 控制台 `127.0.0.1:8808`，仅本机回环 |
| 网络 | 安装/运行主体不依赖外网；AI 和云同步可选 |

### 2.2 安装 / 启动

生产安装：

```powershell
# 管理员 PowerShell
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1
```

安装后应看到：

```text
服务：AegisEngine、AegisConsole
任务：AegisAcceptanceCheck、AegisAnchorOSS、AegisAnchorSync、AegisLogArchive
控制台：http://127.0.0.1:8808
桌面端：开始菜单 / 桌面 Aegis-Immune
```

手动启动/验证：

```powershell
Get-Service AegisEngine, AegisConsole
Start-Service AegisEngine, AegisConsole
Invoke-WebRequest http://127.0.0.1:8808/api/status -UseBasicParsing
```

### 2.3 本地开发启动

```powershell
cd C:\Ops

# 服务控制台（Python 源码方式；实际以 AegisEngine/AegisConsole 为准）
C:\Tools\Miniconda3\python.exe web\console.py --name <管理员令牌>

# 桌面端
cd C:\Ops\desktop
npm install
npm run test:unit
```

如果桌面端连接的不是当前服务，请检查：

- `AEGIS_CONSOLE_URL`（默认 `http://127.0.0.1:8808`）；
- 管理员 token 由安装器生成到 `C:\ProgramData\Aegis-Immune\console.json`；
- 渲染进程拿不到 token，由主进程代理注入。

---

## 3. 架构与数据流

### 3.1 分层视图

```text
交互层   web/console.py（标准库 HTTP，127.0.0.1:8808）
         desktop/（Electron 壳，aegis://app + 主进程代理）
编排层   computer/*.ps1（计划任务、幂等脚本、启动/自愈）
检测层   Sysmon-Collector.ps1（19 条规则、23 项 ATT&CK、白名单、限速）
响应层   Guerrilla-Response / CIV / Auto-Respond / Confirm-Quarantine
记忆层   Git、白名单、CIV 记忆、AI-CAP receipt
内核层   driver/（阶段三骨架；当前不是主要运行路径）
```

### 3.2 数据流

```text
Sysmon(ETW)
  → ConvertFrom-SysmonEvent（标准事件）
  → 免疫耐受过滤
  → 上下文路径白名单
  → 规则引擎（19 条）
  → 速率限制
  → C:\Logs\Sysmon-Alerts.jsonl
  → 控制台 / 事件流 / 日报
  → CIV / 自动查杀 / 人工确认
```

### 3.3 双沙箱

| 侧 | 职责 | 说明 |
| :--- | :--- | :--- |
| 本地 computer 沙箱 | 实时检测、降噪、自愈、处置 | Windows 主机；Sysmon |
| 服务器 server 沙箱 | 蜜罐、日报、审计、外部举报链 | 通过 WireGuard 接收日志；与本地物理隔离 |

当前服务器运行的是蜜罐/诱饵与周审计链路，不再是 OpenEduLab 业务服务；具体私有连接和服务器快照见内部文档 `G:\05_Development\open-edu-lab-private-docs\`，不要写进公开仓库。

---

## 4. 代码地图

| 路径 | 作用 | 接手要点 |
| :--- | :--- | :--- |
| `web/console.py` | 本地 HTTP 控制台、令牌校验、API、控制台页面 | 纯标准库；短路径/参数边界都在这里；新增 API 要同步 Electron 协议白名单 |
| `service/engine.py` | 引擎主循环、状态采集、服务编排 | 先看入口和状态模型 |
| `service/console_service.py` | 控制台 Windows 服务封装 | 与 `console_config.py` 配合；注意 README token 路径 |
| `service/console_config.py` | 管理员/只读 token 文件与 ACL 策略 | ACL 只允许 SYSTEM/Administrators；不要放宽 Users 写 |
| `service/ai_providers.py` | 6 家 AI Provider、DPAPI Key 存取 | 不内置 Key；注意代理/超时/日志脱敏 |
| `service/ai_analyst.py` | AI JSON 输出解析、建议校验 | `verdict/confidence/evidence/recommended_action` |
| `service/ai_permissions.py` | 四档 AI 权限 | 默认只读；`auto_review` 的破坏性动作仍需批准 |
| `service/av_defender.py` | Defender 定位、扫描、修正 | 参数数组、`-DisableRemediation`、无窗口 |
| `service/response_policy.py` | 抚/剿两阶段响应 | “先检测留证，批准后修正” |
| `service/policy_adapter.py` | 策略适配/白名单/风险动作 | 关键进程与失败关闭 |
| `service/selfheal.py` | 自愈、完整性修复 | 注意破坏性动作的闸门 |
| `service/alerts.py` | 告警读取与归一化 | 控制台/日报依赖 |
| `service/paths.py` | 路径根与 ProgramData 路径 | 避免硬编码冲突 |
| `computer/` | 检测、白名单、自愈、响应、诱饵、维护脚本 | 改动规则要加 Pester 回归 |
| `core/` | 跨平台模型、策略、规则、回执、CIV、CLI | 与平台解耦；标准事件/告警 schema |
| `adapters/` | Sysmon/auditd/OpenBSM/ADB 等适配 | 平台支持分级，未验证要如实标注 |
| `desktop/` | Electron 主进程、preload、renderer | 安全基线：sandbox、contextIsolation、无 Node 集成 |
| `installer/` | 安装器与安装脚本 | 安装 token/ACL/服务/任务；不要削弱 ACL |
| `tools/` | 构建、SBOM、发布、CI、报告生成 | `Release.ps1`/`Build-Release.ps1` 是关键 |
| `server/` | 蜜罐与服务器审计脚本/报告 | 本地是归档副本；线上脚本优先以服务器为准但要 diff |
| `tests/` | Pester + Python 回归 | 目前总计约 1025 项 |
| `docs/` | 设计、测试、发布、平台文档 | 变更行为时同步更新 |

### 4.1 最重要的入口

```text
C:\Ops\Install-Aegis.ps1             安装入口
C:\Ops\computer\Deploy-All.ps1       底层部署（组件 + 任务）
C:\Ops\web\console.py                控制台/API 入口
C:\Ops\service\engine.py             引擎入口
C:\Ops\service\console_service.py    控制台服务入口
C:\Ops\desktop\src\main.js           Electron 主进程入口
C:\Ops\tools\Release.ps1             发布准备
C:\Ops\tools\Build-Release.ps1       源码发布包
```

---

## 5. 核心模块说明

### 5.1 检测与降噪（`computer/Sysmon-Collector.ps1`）

- 读取 Sysmon EventID 1/3/8/10/11/13/22/25；
- 标准事件字段：进程、父进程、命令行、目标、网络、文件、注册表等；
- 19 条规则 R1–R19，覆盖 23 项 ATT&CK；
- 白名单过滤分：免疫耐受（进程/路径/命令行）、上下文路径白名单；
- 速率限制避免告警风暴；
- 自测：

```powershell
powershell -ExecutionPolicy Bypass -File computer\Sysmon-Collector.ps1 -SelfTest
```

新增规则：

1. 在规则表增加检测逻辑；
2. 加 1 个自测正例 + 1 个反例；
3. 加 Pester 用例；
4. 重新跑 `tests\Run-Tests.ps1`；
5. 更新 `docs\attack-matrix.md` / `CHANGELOG.md`。

### 5.2 白名单与免疫耐受

- 主文件：`computer\immune-tolerance.json`；
- 读取：`computer\Load-Immunity.ps1`；
- 生命周期：`computer\Add-ImmuneTolerance.ps1`（先 `-Preview`，加白/撤销）；
- 关键进程 fail-closed：白名单损坏不应让 lsass/csrss/winlogon/services 变成可处置目标。

### 5.3 响应与 CIV

- `computer\Guerrilla-Response.ps1`：四阶段（退/扰/打/追）；演练必须 `-WhatIf`；
- `computer\Auto-Respond.ps1`：默认干跑；可查杀目标必须过闸门；
- `computer\Confirm-Quarantine.ps1`：批准/拒绝/列表；文件隔离保留 SHA256 可恢复；
- `computer\Invoke-CIVResponse.ps1`：CIV 受控根除；
- `computer\Rotate-Canaries.ps1`：诱饵轮换；
- 规则：系统关键进程/`C:\Windows` 不碰；先控制、留证、询问、批准。

### 5.4 CIV（计算机免疫缺陷病毒）

CIV 不新增检测规则，而是把已有告警解释成免疫系统被拆：

```text
C1 免疫抑制 / C2 免疫细胞溶解 / C3 记忆抹除
C4 屏障穿孔 / C5 恢复力摧毁 / C6 抗原伪装
```

接口：`/api/civ`，只读诊断，`POST /api/civ/pacify` 为受控修复；具体见 `docs\CIV-免疫缺陷病毒-诊断与根除.md`。

### 5.5 AI 分析

- 六家 Provider：DeepSeek（默认）、OpenAI、Anthropic Claude、Google Gemini、阿里云百炼 Qwen、智谱 GLM；
- 桌面端「AI 分析（全系统）」读取 `/api/status`、`/api/alerts`、`/api/civ` 并组装摘要；
- API：`GET /api/ai/providers`、`POST /api/ai/key`、`POST /api/ai/analyze`、`GET/POST /api/ai/permission`、`POST /api/ai/manage`；
- AI 输出严格解析为：

```json
{"verdict":"benign|suspicious|malicious|unknown",
 "confidence":0.0,
 "evidence":["..."],
 "recommended_action":"none|monitor|quarantine|eradicate"}
```

- **AI 不执行**：分析接口只返回建议；`/api/ai/manage` 是另一条权限闸门控制的动作通道；
- Key 由 DPAPI 保存在 `C:\ProgramData\Aegis-Immune\ai-keys.json`（或环境变量优先）；
- 权限文件：`ai-permission.json`；审计：`ai-permission-audit.jsonl`；
- 当前实现发送的是必要摘要，不是经过严格字段级匿名化的数据，宣传/日志不要写成绝对脱敏。

### 5.6 Defender 与“先抚后剿”

模块层：

```text
av_defender.scan(path, remediate=False) → 默认只检测
av_defender.scan(path, remediate=True)  → 调用 Defender 修正
```

命令形态：

```text
MpCmdRun.exe -Scan -ScanType 3 -File <path> [-DisableRemediation]
```

安全特征：

- 参数数组，`shell=False`，无 PowerShell 窗口；
- 管理员确认后才进入修正；
- 不是自建引擎，Defender 缺失/失败要明确返回错误。

接管时请先统一：

- 桌面端“扫描并查杀”按钮（approved=true）；
- `/api/av/scan` 后端默认（approved=false）；
- 发布说明/用户指南中对默认行为的描述。

### 5.7 控制台与 Electron

控制台 API 入口在 `web/console.py`：

```text
GET  /api/status /api/metrics /api/processes /api/alerts
GET  /api/tolerance /api/civ /api/logs
GET  /api/ai/permission /api/ai/providers /api/av/status
POST /api/action /api/civ/pacify
POST /api/ai/permission /api/ai/key /api/ai/analyze /api/ai/manage
POST /api/av/scan /api/report/pdf
```

安全模型：

- 管理员 token：`C:\ProgramData\Aegis-Immune\console.json`（SYSTEM/Administrators）；
- 只读 token：`console-read.json`（普通用户只读）；
- Web 写操作必须管理员 token；
- Electron **不把 token 暴露给 renderer**，由主进程代理注入；
- 自定义协议只允许 `aegis://app`；
- Electron BrowserWindow：`nodeIntegration=false`、`contextIsolation=true`、`sandbox=true`；
- preload 只暴露 3 个方法：`appInfo`、`checkService`、`onServiceStatus`；
- 所有新增 `/api/*` 必须同步加入 `desktop/src/protocol.js` 白名单；
- CSP 禁止内联脚本/事件属性/eval/远程脚本；攻击者可控字段只能用 `textContent`。

桌面端测试：

```powershell
cd C:\Ops\desktop
npm run test:unit       # 协议白名单/CSP/静态渲染断言
npm run test:pentest    # 真实 HTTP 权限/注入/Host 测试
npm run test:security   # 真实 Electron 窗口安全/UI 自检
```

### 5.8 报告

- 桌面端 `攻击报告导出`：
  - 日期 → 攻击日报 PDF；
  - 月份 → 攻击月报 PDF；
- API：`POST /api/report/pdf`；
- 生成器：`tools\DailyReport.py`、`tools\Report-Export-Monthly.py`/`AttackMonthlyReport.py`；
- 报告表头已中文化；旧的手动月报脚本保留，但定时自动月报已停用；
- 生成依赖本地 Python 路径和 Chrome/Edge；找不到时返回明确错误，不伪造 PDF。

---

## 6. 配置、路径与密钥

### 6.1 关键路径

| 路径 | 内容 |
| :--- | :--- |
| `C:\Ops` | 产品/运维代码根目录 |
| `C:\ProgramData\Aegis-Immune\console.json` | 管理员 token |
| `C:\ProgramData\Aegis-Immune\console-read.json` | 只读 token |
| `C:\ProgramData\Aegis-Immune\ai-keys.json` | DPAPI 加密的 AI Key |
| `C:\ProgramData\Aegis-Immune\ai-permission.json` | AI 权限模式 |
| `C:\Logs\` | 事件/告警/回执/CI 日志 |
| `C:\Ops\quarantine\` | 隔离样本（保留 SHA256，可恢复） |
| `C:\Ops\server\server_audit\scripts\` | 服务器审计脚本本地归档 |
| `G:\05_Development\open-edu-lab-private-docs\` | 私有服务器运维资料，禁止进公开仓库 |

### 6.2 令牌/密钥规则

- 禁止把 token、API Key、密码写入源码、日志、README、截图；
- 管理员与只读 token 分离；
- `console.json` 仅 SYSTEM/Administrators；普通用户只能读只读 token；
- API Key 不要通过 `git` 或环境变量误提交；使用 DPAPI 或受控的机器环境变量；
- AI Provider Key 优先环境变量，其次 DPAPI 文件；
- 桌面端无 token 时显示中文提示，不暴露协议/路径内部错误。

### 6.3 角色与 ACL

- 需要写 `C:\Ops\server\server_audit\scripts`、改服务、改计划任务的操作，必须在**提权 PowerShell**执行；
- 普通 Users 只有 `ReadAndExecute`，不要把目录放宽为 Everyone 可写；
- 提权上下文写测试可用，但不要把“我能写”误判为“其他 Agent 也能写”。

---

## 7. 测试与质量门禁

### 7.1 当前通过项

```text
Electron 单元测试       11/11
真实 API 渗透测试       12/12
Electron 安全/UI 自检   37/37
本地 CI                 6/6
Python 回归            771 tests OK（当前本机实测）
仓库总测试             约 1025（Pester 254 + Python 771）
```

### 7.2 运行

```powershell
cd C:\Ops
C:\Tools\Miniconda3\python.exe -m unittest discover -s tests -p 'test_*.py'
powershell -ExecutionPolicy Bypass -File tests\Run-Tests.ps1 -Detailed
powershell -ExecutionPolicy Bypass -File tools\Run-Local-CI.ps1
powershell -ExecutionPolicy Bypass -File tools\Check-Version.ps1
```

桌面端：

```powershell
cd C:\Ops\desktop
npm run test:unit
npm run test:pentest
npm run test:security
```

### 7.3 测试边界（必须如实说明）

- 未用真实恶意样本验证“剿”；
- 安装包未 Authenticode 签名；
- 未做第二台干净 Windows 装机验证；
- AI 真实联网调用需要用户 Key；
- 安全自检中的 UI 断言依赖真实服务与 Electron；
- 平台支持按 Tier 分级，未验证平台不得宣称“已支持”。

---

## 8. 发布、部署与回滚

### 8.1 版本纪律

- 每个新版本有新 tag；tag 不可移动；
- `CHANGELOG`、`README`、`SBOM`、`tag` 必须一致；
- 发布前工作区必须干净；
- **Release 只放源码包**；安装包单独分发；
- 当前发布线：v2.0.2；发布说明 `docs\RELEASE-NOTES-v2.0.2.md`；
- 旧 tag v2.0.0/v2.0.1 仍保留。

### 8.2 本地构建

```powershell
# 安装包（Electron + engine）
C:\Tools\Miniconda3\python.exe tools\build-package.py
# 产物：dist\Aegis-Immune-Setup-2.0.2.exe

# 发布准备
powershell -ExecutionPolicy Bypass -File tools\Release.ps1 -Version v2.0.2
# 源码包：Aegis-Immune-v2.0.2-Release.zip
```

### 8.3 双平台

```text
Gitee  main      中文主仓库，默认 push
GitHub github    英文 README 分支，GitHub 默认分支
```

- 默认 `git push` = Gitee；
- GitHub 手动：`git push github main:github`（或同步分支策略）；
- GitHub Release 已建：`v2.0.2`，源码 zip 已上传；
- 两边的 README 语言不同，代码/标签应保持同源；
- 修改共享代码后，记得决定是否同步到 GitHub `github` 分支。

### 8.4 回滚

- 代码回滚：`git checkout <tag>`/`git revert`，不要强推公开分支；
- 安装回滚：保留旧安装包并验证服务/任务；
- 配置回滚：备份 `C:\ProgramData\Aegis-Immune\` 与 `C:\Logs\`；
- 服务器回滚：先读私有文档 `open-edu-lab-private-docs\SERVER-STATE-2026-12-19.md`；归档与恢复步骤以私有文档为准。

---

## 9. 运维手册

### 9.1 常用检查

```powershell
Get-Service AegisEngine, AegisConsole
Get-ScheduledTask -TaskName 'Aegis*' | Format-Table TaskName,State
Invoke-WebRequest http://127.0.0.1:8808/api/status -UseBasicParsing
Get-Content C:\Logs\Sysmon-Alerts.jsonl -Tail 20
powershell -File tools\Check-Version.ps1
powershell -File tools\New-Sbom.ps1 -Mode Verify
```

### 9.2 常见故障

| 症状 | 先查 |
| :--- | :--- |
| 控制台打不开 | 服务状态、8808 监听、token 文件 ACL |
| 页面显示服务不可用 | `AegisConsole`、`/api/status`、服务日志 |
| 权限读取失败/403 | Electron 协议白名单、服务端 token、`/api/ai/permission` |
| 无 API Key 提示 | 用户是否保存 Key；不要复用他人 Key |
| 杀毒没执行 | 是否走“扫描并查杀”、Defender 是否存在、权限是否批准 |
| 报告导出失败 | Python/Chrome 路径、日期格式、报告脚本是否存在 |
| CIV 完整性红 | 看被改/删除的 tracked 文件；恢复后重新跑检查 |
| 服务被旧 v1 任务拉起 | 检查旧 `WatchdogSvc`、旧计划任务；v2 使用 `AegisEngine/AegisConsole` |

### 9.3 服务器/蜜罐

- 线上蜜罐端口：2222/3306/8021/8081；诱饵站点：8090；
- 这些是诱饵，不是真实服务；不要按“真实暴露面”封禁；
- 服务器运行 `honeypot-weekly-audit.timer`（每周一 02:00）；
- 当前快照、端口、pending 和脚本哈希见私有文档 `SERVER-STATE-2026-12-19.md`；
- 服务器 SSH 仅公钥、经 WireGuard；不要把公网 IP/私钥写进公开文档；
- 服务器脚本与 `C:\Ops` 归档可能漂移，修改前必须 diff。

---

## 10. 开发者操作约定

### 10.1 修改前

1. 读 `AGENTS.md` + 本文档 + 相关 `docs/`；
2. 看 `git status`，不要覆盖其他 Agent/用户的未提交修改；
3. 找对应入口与测试；
4. 涉及 AI/Defender/报告/权限/ACL 的变更，先确认跨层契约。

### 10.2 禁止事项

- 不执行 `Auto-Respond.ps1 -Apply -AutoKill`；
- 不对系统关键进程做处置；
- 不把 `auto-respond.json` 的 `enabled` 改成 `true` 提交；
- 不放开 Users 写权限；
- 不把真实 Key、token、姓名、邮箱、密码写入代码/日志/截图；
- 不用真实恶意样本在没有隔离环境的情况下测试；
- 不在 Gitee/GitHub 上强推历史。

### 10.3 新功能的最小交付标准

- 代码 + 测试 + 文档 + 版本说明；
- 涉及 API 的：更新 Electron 协议白名单、权限测试、API 错误语义；
- 涉及规则的：正反例 + Pester；
- 涉及 UI 的：`npm run test:unit` + `test:security`；
- 涉及发布的：`Check-Version`、`Run-Local-CI`、源码包、tag；
- 不夸大未验证能力。

---

## 11. 已知技术债（截至 2026-12-19）

1. **Defender 默认行为描述冲突**：UI 主按钮“扫描并查杀”、后端默认 `approved=false`、旧发布说明写“默认只抚”；应统一。
2. **AI 摘要不是严格匿名化**：摘要含截断告警 detail；对外说法应为“不上传完整原始日志，只发必要摘要”。
3. **服务器脚本漂移**：
   - 线上 `weekly_audit.py` SHA256 `C8BA69A3...`（26,384 B）vs 本地 `3382F7AA...`（26,463 B，含 ruff 清理）；
   - `chain_log.py` 两边也不一致；
   - 先 pull/diff 再决定同步方向，不要直接覆盖。
4. **weekly_audit 与 tail optimization**：`weekly_audit.py` 仍全量读 chain；尾读优化在 `chain_log.py` 的 `read_head()`；文档不要把两者混为一谈。
5. **安装包未签名**；干净机未做第二台验证。
6. **AI 真实调用、真实恶意样本“剿”未验证**。
7. **发布物与文档时点**：v2.0.2 tag 后的文档/服务器脚本提交未重新打 tag；交接时以 `main` 事实 + tag 产物分别核对。

---

## 12. 接手验收清单

- [ ] 能启动/停止 `AegisEngine`、`AegisConsole`，控制台返回 200；
- [ ] 能列出 4 个 `Aegis*` 计划任务；
- [ ] 能运行 Python 回归与 Pester；
- [ ] 能运行 Electron 单元/渗透/安全自检；
- [ ] 能导出攻击日报/月报 PDF；
- [ ] 能说明 AI 四档权限和“AI 不执行”的边界；
- [ ] 能说明 Defender 默认行为与“先检测留证→确认→修正”的差异；
- [ ] 能说明 CIV 的 C1–C6 与先抚后剿闸门；
- [ ] 能说明服务器诱饵端口与真实端口区别；
- [ ] 能找到私有服务器文档，且知道禁止公开；
- [ ] 知道默认 push 是 Gitee，GitHub 是 `github` 分支。

---

## 13. 参考文档索引

| 文档 | 用途 |
| :--- | :--- |
| `AGENTS.md` | 智能体/运维操作手册 |
| `docs/ARCHITECTURE.md` | 5 分钟架构 |
| `docs/TESTING.md` | 测试分层与未覆盖 |
| `docs/RELEASE-PROCESS.md` | 发布 10 步 |
| `docs/CIV-免疫缺陷病毒-诊断与根除.md` | CIV 设计与闸门 |
| `docs/Threat-Model-APT-红队推演.md` | 威胁模型 |
| `docs/AI-CAP-v1.0.md` | 回执链 |
| `docs/平台/`、`docs/platforms/` | 平台验证状态 |
| `G:\05_Development\open-edu-lab-private-docs\` | 私有服务器运维资料（禁止公开） |
