<p align="center">
  <img src="assets/aegis-logo-h.svg" width="340" alt="Aegis-Immune logo">
</p>

<h1 align="center">Aegis-Immune</h1>

<p align="center">
  <strong>Dual-sandbox immune security hub · v2.0.2</strong><br>
  Detect · Reduce noise · Self-heal · Recover · Audit
</p>

<p align="center"><strong>当前 v2.0.3</strong> · Apache-2.0 · Windows 10/11 已验证 · Linux 已验证 · macOS / Android / FreeBSD 分级适配</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-2.0.2-C17A45" alt="v2.0.2">
  <img src="https://img.shields.io/badge/Windows-10%2F11-0078D6" alt="Windows 10/11">
  <img src="https://img.shields.io/badge/tests-1025%20passed-brightgreen" alt="1025 tests">
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache-2.0">
</p>

---

## What it is

Aegis-Immune is a **self-hostable endpoint security system** for individuals and small teams. It maps the layered defense, specific recognition, self-healing and memory of a biological immune system onto auditable, rollback-friendly engineering components.

It is built around one principle:

> Security is not a single wall. It is an ecosystem that can regulate itself.  
> Prefer a missed alert over a wrong kill.

It is **not** an independent antivirus engine, a cloud AV, or an EDR replacement. Detection uses Sysmon/auditd events, response uses policy gates, and antivirus actions use the system's Windows Defender.

## Highlights

| | 内容 |
| :--- | :--- |
| **是** | 个人/小团队可自托管、可审计、可回滚的**终端安全体系**：检测 + 降噪 + 自愈 + 蓝队加固 + 控制台 |
| **是** | 开源（Apache-2.0）、单机可跑、不依赖云、白名单与规则变更都走 Git |
| **不是** | 独立杀毒引擎 / 云查杀 / EDR 替代品；当前版本调用系统 Defender 做扫描与查杀，不自建病毒库 |
| **不是** | "绝对防御"：不承诺对抗 root/管理员级对手（Sysmon/auditd 可被管理员停用） |
| **不是** | 自动处置工具：**默认只告警**，杀进程/隔离/断网都是干跑，需人工确认 |

---

## 3 步跑起来

### v2.0.3（推荐：服务化安装包）

```powershell
# 1) 运行安装包（需管理员；默认装到 Program Files）
.\Aegis-Immune-Setup-2.0.3.exe

# 2) 打开 Aegis-Immune 桌面端；控制台服务自动启动
# 3) 设置 → AI Provider（可选），或在桌面端「内置智能体」/「杀毒」两个独立面板使用
```

服务：`AegisEngine` + `AegisConsole`（127.0.0.1:8808，LocalSystem）；安装包不含 Sysmon，沿用系统已有 Sysmon。

### v1 源码方式（兼容旧流程）

```powershell
# 1) 一键安装（环境检查 → 部署 → 8 项验收，约 2 分钟）
git clone https://gitee.com/zhangborui_2026/immune-security-hub.git C:\Ops
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1
```

The installer registers the services, scheduled tasks and desktop console. Run it from an elevated PowerShell window on Windows 10/11.

### GitHub v2.0.2 release

- Release page: https://github.com/zhangborui2026/immune-security-hub/releases/tag/v2.0.2
- Source asset: `Aegis-Immune-v2.0.2-Release.zip`
- The installer is distributed separately (not attached to the source release).

## AI analysis and permissions

The desktop app has two separate features:

1. **AI Analysis (whole system)** — reads status, alerts, processes, CIV and permission state; returns advice.
2. **Antivirus** — scans a path and uses Defender for remediation.

AI permission modes:

| Mode | What it allows |
| :--- | :--- |
| Read-only | Read status, logs and reports; no changes |
| Workspace write | Read, scan, export, edit workspace config/allow-list; no service/process kill |
| Full access | Manage all product functions |
| Auto-review EXP | Non-destructive actions may be auto-reviewed; destructive actions still require approval |

The default is **Read-only**. No API key is bundled. The app sends a necessary summary, not raw logs, to the selected provider.

## Defender flow

- `Scan and remove` (default): detect first, then let Defender remove/quarantine detected items.
- `Detect only`: run with `-DisableRemediation`; no deletion, evidence preserved.
- Parameters are passed as an argument array, with `shell=False` and no PowerShell window.
- No built-in malware database; Defender remains the remediation engine.

## Real SecOps case

A real, sanitized operational loop:

- Canary honeypot: **6 days, 104,000+ events**, 99% SSH brute force on port 2222.
- Evidence: **3 source IPs**, **22,879 attempts/day**, timestamps, ports and behavior logs preserved.
- External channel: submitted through the **Akamai / Linode abuse portal**; request accepted.
- Privacy: names, email addresses, passwords and the target address are redacted from public material.

This is the product in practice: **see → preserve evidence → respond → coordinate externally**.

## Architecture

```text
computer sandbox (local PC)          server sandbox (cloud host)
Sysmon → rules → response/self-heal  OpenCanary honeypot
Web console · CIV diagnosis          daily/monthly reports
              \                    /
               WireGuard (logs only)
```

The two sandboxes are isolated. They exchange logs one way; a failure on one side does not collapse the other. The core is platform-neutral; Windows and Linux have verified paths, while macOS/Android/FreeBSD adapters are marked by verification tier.

## Tests and evidence

- Electron unit tests: **11/11**
- Real API penetration tests: **12/12**
- Electron security/UI self-test: **37/37**
- Local CI: **6/6**
- Repository test suite: **1025** (Pester 254 + Python 771)
- SBOM and version checks: passing

## Documentation

| Topic | Link |
| :--- | :--- |
| Project introduction (Chinese source, 17-page PDF generated from it) | [docs/项目介绍-通用版.md](docs/项目介绍-通用版.md) |
| User guide (Chinese source, 6-page PDF generated from it) | [docs/使用指南.md](docs/使用指南.md) |
| Chinese README | [README.zh-CN.md](README.zh-CN.md) |
| Architecture and design | [ARCHITECTURE](docs/ARCHITECTURE.md) |
| Testing | [TESTING](docs/TESTING.md) |
| Security boundaries | [Security](SECURITY.md) |
| Agent operations manual | [AGENTS.md](AGENTS.md) |

English documentation is being expanded; the Chinese documents above are the current source of truth.

## Repository layout

```text
computer/      Windows detection, allow-list, self-healing, response
server/        Honeypot, audit, daily/monthly reports
core/          Cross-platform models, policy, rules, receipts, CIV
adapters/      Windows / Linux / macOS / Android / FreeBSD
web/           Local console (Python standard library)
desktop/       Electron desktop console
tests/         Pester + Python regression suites
tools/         Installer/release/build/CI helpers
docs/          Design, testing, platform and release documents
```

## Security boundaries

- Default posture: alert and dry-run; destructive actions require human approval.
- Critical system processes and system directories are protected.
- Whitelist is fail-closed when missing or corrupted.
- The installer is **not Authenticode-signed** yet.
- No built-in AI key; no real-malware sample was used to validate “eradicate”.
- A second clean Windows installation has not yet been validated.

## License

Apache License 2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE), [SECURITY](SECURITY.md), [CONTRIBUTING](CONTRIBUTING.md).

---

<p align="center">
  <sub>Aegis-Immune v2.0.2 · Built for people who want to see, understand and recover — not just block.</sub>
</p>

<p align="center"><sub>设计理念：把「神经—内分泌—免疫」的全局协同映射为 WatchdogSvc · Guardian/FIM · 免疫耐受 JSON+Git</sub></p>


## v2.0.3：内置智能体 + 威胁狩猎与资产加固（离线）

- **内置智能体**：桌面端「AI 分析（全系统）」更名为「内置智能体」；智能体权限仅开放「仅可查看」「工作区内修改」（完全权限、自动审查 EXP 暂时下线，旧配置按默认只读处理）。
- **威胁狩猎（同源聚类）**：读取本地 OpenCanary JSONL 与可选参照字典，按客户端指纹、端口集合、用户名/密码集合包含度与 Jaccard 聚类，输出同源簇、`/32` 封禁建议与 Abuse 邮件草稿；**只生成不执行、不联网**。
- **资产加固审计**：离线解析 `sshd -T`、`authorized_keys`、`ss -lntp`，检查 SSH 弱配置、公钥卫生与 22/2222/3306 监听进程（区分真实 MySQL 与 OpenCanary 诱饵）。
- **无需服务器**：两项能力全部打包进 Electron 桌面端与引擎，内置合成示例数据，没有服务器或蜜罐日志也能体验；与现有 CIV 诊断、完整性校验、杀毒、报告导出互不重复。
- **安全**：自包含渗透测试 69 项；威胁分析接口拒绝 UNC/设备路径；所有 POST 接口对非对象 JSON 统一返回 400。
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
| `Guerrilla-Response.ps1` | 游击战响应（干跑优先，可逆阶段才动手） |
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

| 验证 | 结果 | 位置 |
| :--- | :--- | :--- |
| 自动化测试 | **1025 项全绿**（Pester 254 + Python 771） | `tests/`、[TESTING](docs/TESTING.md) |
| 本地 CI | **6/6 通过**（语法 / 自测 / Pester / Python / SBOM / 版本一致性） | `tools\Run-Local-CI.ps1` |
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
tests\Run-Tests.ps1 -Detailed                         # Pester 254
python -m unittest discover -s tests -p "test_*.py"   # Python 771
tools\Run-Local-CI.ps1                                # 总闸 6 步
```

| 套件 | 用例数 | 状态 |
| :--- | ---: | :--- |
| 内置 `-SelfTest` | 16 | ✅ |
| Pester（规则 / 单元 / 加固 / 完整性 / Deploy / 自身加固 / P0 硬化） | 254 | ✅ |
| Python（core / CLI / console + HTTP / 各平台适配器） | 771 | ✅ |
| **合计** | **1025** | ✅ CI 6/6 |

> CI 报告：`docs/ci/ci-report-latest.md`（本地生成，不入库）。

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
| 介绍视频（3 分 17 秒，v2.0.3） | `Aegis-Immune-介绍视频.mp4`（本地交付；源码包不含视频） |
| 项目是什么（PDF 17 页 / PPT 21 页） | [项目介绍 PDF](Aegis-Immune-项目介绍.pdf) · [PPTX](Aegis-Immune-项目介绍.pptx) · [HTML 源](Aegis-Immune-项目介绍.html) |
| 架构 / 设计取舍 | [ARCHITECTURE](docs/ARCHITECTURE.md) · [设计蓝图](免疫型安全防御体系设计蓝图.md) |
| 检测规则与扩展 | [规则说明](docs/Sysmon-事件驱动采集与规则.md) · [3 步加一条规则](docs/扩展规则.md) |
| 跨平台 | [改造方案](docs/跨平台改造方案.md) · [平台状态](docs/platforms/parity.md) |
| 测试与质量 | [TESTING](docs/TESTING.md) · [benchmark](docs/benchmark.md) |
| 安全边界 / AI 协作 | [AI 协作安全边界](docs/AI-协作安全边界.md) · [AI-CAP](docs/AI-CAP-v1.0.md) |
| 详细能力与工程故事 | [项目详解](docs/项目详解.md) |
| 路线图 | [ROADMAP](docs/ROADMAP.md) |
| AI Agent 操作手册 | [AGENTS.md](AGENTS.md) |

---

## 目录结构

```
core/        跨平台内核（models / policy / rules / receipts / store / cli）
adapters/    平台适配器（windows / linux / macos / android / freebsd）
computer/    Windows 组件（检测器 / 守护 / 自愈 / 加固 / 卸载 / 白名单）
web/         本地控制台（console.py + Get-Status.ps1）
tools/       构建与运维（CI / SBOM / 发布 / 演示 / 双跑对比 / 压测 / 平台验证）
tests/       619 项测试 + 真机样本 fixture
docs/        文档（使用 / 架构 / 平台 / 测试 / 发布记录）
schemas/     JSON Schema（aegis-event/v1、aegis-alert/v1）
assets/      Logo 与文档图片
server/      主机侧部署脚本（可选）
```

---

## 安全边界（重要）

| # | 边界 |
| :--- | :--- |
| 1 | **默认只告警**：杀进程 / 隔离 / 断网都是干跑，需显式确认 |
| 2 | **白名单 fail-closed**：白名单缺失/损坏时，关键进程（lsass/csrss/winlogon/wininit/services）**仍是禁区**；动作路径被 `require_healthy()` 拒绝 |
| 3 | **不承诺对抗 root/管理员**：Sysmon / auditd 可被管理员停用；只保证可审计、可回滚 |
| 4 | **加白不误杀**：加白需人工执行，每次变更都有 Git 记录，可撤销 |
| 5 | **AI 协作边界**：危险操作必须人工确认，见 [AI 协作安全边界](docs/AI-协作安全边界.md) |
| 6 | **自身加固基线（9/10 通过）**：`computer\Test-SelfHardening.ps1` 只读审计 10 项（UAC/ACL/SMB 签名/NTLM/Defender 排除/服务二进制/账户策略/BitLocker…）；`computer\Harden-Self.ps1` 默认干跑、`-Apply` 才修；见 [自身加固基线](docs/自身加固基线.md) |

---

## FAQ

**Q1：它会误杀我的软件吗？**
默认只告警不处置；白名单需人工添加，且可 `-Undo` 回滚。真要处置也需显式确认。

**Q2：和 360/火绒能共存吗？**
可以，但建议二选一——本项目带 SRP 拒绝安装规则（`Deny-360Install.ps1`，可撤销），避免两套内核驱动/服务打架。

**Q3：需要联网吗？**
主功能完全本地；不云查杀、不上传文件。

**Q4：为什么默认不自动杀？**
"宁可漏报，不可误杀"是设计约束：安全工具最坏的结果不是漏一次，而是把正常文件/进程干掉。

**Q5：卸载干净吗？**
`Uninstall-Aegis.ps1` 默认预览，`-Confirm` 才执行；会备份计划任务、注销服务、清自启、撤销 SRP；文件默认保留（`-RemoveFiles` 才删）。

---

## 贡献 / 致谢 / License

**贡献**：提交前跑 `tools\Run-Local-CI.ps1`（6 步全绿）；规则/契约变更请附测试。见 [CONTRIBUTING](CONTRIBUTING.md)、[GOVERNANCE](GOVERNANCE.md)、[SECURITY](SECURITY.md)、[行为准则](CODE_OF_CONDUCT.md)。

**致谢**：

### 项目贡献者

| 姓名 / ID | 贡献 |
| :--- | :--- |
| **邓何子彦（子渊）** | PR #1：CIV（计算机免疫缺陷病毒）诊断与根除模块（`core/civ.py`、`adapters/windows/civ.py`、`Invoke-CIVResponse.ps1`、文档与 79 项测试）；"先抚后剿"设计的主要贡献者。 |
| **雪豹（陈卓）** | 一句"单元测试呢"让测试从 62 项涨到 300+，并抓出 R16 IFEO 正则盲区；"白皮书"命名纠正与 Star 支持。 |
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
