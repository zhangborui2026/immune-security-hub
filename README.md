<p align="center">
  <img src="assets/aegis-logo-h.svg" width="340" alt="Aegis-Immune logo">
</p>

<h1 align="center">Aegis-Immune</h1>

<h3 align="center">双沙箱免疫安全中枢 · Immune Security Hub (ISH)</h3>

<p align="center"><strong>分层 · 特异 · 自愈 · 有记忆 · 可审计</strong></p>

<p align="center">
  <a href="https://microsoft.com/powershell"><img src="https://img.shields.io/badge/PowerShell-5.1-5391FE?logo=powershell&logoColor=white" alt="PowerShell 5.1"></a>
  <a href="https://www.microsoft.com/windows"><img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?logo=windows&logoColor=white" alt="Windows 10/11"></a>
  <a href="#"><img src="https://img.shields.io/badge/Tests-596%20passed-brightgreen" alt="596 tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="Apache-2.0"></a>
</p>

<p align="center"><strong>当前 v1.4.5</strong> · Apache-2.0 · Windows 10/11 已验证 · Linux 已验证 · macOS/Android/FreeBSD 分级适配</p>

---

## 一句话

> **把人体免疫系统，装进你的电脑。**
> 分层防御、特异性识别、免疫自稳、免疫记忆——且**绝不"免疫失调"**（宁可漏报，不可误杀）。

**它不是什么**：不是杀毒引擎、不做云查杀、不承诺对抗 root 级对手、**不自动处置**（默认只告警，动作需显式确认）。

---

## 3 步跑起来

```powershell
# 1) 一键安装（环境检查 → 部署 → 8 项验收，约 2 分钟）
git clone https://gitee.com/zhangborui_2026/immune-security-hub.git C:\Ops
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1

# 2) 只读演示（不改系统）
powershell -ExecutionPolicy Bypass -File C:\Ops\tools\Demo-Aegis.ps1

# 3) 控制台
python C:\Ops\web\console.py --no-open      # 浏览器打开 http://127.0.0.1:8808
```

- 只部署不验收：`computer\Deploy-All.ps1`
- 卸载：`computer\Uninstall-Aegis.ps1`（**默认预览**，加 `-Confirm` 才执行）

---

## 核心能力

| 能力 | 说明 |
| :--- | :--- |
| **行为检测** | Sysmon 驱动 19 条规则（R1–R19，23 项 ATT&CK）：进程派生、编码命令、下载执行、持久化、敏感落盘、非常规端口、注入、lsass 访问… |
| **降噪** | 统一白名单 `immune-tolerance.json` + 上下文白名单（开发目录/工具链）；**默认只告警** |
| **自愈** | `WatchdogSvc` 服务级自愈；Linux systemd 自愈（真机验证 inactive→active） |
| **蓝队加固** | SRP 拒绝安装、第三方组件软禁、FIM 完整性校验、启动项审计 |
| **可回滚** | 白名单每次变更走 Git（免疫记忆）；动作全部先干跑；卸载可预览 |
| **跨平台** | 1 个内核（`core/`）+ N 个适配器；统一事件/告警 Schema |
| **控制台** | 本地 Web：状态/告警/白名单/日志/一键体检（`/api/status` 4.4s，缓存 0.01s） |

---

## 架构

```
控制面：Web 控制台（127.0.0.1:8808） + CLI（core/cli.py，Python 标准库）
   │ 标准事件 aegis-event/v1 · 告警 aegis-alert/v1
core/：models · policy · rules · receipts（AI-CAP 哈希链）· store
   │ 适配器契约：collect() / act(干跑) / verify()
Windows(Sysmon,T1) · Linux(auditd,T1) · macOS(OpenBSM,T2) · Android(ADB,T3) · FreeBSD(audit(4),T2)
```

- 动作层一律**干跑**：返回命令清单，不执行；真实处置需人工确认。
- 详细设计见 [ARCHITECTURE](docs/ARCHITECTURE.md) 与 [设计蓝图](免疫型安全防御体系设计蓝图.md)。

---

## 可核验证据

| 验证 | 结果 | 位置 |
| :--- | :--- | :--- |
| 自动化测试 | **596 项全绿**（Pester 147 + Python 449） | `tests/`、[TESTING](docs/TESTING.md) |
| 本地 CI | **6/6 通过**（语法 / 自测 / Pester / Python / SBOM / 版本一致性） | `tools\Run-Local-CI.ps1` |
| Windows 双跑 | 3000 条真实 Sysmon 事件，PS 规则 vs Python core：**R1/R2/R3/R6/R16 差异 0** | [报告](docs/platforms/windows-dualrun.md) |
| Windows E2E | 真实事件 → R3 → 干跑（PID 未杀）→ AI-CAP 回执 → 篡改检出 | [记录](docs/platforms/windows-e2e.md) |
| Linux E2E | 真实 auditd 事件 → R3 → 干跑 → 回执链 → 篡改检出 | [记录](docs/platforms/linux-e2e.md) |
| Linux 真机采集 | 4,359 行原始日志 → 494 事件 → 16 条 R3 | [记录](docs/platforms/linux-verification.md) |
| Linux 压测 | 33 事件/s、**lost=0**、auditd CPU 0.5% | [记录](docs/platforms/linux-soak.md) |
| 性能 | `/api/status` 26.35s/13.1MB → **4.4s/5.5KB**；回执链追加 3000 条 14.37s → **0.09s** | [benchmark](docs/benchmark.md) |
| 安全修复 | 白名单 **fail-open → fail-closed**（关键进程不再依赖白名单） | `core/policy.py`、下方安全边界 |

> 未真机验证的平台会明确标注"未验证"——**不写"已验证"**。

---

## 平台支持

| 平台 | 等级 | 采集 | 状态 |
| :--- | :--- | :--- | :--- |
| Windows 11 | Tier 1 | Sysmon | ✅ 真机验证（双跑 + E2E） |
| Linux（Ubuntu 22.04） | Tier 1 | auditd + systemd 自愈 | ✅ 真机验证（采集/规则/自愈/压测/E2E） |
| macOS | Tier 2 | OpenBSM | 🟡 适配器就绪，未真机验证 |
| Android | Tier 3 | ADB 旁路 | 🟡 适配器就绪，未真机验证 |
| FreeBSD | Tier 2 | audit(4) | 🟡 适配器就绪，未真机验证 |

---

## 文档

| 想了解 | 文档 |
| :--- | :--- |
| 怎么用（安装 / 功能 / FAQ） | [使用指南](docs/使用指南.md)（PDF 在「Releases」附件） |
| 项目是什么（图文 18 页） | 项目介绍 PDF（见 Releases 附件） · 源：[HTML](Aegis-Immune-项目介绍.html) |
| 架构 / 设计取舍 | [ARCHITECTURE](docs/ARCHITECTURE.md) · [设计蓝图](免疫型安全防御体系设计蓝图.md) |
| 规则与扩展 | [规则说明](docs/Sysmon-事件驱动采集与规则.md) · [3 步加一条规则](docs/扩展规则.md) |
| 跨平台路线 | [跨平台改造方案](docs/跨平台改造方案.md) · [平台状态](docs/platforms/parity.md) |
| 测试与质量 | [TESTING](docs/TESTING.md) · 真机验证记录在 `docs/platforms/` |
| 安全边界 / AI 协作 | [AI 协作安全边界](docs/AI-协作安全边界.md) · [AI-CAP 回执标准](docs/AI-CAP-v1.0.md) |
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
tests/       596 项测试 + 真机样本 fixture
docs/        文档（使用 / 架构 / 平台 / 测试 / 发布记录）
schemas/     JSON Schema（aegis-event/v1、aegis-alert/v1）
server/      主机侧部署脚本（可选）
```

---

## 测试与 CI

```powershell
powershell -ExecutionPolicy Bypass -File tests\Run-Tests.ps1      # Pester 147
python -m unittest discover -s tests -p "test_*.py"              # Python 449
powershell -ExecutionPolicy Bypass -File tools\Run-Local-CI.ps1  # 总闸 6 步
```

CI 报告：`docs/ci/ci-report-latest.md`（本地生成，不入库）。

---

## 安全边界（重要）

| # | 边界 |
| :--- | :--- |
| 1 | **默认只告警**：杀进程/隔离/断网都是干跑，需显式确认 |
| 2 | **白名单 fail-closed**：白名单缺失/损坏时关键进程仍是禁区；`require_healthy()` 拒绝动作 |
| 3 | **不承诺对抗 root/管理员**：Sysmon/auditd 可被管理员停用；只保证可审计、可回滚 |
| 4 | **加白不误杀**：人工加白 + Git 记录 + 可撤销 |
| 5 | AI 协作遵守 [AI 协作安全边界](docs/AI-协作安全边界.md)（危险操作必须人工确认） |

---

## 贡献

- 提交前必须 `tools\Run-Local-CI.ps1` 6 步全绿；规则/契约变更需附测试。
- 见 [CONTRIBUTING](CONTRIBUTING.md) · [GOVERNANCE](GOVERNANCE.md) · [SECURITY](SECURITY.md) · [行为准则](CODE_OF_CONDUCT.md)。

## 致谢

- **雪豹（陈卓）**：一句"单元测试呢"让测试从 62 项涨到 300+，并抓出 R16 IFEO 正则盲区；"白皮书"命名纠正与 Star 支持。
- **蒋平**（1993·吉大机械，TrueFellow/IAAP）：安全理念与工程规范的启发。
- 第三方复现反馈者：指出白名单 fail-open，当天修复并补 7 项回归测试。

## License

Apache License 2.0，见 [LICENSE](LICENSE) / [NOTICE](NOTICE)。
