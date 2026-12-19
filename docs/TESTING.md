# 测试说明（Testing）

> **2026-12-19 更新：** 本页主要记录 v1 PowerShell 测试的演进与教训。v2.0.3 当前口径是
> **1380 项 Python 测试**（1373 非管理员 + 7 管理员只读契约）+ 桌面端 25 项 + API 安全 69 项；
> 运行命令、CI 与剩余限制见根 [README](../README.md) 的“测试”一节及
> [生产阻断项修复记录](PRODUCTION-BLOCKERS-FIX-2026-12-19.md)。Pester 254 仍为历史 v1 套件，未计入当前合计。

> **这一节是一次真实的翻车记录，建议先读。**
>
> 补齐单元测试时，有一条用例红了：**R16 的 IFEO 劫持正则多写了一个转义括号**
> （`\\(Image File Execution Options\\)`，正确为 `\\Image File Execution Options\\`），
> 导致 `IFEO\<程序>\Debugger` 这条持久化手法的检测**从未生效**。
> **规则写了、测试没写，等于没写。**
>
> 补测方式刻意选择了"不打扰生产代码"：**源码提取法**——从源码文本中截取函数定义，
> 在测试作用域内 dot-source 运行。不执行生产脚本、不加测试接缝、**生产代码零改动**，
> 因此"行为等价"是**构造性保证**（代码字节未变），而不是抽样验证。
>
> 也有主动放弃：`Wallpaper-Guard` 每 2 分钟运行、依赖系统状态，为它补测只能换来约 +2%
> 覆盖率，却要动一台已交卷机器上的常驻脚本 —— **不做，写进下方诚实清单**。
>
> 结果：**53 → 62 项全绿，生产代码改动 0 文件**（后续扩展到 118 项）。
> 感谢群内同学「雪豹（陈卓）」的一句"单元测试呢"。

> 工程可信度的核心：**能跑，还要能证明。**
> 本项目全部测试无需 Sysmon、无需网络、无需管理员权限即可运行（除个别标注项）。

## 1. 运行方式

```powershell
# ① 内置自测：16 个合成事件，验证规则命中与不命中
computer\Sysmon-Collector.ps1 -SelfTest

# ② Pester 回归套件：118 个用例（35 规则 + 27 单元 + 12 加固 + 44 生产）
tests\Run-Tests.ps1 -Detailed

# ③ SBOM 完整性：103 个受控文件哈希比对
tools\New-Sbom.ps1 -Mode Verify

# ④ 版本一致性：CHANGELOG / tag / SBOM 三者对齐
tools\Check-Version.ps1
```

退出码约定：`0` 通过；非 `0` 失败（可直接接入 CI）。

## 2. 测试分层

| 层 | 工具 | 数量 | 覆盖 |
| :--- | :--- | ---: | :--- |
| 规则单元 | `-SelfTest` | 16 | R1–R19 正反样例 + 白名单压制 + 上下文降噪 |
| 规则单元 | Pester（`Sysmon-Collector.Tests.ps1`） | 35 | 同上（更细的断言）+ 速率限制 + 免疫耐受 |
| **函数单元** | **Pester（`Unit.Tests.ps1`）** | **33** | **事件标准化 / 白名单匹配 / R16 正则表 / 限速键隔离 / 白名单结构契约 / 随机源边界 / 进程树递归** |
| 片段验证 | Pester | 6（含于 29） | R17 远程线程 / R18 lsass 访问 / R19 进程篡改 |
| 完整性 | `New-Sbom.ps1` | 103 文件 | 篡改/缺失/新增检测 |
| 一致性 | `Check-Version.ps1` | — | 版本号跨文件一致 |

## 3. 规则与用例映射

| 规则 | 技术 | 命中用例 | 不命中用例 |
| :--- | :--- | :--- | :--- |
| R1 | T1059.001 | Office 派生 PowerShell | explorer 启动记事本 |
| R2 | T1059.001 | 编码命令行 | — |
| R3 | T1105 | certutil 下载执行 | — |
| R4 | T1053.005 | schtasks 创建 | — |
| R5 | T1547.001 | Startup 落盘 exe | 开发临时目录（白名单放行） |
| R6 | T1041/T1571 | 非系统进程连 4444 | — |
| R7 | T1218 | 临时目录加载 DLL | — |
| R8 | T1562.001 | 关闭防火墙 | — |
| R9 | T1070.001 | wevtutil 清日志 | — |
| R10 | T1490 | vssadmin 删卷影 | — |
| R11 | T1087 | net user 侦察 | — |
| R12 | T1003.001 | procdump lsass | — |
| R13 | T1021 | psexec 远程执行 | — |
| R14 | T1218 | mshta 代理执行 | — |
| R15 | T1070.006 | attrib 隐藏/改时间戳 | — |
| R16 | T1547.001 | Run 键写入 / Winlogon Shell | 普通注册表写入 |
| R17 | T1055.002 | 临时目录进程 → lsass 远程线程 | 系统组件互调 |
| R18 | T1003.001 | 可疑进程读 lsass（0x1410） | svchost 读 lsass |
| R19 | T1055.012 | Image is replaced | 普通进程创建 |

## 4. 未覆盖（诚实清单）

| 未测内容 | 原因 | 后续 |
| :--- | :--- | :--- |
| Sysmon 真实事件端到端 | CI 环境无 Sysmon | 已有实机手测记录（见 `docs/Sysmon-事件驱动采集与规则.md`） |
| 内核驱动 | 工具链缺失（阶段三 M3） | 需 WDK + 虚拟机 |
| 控制台 Web UI | 无浏览器自动化 | 可加 Playwright（阶段四） |
| 长稳（7 天误报率） | 需持续运行 | 已有 `Test-AegisBaseline.ps1` 采集框架 |
| 第三方组件软禁 | 依赖具体机器状态 | `-WhatIf` 演练已覆盖 |

## 5. CI 集成

- GitHub Actions：`.github/workflows/ci.yml`（windows-latest，4 个 job 步骤）
- Gitee Go：`.workflow/ci.yml`（等价流水线，需在仓库页面启用）

CI 执行顺序：语法检查 → PSScriptAnalyzer（可选）→ 自测 → Pester → SBOM → 版本一致性。

**关于 CI 平台（重要）**：

| 平台 | 可用性 | 说明 |
| :--- | :--- | :--- |
| Gitee Go | 💰 付费增值服务 | 模板仅 Java/PHP/Node/Go/Python/Rust/C++/.NET/Android，**无 Windows/PowerShell runner** |
| GitHub Actions | ✅ 免费（public 仓库） | 需镜像仓库到 GitHub |
| **本地 CI** | ✅ 零成本 | `tools\Run-Local-CI.ps1`，与 CI 步骤等价，报告入库 `docs/ci/` |

本地 CI 实测输出：
```
▶ 语法检查（全部 .ps1）            PASS  0.1s
▶ 内置自测（16 项）                PASS  1.9s
▶ Pester 回归测试（29 项）          PASS  3.9s
▶ SBOM 完整性校验（109 文件）       PASS  1.8s
▶ 版本一致性检查                    PASS  1.4s
结果：6 / 6 通过
```

## 6. 编写测试的约定

1. **每条新规则必须同时提供一个正例和一个反例**（反例防止过度拦截）。
2. 断言用 Pester 3/4/5 兼容写法（`Should Be` 而非 `Should -Be`）。
3. 集合成员判定用 `-contains | Should Be $true`（Pester 3 的 `Should Contain` 检查文件内容，不是集合）。
4. 测试不得修改系统状态（只构造内存对象）。

## 7. 函数级覆盖表（诚实版）

| 文件 | 函数 | 是否有单元测试 | 说明 |
| :--- | :--- | :---: | :--- |
| Sysmon-Collector.ps1 | `ConvertFrom-SysmonEventData` | ✅ | 8 个用例（映射/截断/容错） |
| Sysmon-Collector.ps1 | `Test-ImmuneSuppressed` | ✅ | 5 个用例（三类匹配 + 空事件） |
| Sysmon-Collector.ps1 | `Get-R16Pattern` | ✅ | 7 个用例（正则表逐项） |
| Sysmon-Collector.ps1 | `Test-RateLimited` | ✅ | 3 个用例（阈值 + 键隔离） |
| Sysmon-Collector.ps1 | `Get-ImmuneTolerance` | ✅ | 2 个用例（结构契约） |
| Sysmon-Collector.ps1 | `Invoke-RuleEngine` | ✅ | 32 个用例（R1–R19 正反样例） |
| Sysmon-Collector.ps1 | `ConvertFrom-SysmonEvent` | 间接 | 薄包装，依赖 `EventRecord`，由实机手测覆盖 |
| Sysmon-Collector.ps1 | `Invoke-Once` / `Invoke-Follow` | ❌ | 依赖事件日志与系统状态；由实机运行 + 基线脚本覆盖 |
| Sysmon-Collector.ps1 | `Write-Alert` / `Show-Stats` | ❌ | 副作用型（写文件/打印），价值低 |
| Sysmon-Collector.ps1 | `Invoke-SelfTest` | ✅（自举） | 本身就是测试执行器 |
| Rotate-Canaries.ps1 | `Get-RandomInt` | ✅ | 提取法测试：区间/边界/随机性 4 个用例 |
| Verify-SysmonIntegrity.ps1 | `Get-HashOrEmpty` | ❌ | 5 行纯查询，风险低 |
| Guerrilla-Response.ps1 | `Get-ProcessTreeIds` | ✅ | 提取法测试 5 个用例（含确定性递归验证） |
| Wallpaper-Guard.ps1 | 判定逻辑 | ❌ | 脚本式结构，建议抽 `Test-WallpaperCompromised` 后补 |

> 结论：**核心判定路径（事件标准化 → 白名单 → 规则 → 限速）已全部覆盖单元测试**；
> 未覆盖的集中在"副作用型/依赖系统状态"的函数，已在表中逐项说明原因。

## 8. 源码提取法（测试对生产代码零改动）

对带 `return` 早退的脚本，`dot-source` 会终止调用方（实测 Pester 3 下整份测试中断）。
因此对 `Rotate-Canaries.ps1` / `Guerrilla-Response.ps1` 采用：

```powershell
$def = Get-FunctionDefText -Path $脚本 -Name 函数名   # 从源码文本中截取函数定义
. ([scriptblock]::Create($def))                        # 在当前作用域定义该函数
```

优点：**不执行生产脚本、不引入测试接缝、不修改任何运行逻辑**。
局限（诚实）：只验证函数体逻辑，不验证它与脚本主流程的接线；接线由实机运行覆盖。


## 测试矩阵（143 项）

| 套件 | 文件 | 用例数 | 覆盖对象 | 运行方式 |
| :--- | :--- | ---: | :--- | :--- |
| 内置自测 | `Sysmon-Collector.ps1 -SelfTest` | 16 | 合成事件端到端 | 直接运行 |
| 规则回归 | `tests/Sysmon-Collector.Tests.ps1` | 35 | R1–R19 正反样例 | `tests\Run-Tests.ps1` |
| 纯函数 | `tests/Unit.Tests.ps1` | 27 | 事件标准化/白名单/速率/正则/随机数 | 同上 |
| 加固回归 | `tests/Hardening.Tests.ps1` | 12 | 360 哨兵/清创/拦截/演示脚本 | 同上 |
| 生产纯函数 | `tests/Production.Tests.ps1` | 44 | 白名单匹配、进程判定、受保护路径、回执哈希、排除规则、注入扫描、安全契约 | 同上 |
| Python 控制台 | `tests/test_console.py` | 25 | 控制台路径/解析/日志/资源防穿越/路由 | `python -m unittest discover -s tests` |
| Python 内核 | `tests/test_core.py` | 41 | 跨平台模型/白名单/规则/回执链/存储 | 同上 |
| 自身加固契约（P3） | `tests/SelfHardening.Tests.ps1` | 9 | 审计只读/干跑默认/ACL 修复顺序/文档完备 | 同上 |
| Deploy 静态契约（P3） | `tests/Deploy-Contract.Tests.ps1` | 8 | 无参数/覆盖语义/不删 C:\Ops/确定性内容 | 同上 |
| 完整性回退契约 | `tests/Integrity.Tests.ps1` | 9 | 系统二进制回退/参数/顺序契约 | 同上 |
| 免疫耐受/卸载契约（P0） | `tests/Immunity.Tests.ps1` | 12 | 预览不写盘/幂等/撤销/参数校验/卸载预览无副作用 | 同上 |
| console HTTP 冒烟（P0+P2） | `tests/test_console_http.py` | 11 | 起真服务：/、alerts、tolerance、logs、404、鉴权 | Windows |
| FreeBSD 适配器 | `tests/test_adapter_freebsd.py` | 72 | BSM 解析/复用 macOS/Tier 2 | 同上 |
| Android 适配器 | `tests/test_adapter_android.py` | 74 | ADB 解析/风险判定/Tier 3 | 同上 |
| macOS 适配器 | `tests/test_adapter_macos.py` | 45 | OpenBSM 解析/干跑/Tier 2 | 同上 |
| Python CLI | `tests/test_cli.py` | 12 | detect / verify-receipts / 参数 | 同上 |
| Windows 适配器 | `tests/test_adapter_windows.py` | 50 | Sysmon XML/JSONL → Event、动作干跑 | 同上 |
| Linux 适配器 | `tests/test_adapter_linux.py` | 58 | auditd 解析/hex/sockaddr/规则命中 | 同上 |

### 未覆盖与理由（不假装全测）

| 对象 | 为何不测 |
| :--- | :--- |
| `Guardian/PopupBlocker/Monitor/Watchdog` 主循环 | 常驻进程行为依赖真实系统状态，测试价值低于误杀风险 |
| `Wallpaper-Guard` | 每 2 分钟改壁纸，属系统副作用，收益 +2% 覆盖 < 风险 |
| `Deploy-All.ps1` | 幂等部署脚本，运行即改系统；只做语法与静态契约检查 |
| `Guerrilla-Response` 的挂起/取证 | 需要真实恶意进程，且属危险动作；只验证可逆阶段存在 |

