# 测试说明（Testing）

> 工程可信度的核心：**能跑，还要能证明。**
> 本项目全部测试无需 Sysmon、无需网络、无需管理员权限即可运行（除个别标注项）。

## 1. 运行方式

```powershell
# ① 内置自测：16 个合成事件，验证规则命中与不命中
computer\Sysmon-Collector.ps1 -SelfTest

# ② Pester 回归套件：29 个用例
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
| 规则单元 | Pester | 29 | 同上（更细的断言）+ 速率限制 + 免疫耐受 |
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
结果：5 / 5 通过，耗时 9.1 s
```

## 6. 编写测试的约定

1. **每条新规则必须同时提供一个正例和一个反例**（反例防止过度拦截）。
2. 断言用 Pester 3/4/5 兼容写法（`Should Be` 而非 `Should -Be`）。
3. 集合成员判定用 `-contains | Should Be $true`（Pester 3 的 `Should Contain` 检查文件内容，不是集合）。
4. 测试不得修改系统状态（只构造内存对象）。
