<p align="center">
  <img src="assets/aegis-logo-h.svg" width="340" alt="Aegis-Immune logo">
</p>

<h1 align="center">Aegis-Immune</h1>

<h3 align="center">双沙箱免疫安全中枢 · Immune Security Hub (ISH)</h3>

<p align="center"><strong>分层 · 特异 · 自愈 · 有记忆 · 可审计</strong></p>

<p align="center">
  <a href="https://microsoft.com/powershell"><img src="https://img.shields.io/badge/PowerShell-5.1-5391FE?logo=powershell&logoColor=white" alt="PowerShell 5.1"></a>
  <a href="https://www.microsoft.com/windows"><img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?logo=windows&logoColor=white" alt="Windows 10/11"></a>
  <a href="#"><img src="https://img.shields.io/badge/Architecture-Dual--Sandbox-8A2BE2" alt="Dual-Sandbox"></a>
  <a href="#"><img src="https://img.shields.io/badge/Immune%20Memory-Git-F05032?logo=git&logoColor=white" alt="Immune Memory Git"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="Apache-2.0"></a>
</p>

<p align="center"><strong>当前 v1.4.5</strong> · Apache-2.0 · Windows 10/11 + 阿里云 ECS</p>

---

## 🧬 一句话


> **把人体免疫系统，装进你的电脑。**
>
> 分层防御、特异性识别、免疫自稳、免疫记忆——且**绝不"免疫失调"**。


## ⏱️ 3 步跑起来

```powershell
# 方式 A：一键安装（推荐，自动部署 + 验收）
git clone https://gitee.com/zhangborui_2026/immune-security-hub.git C:\Ops
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1 -OpenConsole

# 方式 B：只要部署，不要验收
git clone https://gitee.com/zhangborui_2026/immune-security-hub.git C:\Ops
powershell -ExecutionPolicy Bypass -File C:\Ops\computer\Deploy-All.ps1   # 部署 9 组件 + 计划任务
C:\Ops\web\启动控制台.bat                                                  # 打开 Web 控制台
```

想看效果不必装：**项目介绍 PDF**（18 页，图文版）· **项目介绍 PPT**（17 页）· **演示视频**（待重制为通用版）· **v1.4.5 发布包**。



## ⚡ 一键演示（3 分钟，只读不改系统）

> 不用装、不用配，先看效果。**这个脚本只读**：不安装、不改配置、不删文件。

```powershell
powershell -ExecutionPolicy Bypass -File C:\Ops\tools\Demo-Aegis.ps1
```

它会依次展示四件事：

| 步骤 | 内容 | 你能看到 |
| :--- | :--- | :--- |
| 1 | 环境体检 | 守护进程 4/4 · 计划任务 · Sysmon 服务 · 免疫耐受 98 条 |
| 2 | 规则自测 | 16 条合成事件逐条验证 R1–R19 是否命中 |
| 3 | 真实采集 | 采集事件数 / 命中告警 / 压制噪声 / 耗时（只读统计） |
| 4 | 下一步 | 控制台、使用指南、自我评估报告入口 |

## 🔍 可核验证据（每一格都可点开验证）

| 证据 | 数字 | 在哪验证 |
| :--- | :--- | :--- |
| **自动化测试** | 16 自测 + **147** Pester + **449** Python | `computer\Sysmon-Collector.ps1 -SelfTest` · `tests\Run-Tests.ps1` |
| **本地 CI** | **6 / 6 通过** | [docs/ci/ci-report-latest.md](docs/ci/ci-report-latest.md) |
| **供应链完整性** | **130** 文件哈希锁定 | [sbom.json](sbom.json) · `tools\New-Sbom.ps1 -Mode Verify` |
| **实弹检测** | R16 命中 **2** 条 HIGH | [告警截图](docs/images/console-r16-alert.png) · `C:\Logs\Sysmon-Alerts.jsonl` |
| **误报清零** | 压制 **1,505** 条 / 误报 **0** | [对比截图](docs/images/console-noise-zero.png) |
| **后门清理验证** | `reg query` 退出码 **1**、IFEO 残留 **0** | 见 [v1.4.5 Release Notes](docs/RELEASE-NOTES-v1.4.5.md) |
| **动作治理协议** | **AI-CAP v1.0** · 7 类动作 · 回执哈希链 | [docs/AI-CAP-v1.0.md](docs/AI-CAP-v1.0.md) |

> 上面没有一个数字是"声称"——每条都对应一条可执行的命令、一个可打开的文件，或一张来自真实运行时的截图。

## 🎯 定位与能力对照


**定位**：本项目不是"一组个人脚本"，而是**安全基础设施层**——把"免疫耐受"抽象为统一配置标准（`immune-tolerance.json` + `Load-Immunity.ps1`），把"调度与自愈"抽象为常驻服务（`WatchdogSvc`），并提供统一控制面（Web 控制台）。任何终端防护方案都可以复用这套**标准 + 中枢**，而不必重写白名单逻辑。

| 能力维度 | 本项目证据 | 位置 |
| :--- | :--- | :--- |
| **技术创新** | 免疫耐受一等公民、Git 即免疫记忆、游击战四阶段、服务级自愈、双沙箱物理隔离 | 项目介绍 第 3、5 章 |
| **场景落地** | Windows 11 本机 + 阿里云 ECS 真实运行；一键部署（9 文件 + 8 任务）；控制台实时可查 | 第 7、8、10 章 |
| **开源治理** | Apache-2.0 + CONTRIBUTING / SECURITY / GOVERNANCE / 行为准则 + Issue & PR 模板 + 语义化版本 v1.4.4 + CHANGELOG | 仓库根目录 |
| **长期发展** | 三步可验证路线：v1.4.5（已发布，含一键安装）→ 策略库与一键体检 → **跨平台分级适配**（[方案](docs/跨平台改造方案.md)） | 第 12 章 |

> 说明：以上对照为项目自述，证据均可在仓库中直接验证（脚本、日志、截图、Git 历史）。


## 🏗️ 架构


```
┌──────────────────────────┐        ┌──────────────────────────┐
│  computer 沙箱（本地 PC）  │        │  server 沙箱（阿里云 ECS） │
│  Guardian · PopupBlocker  │        │  OpenCanary 蜜罐            │
│  Monitor · Cleaner        │        │  日报分析 · 源码审计        │
│  Watchdog · gdrive-imm.   │        │                            │
└────────────┬─────────────┘        └────────────┬─────────────┘
             │                                    │
             └────────  WireGuard（单向）  ────────┘
                      仅传日志，物理隔离
```

## ⚡ 核心特性


| 🧬 免疫概念 | 🛡️ 工程实现 |
| :--- | :--- |
| 三道防线 | 边界拦截 → 通用查杀 → 精准防御 |
| 免疫耐受 | `immune-tolerance.json` 统一白名单 |
| 免疫自稳 | `Watchdog` 守护进程，死即拉起 |
| 免疫监视 | `Monitor` + 服务器脚本审计 |
| 免疫记忆 | Git 版本控制白名单与脚本 |
| 防免疫失调 | 默认仅告警、限定目录、人工确认 |


## 🆚 和别的方案比

| | 商业 EDR | 360 类全家桶 | 纯脚本方案 | **Aegis-Immune** |
| :--- | :--- | :--- | :--- | :--- |
| 费用 | 按端点年费 | 免费但带广告与捆绑 | 免费 | **免费，Apache-2.0** |
| 白名单模型 | 厂商控制台 | 不透明 | 散落在各脚本 | **单一 JSON + 生命周期工具** |
| 部署 | Agent 下发 | 安装器 + 11 个内核驱动 | 拷脚本 | **一条命令，9 个文件** |
| 依赖 | 重型 Agent | 600MB+ 残留、多驱动 | PowerShell | **PowerShell 5.1 + 标准库** |
| 可核验证据 | 厂商报告 | 无 | 无 | **596 测试 · CI 6/6 · SBOM · 回执链** |
| 边界说明 | 少见 | 无 | 无 | **PRR + 红队推演写在仓库里** |

## 🚀 快速开始


```powershell
# 1. 一键部署（9 个文件 + 7 个计划任务）

powershell -ExecutionPolicy Bypass -File C:\Ops\computer\Deploy-All.ps1

# 2. 加白名单（自动提交 + 热生效）

C:\Ops\computer\Add-ImmuneTolerance.ps1 <进程名>

# 3. 预览 / 回滚

C:\Ops\computer\Add-ImmuneTolerance.ps1 <进程名> -Preview
C:\Ops\computer\Add-ImmuneTolerance.ps1 <进程名> -Undo

# 4. 安全深度清理（默认预览，-Execute 才删除）

powershell -ExecutionPolicy Bypass -File C:\Ops\computer\Deep-Cleaner.ps1 -ScanLargeFiles
powershell -ExecutionPolicy Bypass -File C:\Ops\computer\Deep-Cleaner.ps1
powershell -ExecutionPolicy Bypass -File C:\Ops\computer\Deep-Cleaner.ps1 -Execute
```

## 📦 组件


- **Guardian** — 流氓进程查杀
- **PopupBlocker** — 弹窗拦截
- **Monitor** — 健康监控
- **Cleaner** — 定期清理
- **Watchdog** — 自愈
- **Deploy-All** — 一键部署 / 重装恢复
- **immune-tolerance.json** — 免疫耐受白名单
- **Load-Immunity.ps1** — 白名单公共读取模块
- **Add-ImmuneTolerance.ps1** — 白名单生命周期管理（预览/新增/回滚/热生效）
- **Deep-Cleaner.ps1** — 安全深度清理（白名单 + 预览/执行 + 大文件扫描）
- **Verify-ImmuneTolerance.ps1** — JSON 完整性监控（FIM，篡改即告警并自动恢复）
- **Scan-PromptInjection.ps1** — 提示词注入扫描器（喂 AI 前先查）
- **WatchdogService.ps1** — 服务级看门狗（NSSM 包装，不依赖计划任务）
- **Guerrilla-Response.ps1** — 游击战响应引擎（敌进我退/敌驻我扰/敌疲我打/敌退我追）

## 🛡️ 蓝队加固（对抗红队 5 条路径）


| 攻击路径 | 加固措施 |
| :--- | :--- |
| ① 篡改免疫耐受 JSON | `Verify-ImmuneTolerance.ps1`（FIM）：与 Git HEAD 比对，篡改即告警并自动恢复 |
| ② 定向勒索避开金丝雀 | 动态诱饵：`Rotate-Canaries.ps1` 每小时随机改名金丝雀，`canaries.json` 存实时路径 |
| ③ Prompt 注入 | `Scan-PromptInjection.ps1`：外部内容喂 AI 前先扫可疑指令 |
| ④ 杀 Watchdog / 计划任务 | 服务级 `WatchdogSvc`（NSSM，不依赖计划任务）+ 被守护的守护者 |
| ⑤ 电源/休眠 | Guardian `ONSTART` 开机自启 + 服务级 Watchdog 兜底 |

---

## ⚔️ 游击战响应（终极战术）


> **敌进我退，敌驻我扰，敌疲我打，敌退我追。**
>
> 「战争的伟力之最深厚的根源，存在于民众之中。」
> 「战争的目的不是别的，就是'保存自己，消灭敌人'。」——《论持久战》

面对 APT / 内核级勒索等强大对手，绝不打阵地战：

| 阶段 | 战术动作 | 命令 |
| :--- | :--- | :--- |
| **敌进我退** | `NtSuspendProcess` 挂起（不硬杀，避免蓝屏/拒绝访问）+ `netsh` 阻断全部出站 → 让木马变瞎 | `-Phase Retreat -Target evil.exe` |
| **敌驻我扰** | 在 `%TEMP%`/AppData 撒 40+ 个同名 0 字节/乱码 `.dll`/`.exe`，破坏其自动更新与持久化 | `-Phase Harass -Target evil.exe` |
| **敌疲我打** | 挂起断网后：独占锁 + SHA256 + 移入 `C:\Ops\quarantine\`，原路径留不可执行占位符 | `-Phase Strike -Target evil.exe` |
| **敌退我追** | 内存 Dump（MiniDumpWriteDump）+ 哈希入 `threat-intel.json` + 证据包 WinSCP 上传云端蜜罐 | `-Phase Pursue -Target evil.exe -Upload` |

## 🤝 贡献与治理


| 文档 | 说明 |
| :--- | :--- |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 贡献指南（分支、提交规范、加白流程） |
| [SECURITY.md](SECURITY.md) | 安全策略（漏洞私下报告，72 小时内响应） |
| [GOVERNANCE.md](GOVERNANCE.md) | 治理结构与路线图 |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | 行为准则 |
| [CHANGELOG.md](CHANGELOG.md) | 版本变更记录 |
| [Issue 模板](.gitee/ISSUE_TEMPLATE.zh-CN.md) · [PR 模板](.gitee/PULL_REQUEST_TEMPLATE.zh-CN.md) | 提交缺陷/建议、发起合并请求 |

---

## 🖥️ 控制与调度中心（Web 控制台）


![Aegis-Immune 控制台](docs/images/console.png)

纯 Python 标准库实现（**零第三方依赖**），本地 `127.0.0.1:8808`，可完全离线运行。

| 模块 | 能力 |
| :--- | :--- |
| 实时资源 | CPU / 内存 / C 盘占用 + 近 40 次趋势曲线 |
| 进程管理 | 全量搜索、PID / 内存 / 完整路径、一键结束（系统关键进程受保护） |
| 事件流 | 聚合强杀、自愈、篡改、游击、清理等关键日志 |
| 计划任务 | 8 项任务状态、上次/下次运行、逐项启停 |
| 服务与守护进程 | WatchdogSvc 启停重启；Guardian / PopupBlocker / Monitor 在线状态与重启 |
| 免疫耐受 | 加白（写 JSON + git commit + 热生效）/ 预览 / 回滚 |
| 日志与报告 | 6 份日志关键字过滤；一键导出 Markdown 巡检报告 |

**可携带**：代码可放移动硬盘，自动探测防御系统根目录（`--ops-root`）；目标机未部署时降级为只读视图，不报错。

```bat
双击 web\启动控制台.bat
```

详见 [web/README.md](web/README.md)。

---

## 📚 文档


- [**扩展规则指南：3 步加一条检测规则**](./docs/扩展规则.md)
- [**开源项目拆解（20 个）→ 本项目的改造清单**](./docs/开源项目拆解-20个项目.md)　—— 共性规律、已落地改动、待办清单（历史分析）
- [**AGENTS.md：给 AI 智能体的安装与操作说明书**](./AGENTS.md)　—— 任何智能体可据此独立完成部署与验收
- [**Android 适配说明（Tier 3，ADB 旁路）**](./docs/platforms/android.md)
- [**Windows 端到端（E2E）真机验证：真实 Sysmon→规则→干跑→AI-CAP 回执**](./docs/platforms/windows-e2e.md)
- [**Linux 端到端（E2E）真机验证：采集→规则→干跑→AI-CAP 回执**](./docs/platforms/linux-e2e.md)
- [**Linux 24 小时压测（进行中）**](./docs/platforms/linux-soak-24h.md)
- [**开发者环境适配：写编译器时不必关掉防护**](./docs/开发者环境适配.md)
- [**开源"安全专家"项目调研（初筛 4 个方向）**](./docs/开源安全专家项目-调研.md)　—— 它们与我们的差异、可借鉴的 4 件事、不做的 3 件事
- [**FreeBSD 适配说明（Tier 2，audit(4)/BSM，复用 macOS 解析器）**](./docs/platforms/freebsd.md)
- [**macOS 真机验证：2 分钟、任何 Mac 都能跑**](./docs/platforms/macos-verification.md)　—— 脚本 `tools/Verify-MacOS.sh`，自动脱敏，不需要作者本人
- [**v1.4.6 发布说明（草稿）**](./docs/RELEASE-NOTES-v1.4.6.md)　—— P2 性能、P3 端到端、596 项测试、鸿蒙名额清理
- [**v1.4.6 发布检查单**](./docs/RELEASE-CHECKLIST-v1.4.6.md)　—— 照命令敲即可发布
- [**Android 真机验证：10 分钟、你自己的手机**](./docs/platforms/android-verification.md)　—— 脚本 `tools/Verify-Android.ps1`，只读、自动脱敏
- [**平台验证：请朋友代跑（macOS 必做 + Android 模拟器可选）**](./docs/平台验证-请朋友代跑.md)　—— 一次性任务包，附可直接转发的说明
- [**最终测试硬化清单（功能冻结后执行）**](./docs/最终测试硬化清单.md)　—— 按模块列"已覆盖/待补/不测及理由"，含 E2E 与验收门槛
- [**Aegis-Immune 使用指南**](./docs/使用指南.md)　—— 面向使用者：安装三步、九大功能（解决什么/怎么用/看到什么）、场景路径、10 个常见问题
- [免疫安全中枢 · 项目介绍](./免疫安全中枢-项目介绍.md)
- [免疫型安全防御体系设计蓝图](./免疫型安全防御体系设计蓝图.md)
- [生产环境可用性评估报告（PRR）](./Production-Readiness-Review.md)
- [红队推演：APT 攻击面分析](./docs/Threat-Model-APT-红队推演.md)　—— 以攻击者视角推演 5 条攻击路径与加固
- [AI 协作安全边界](./docs/AI-协作安全边界.md)　—— 破坏性操作清单与 Human-in-the-loop
- [Sysmon 事件驱动采集与行为规则引擎](./docs/Sysmon-事件驱动采集与规则.md)　—— 阶段二实现：R1–R7 规则 + 免疫耐受联动降噪　—— 对标企业级 EDR 的自我审查：边界、差距、四阶段路线图
- [免疫型安全防御体系设计蓝图 PDF](./免疫型安全防御体系设计蓝图.pdf) · [PRR PDF](./Production-Readiness-Review.pdf)

## 🧹 上下文降噪（R5 命中降噪）


检测的价值不在于"报得多"，而在于"报得准"。R5（敏感目录落盘）优化前在开发机 10 分钟窗口产生 **51 条告警、误报率约 89%**，现已两级降噪：

- **路径白名单**：`%TEMP%`、`%TMP%`、`Downloads`、`INetCache`、`Packages`、`C:\Ops\tools` 等开发高噪声目录直接放行；
- **速率限制**：同一父进程或同一目标目录，5 分钟内超过 10 次即转入静默，只保留一条低危汇总；
- **零容忍保留**：`\Startup\`、`\Tasks\` 落盘仍逐条告警——降噪不削弱关键检测面。
  
> **实测**：同机 20 分钟窗口内，写入 `D:\Temp` 的 1,150 次可执行落盘被白名单放行（优化前对应 51 条告警/10 分钟，现为 **0 条**）；而 Startup/Tasks 的落盘仍全部告警。

细节见 [SECURITY.md](SECURITY.md#r5-上下文降噪contextual-noise-reduction) 与 `computer/Sysmon-Collector.ps1`。

## 🎯 红队推演：我可以被打穿的地方


安全体系的可信度不在于"写了多少规则"，而在于**是否知道自己会在哪里漏**。本项目以定向 APT 视角自我建模，推演 5 条攻击路径：

| 攻击路径 | 关键破绽 | 加固状态 |
| :--- | :--- | :--- |
| ① 致盲 Sysmon | 采集器不验证 Sysmon 自身是否被篡改 | ✅ `Verify-SysmonIntegrity.ps1`（每 30 分钟） |
| ② 绕过 R1–R15 | 规则依赖命令行文本，内存执行不可见 | 🟡 15 条规则 / 21 项技术；行为链与内存扫描仍缺 |
| ③ 欺骗 FIM | 定时执行有真空期 | ✅ R16 覆盖注册表自启；R8 覆盖防御削弱；FIM 真空期待缩短间隔 |
| ④ 躲避金丝雀 | 只改名字会被"大小/时间/文件头"聚类识破 | ✅ 随机大小 / 文件头 / 时间 / 高熵内容 |
| ⑤ 反向利用信任链 | 提示词注入诱导 AI 执行破坏命令 | ✅ AI 破坏性操作人工二次确认 |

**明确未做**：内核隔离 HVCI（实测未启用）、内存执行检测（ETW/AMSI）、注册表自启规则、供应链完整性 —— 全部进入路线图，不假装不存在。

详见 [红队推演文档](docs/Threat-Model-APT-红队推演.md) 与 [AI 协作安全边界](docs/AI-协作安全边界.md)。
## 🎯 实测证据：自己打自己一拳

2026-11-01 12:06，作者在本机真实执行了一次 **IFEO 劫持**（`reg add "...\Image File Execution Options\sethc.exe" /v Debugger /d cmd.exe`）：

- **Windows Defender** 先弹「发现威胁」（第一层防御）
- **Aegis R16** 同时命中，落 HIGH 告警（T1547.001），控制台可见

![控制台告警截图](docs/images/console-r16-alert.png)

> 上图来自 Web 控制台「事件驱动告警」原始截图；上方四条 R2 为**修复白名单加载前**的自我噪声。

**噪声清零（同一台机器、同一条命令）**：修复白名单后，20 分钟窗口采集 2,000 条事件、**命中 0 条告警**、免疫压制 **1,505 条**自我噪声。

![噪声清零](docs/images/console-noise-zero.png)

**这次实测抓出两个真 bug**：① Sysmon 未采集 `Image File Execution Options` → R16 的 IFEO 分支是死代码；② `Load-Immunity.ps1` 是函数库，检测器却用 `&` 直接调用（不返回值）→ **免疫白名单从未生效**。两处均已修复：补齐采集后 R16 实测命中；修复加载后单次检测**压制 1,396 条自我噪声、0 误报**。



## 🧾 开源治理案例：第三方反馈当日闭环

2026-11-07，一位独立测试者 clone 仓库后做了一次复现，指出 `core/policy.py` 的白名单加载是 **fail-open**
（文件缺失/损坏时，`lsass` 从禁区消失）。当天完成：

| 环节 | 产出 |
| :--- | :--- |
| 复现 | 复跑其脚本，确认现象一致 |
| 修复 | `status=ok/missing/error` + 关键进程 fail-closed + `require_healthy()` |
| 回归 | 7 项测试锁死语义（`TestPolicyFailClosed`） |
| 回应 | 逐条回复 + 复测命令：[回复全文](docs/第三方反馈-2026-11-07-回复.md) · [处置记录](docs/第三方反馈-2026-11-07-处置.md) |
| 附带收获 | 为证明"抽核"无回归做了 Windows 双跑对比，反过来发现 R3 漏报与 R16 事件映射错误 |

> **别人提的问题，当天修、当天回执，并把证据写进仓库。**
> 这比"我们很重视社区反馈"这句话有用。

## 🛡️ 安全边界：白名单 fail-closed

白名单（免疫耐受）是"已知良好"的信任来源，因此它的**加载失败不能等同于"没有白名单"**：

| 状态 | 行为 |
| :--- | :--- |
| 文件缺失（`status=missing`） | 系统关键进程（lsass/csrss/winlogon/wininit/services）**仍是禁区**；动作路径需 `require_healthy()` 放行 |
| 文件损坏（`status=error`） | 同上，并保留解析错误信息，不静默降级 |
| 正常（`status=ok`） | 按名单匹配；禁区不可被白名单豁免 |

> 这条来自 2026-11-07 的一份**第三方复现反馈**——他发现旧实现把"缺失/损坏"都当成空白名单，
> 导致 `lsass` 从禁区消失。已修复并加 7 项回归测试，处置全过程见
> [`docs/第三方反馈-2026-11-07-处置.md`](docs/第三方反馈-2026-11-07-处置.md)。

## 🧭 自我校准：领先在哪，不领先在哪

> 有朋友评价这个项目"是领先的"。我把它拆开看——**只有交叉点上成立，整体并不领先**。

**真正领先的（个人项目里罕见的组合）：**

- **免疫耐受是一等公民**：统一 JSON 清单 + 生命周期工具（预览/提交/撤销），不是散落各脚本的 if 判断
- **Git 即免疫记忆**：安全基线交给版本控制，天然可追溯、可回滚
- **实弹取证，而非架构图**：真实执行 IFEO 劫持 → Defender 报毒 → Sysmon EventID 13 → R16 命中 → `reg query` 验证清除
- **可核验台账**：596 项测试 / CI 6-6 / SBOM 130+ 文件 / AI-CAP 回执哈希链，每条都能用一条命令复现

**明确不领先的（写在这里，而不是藏起来）：**

| 维度 | 现状 |
| :--- | :--- |
| 内核深度 | 无 EDR 驱动；minifilter 仅到工程骨架（未编译，见 `driver/README.md`） |
| 学术规范 | 无预印本、无第三方时间戳、无大样本统计（对比 TrueFellow/IAAP 的 20,000+ 轮数据） |
| 生产就绪 | TRL 4–5，三条结构性上限已写入 PRR |

**"意识"证据（被问就翻）：** 红队推演 5 条攻击路径 · PRR 三条结构性上限 · 596 项测试抓出"永不匹配"的真 Bug · 三次追问三次返工（单测 → 白皮书 → 愿景）。

> 结论：**赢不了"最强"，但很难输给一个"知道自己弱在哪"的人。**

## 🐞 工程化的一次真实翻车（诚实记录）

补齐单元测试时，一条用例红了：**R16 的 IFEO 劫持正则多了一个转义括号**（`\\(Image File Execution Options\\)`），导致 `IFEO\<程序>\Debugger` 这条持久化手法的**检测一直失效**。规则写了、测试没写，等于没写。

| 环节 | 做法 |
| :--- | :--- |
| **怎么补测** | **源码提取法**：从源码文本截取函数定义，在测试作用域内运行——不执行生产脚本、不加测试接缝、**生产代码零改动** |
| **为何等价** | 代码一个字节没变 → 行为等价是**构造性保证**，不是抽样验证 |
| **主动放弃** | `Wallpaper-Guard` 每 2 分钟运行、依赖系统状态，为 +2% 覆盖率去动已交卷的常驻脚本**不值得** → 写进诚实清单 |

结果：测试 **53 → 62 全绿**，生产代码改动 **0 文件**，抓出真实盲区 **1 处**。

> 感谢群内同学「雪豹（陈卓）」的一句"单元测试呢"——它补齐了工程化的最后一块拼图。

### 三次追问，三次返工（同一个同学）

这不是 bug 故事，是**认知校准**故事。群内同学「雪豹（陈卓）」连续问了三次，每次我都得改：

| 次序 | 他的问题 | 我改了什么 |
| :---: | :--- | :--- |
| ① | "**单元测试呢**？" | 补 33 个用例 → 62 项测试（后扩展到 143 项）；顺带抓出 **R16 IFEO 正则永不匹配**（写了很久的检测一直是瞎的） |
| ② | "**你知道一般什么资格才能发白皮书吗**？" | 承认命名越界 → 文档补《命名说明》，README 条目改称"个人技术说明" |
| ③ | "**你那个最多算愿景**"（不只是资质问题） | 承认**文体错位** → 把文档正名为《设计蓝图（Vision & Roadmap）》，白皮书 → 蓝图 |

**为什么写进来**：技术缺陷可以靠测试自查，但"名不副实""自我抬高"这类问题，**只有别人点破才看得见**。
三次追问分别对应三个层次——**代码正确性 → 行业惯例 → 文档自律**，一次比一次难承认，也一次比一次值钱。

## ⏱️ Benchmark（实测）

| 窗口 | 采集事件 | 命中告警 | 白名单压制 | 统计耗时 | 墙钟耗时 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 5 分钟 | 681 | **0** | 343 | 8.4 s | 10.0 s |
| 15 分钟 | 2000（触顶） | **0** | 1,213 | 22.4 s | 25.0 s |
| 30 分钟 | 2000（触顶） | **0** | 1,205 | 22.4 s | 25.4 s |

**吞吐 ≈ 85–89 事件/秒**；Sysmon 内存 **19.1 MB**；单次 CPU 占空比 ≈ **1.2%**（PRR 目标 < 3% 达标）。
**诚实说明**：15/30 分钟窗口都停在 2000 条 —— 是采集上限截断，不是处理不过来；改进项已写入 [docs/benchmark.md](docs/benchmark.md)。

## 🧪 测试


```powershell
# 内置自测（12 个合成事件，无需 Sysmon）

computer\Sysmon-Collector.ps1 -SelfTest

# Pester 套件（23 个用例：R1–R19 正反样例 / 白名单压制 / R5 上下文白名单 / 速率限制）

tests\Run-Tests.ps1 -Detailed
```

| 套件 | 用例数 | 状态 |
| :--- | ---: | :--- |
| `-SelfTest` | 16 | ✅ 全通过 |
| Pester | 147 | ✅ 全通过（35 规则 + 27 单元 + 12 加固回归 + 44 生产纯函数 + 12 P0 硬化 + 9 完整性回退） |
| Python（console.py） | 25 | ✅ 全通过（路径/解析/日志/资源防穿越/路由） |
| Python（core 跨平台内核） | 41 | ✅ 全通过（模型/白名单/规则/回执链/存储） |
| Python（console HTTP 冒烟） | 11 | ✅ 全通过（起真服务/路由/404/鉴权 401） |
| Python（core CLI） | 12 | ✅ 全通过（detect / verify-receipts / 参数校验） |
| Python（Windows 适配器） | 50 | ✅ 全通过（Sysmon XML/JSONL → Event、动作干跑） |
| Python（Linux 适配器） | 58 | ✅ 全通过（auditd 解析/hex/sockaddr/数字 syscall/规则命中） |
| Python（Linux 自愈） | 19 | ✅ 全通过（unit 校验/干跑/确认/重试） |
| Python（Android 适配器） | 74 | ✅ 全通过（ADB 解析/风险判定/Tier 3 干跑） |
| Python（FreeBSD 适配器） | 72 | ✅ 全通过（BSM 解析/复用 macOS 解析器/Tier 2） |
| Python（macOS 适配器） | 45 | ✅ 全通过（OpenBSM 解析/干跑动作/Tier 2） |
| **合计** | **596** | ✅ 全绿，CI 6/6 |
## 🚧 第三方组件软禁（Confine）


对"卸载后仍留驻"的第三方安全/清理类组件（自启动、常驻服务、改写壁纸、联网推送），提供**保留功能、切断能力**的软禁方案：

| 手段 | 脚本 | 说明 |
| :--- | :--- | :--- |
| 移除自启动 | `computer/Confine-ThirdParty.ps1` | 只删 HKCU Run 项，程序本体保留、可手动启动 |
| 切断联网 | 同上（防火墙入站+出站规则 `Aegis-Confine-*`） | 本地功能（如护眼）不受影响，但无法更新/推送/改壁纸 |
| 常驻服务降级 | 同上 | 服务停止并改为手动启动，不删除、可恢复 |
| **壁纸守卫** | `computer/Wallpaper-Guard.ps1` + 计划任务 `AegisWallpaperGuard`（每 2 分钟） | 壁纸被改回第三方推广路径即自动恢复并记日志 |

所有操作先备份到 `C:\Ops\quarantine\360-remnants\<时间戳>\`，附完整回滚命令；变更记录写入 `C:\Logs\360-confine_*.log`。

## 🗂️ 源与成品分离（可重建原则）

**教训来自一次真实事故**：另一个项目的两个补丁脚本（`_patch_protocol.py` / `_patch_en_protocol.py`）被误删且从未入库——**物理删除、无法恢复**。

本项目据此确立一条规则：**源入库，成品不入库**。

| 类别 | 是否入库 | 位置 |
| :--- | :--- | :--- |
| 视频场景源（16 个 HTML） | ✅ | `docs/video-src/s*.html` |
| 视频旁白稿 + 构建手册 | ✅ | `docs/video-src/narration.md` / `build-notes.md` |
| 项目介绍源（图文 HTML：`Aegis-Immune-项目介绍.html`；纯文本：`docs/项目介绍-通用版.md`） | ✅ | 仓库根目录 |
| 视频成片 / 片段 / 渲染图 / TTS 音频 | ❌ | 本地 `docs/video/`（可再生） |
| PDF / PPTX 成品 | ❌ | 随发布包分发（可重建） |

> 判断标准只有一句：**"删了能不能再生？"** 不能再生的（文案、编排、构建参数）必须入库；
> 能再生的（渲染图、音频、合成视频）留在本地即可。


### 360 回归哨兵（2026-11-06 新增）

**背景**：2026-11-01 19:34，360 安全卫士在清理后约 8 小时被重新安装（父进程证据已被 Sysmon 滚动清掉），
此后它靠**自更新**反复恢复服务与自启（11-03 / 11-04 / 11-06 多轮 7045 服务安装事件）。

**处置**（`computer/Watch-360Return.ps1` + 计划任务 `Aegis360Sentinel`，每 15 分钟）：

| 标记 | 检测内容 |
| :--- | :--- |
| 目录 | `C:\Program Files (x86)\360`、`C:\ProgramData\360safe` |
| 驱动 | `System32\drivers\360*.sys`、`IOMap64.sys` |
| 服务 | `ZhuDongFangYu`、`Q360AMPPL` 及含 360 的服务 |
| 自启 | `Run\360Safetray` |
| 进程 | `360Tray` / `ZhuDongFangYu` / `safesvr` / `360UDiskPro` |
| 任务 | `Qihoo*` |

检测到即：写 `C:\Logs\Aegis-360Sentinel.log` 与 Aegis 告警（规则 `R-360`），并**软禁**——
停服务并改 Manual、移除自启（备份 `.reg`）、阻断主程序联网、禁用其计划任务。
**驱动与文件保留**，保持可逆；彻底卸载仍需走官方卸载器。

> 已知限制：360 的自我保护驱动会拒绝结束其主进程（`Access is denied`），
> 因此软禁的实际效果是"**断自启 + 断网 + 断任务**"，重启后它不会自行启动。

### 事件复盘：一次完整的"发现 → 卸载 → 清创 → 防御"闭环

> 2026-11-01 清理后约 8 小时被装回，11-06 完成彻查与清除。完整时间线、两次失败尝试与教训见
> [docs/事件复盘-360-回归.md](docs/事件复盘-360-回归.md)。

| 环节 | 工具 | 结果 |
| :--- | :--- | :--- |
| 发现 | Aegis R16 / 新增 `R-360` | 三次抓到 `Run\360Safetray` 写入 |
| 软禁 | `computer/Watch-360Return.ps1` + 任务 `Aegis360Sentinel`（每 15 分钟） | 清自启 / 停服务 / 断网 / 禁任务 |
| 卸载 | 360 官方 `uninst.exe` | 672 MB → 108.8 MB |
| 清创 | `computer/Remove-360Leftovers.ps1`（两阶段：重启前删键、重启后删文件） | 服务键 0 / 驱动文件 0 / 目录 0 |
| 防御 | `computer/Deny-360Install.ps1`（SRP 21 条规则 + 桌面说明） | 伪装安装器被系统拒绝（实测） |

**两条硬教训**：

1. **AppLocker 在本机不可用**——其"允许所有"规则建不起来，一旦启用会拦截全部程序（实测 notepad 无法启动），最终改用 **SRP + 完整路径**规则（目录规则与 `C:\Users\X\Desktop\*360*.exe` 均已实测拦截成功）；
2. **`IOMap64.sys` 经验签属 ASUS**，不是 360 的驱动——清理时必须保护，不能当残留删掉。

## 🧩 内核级路线（阶段三）


用户态体系只能"事后发现"，对手的第一选择是让检测器看不见（直接系统调用、进程镂空、关闭 ETW）。
阶段三分两步走，**只把验证过的写成"已完成"**：

| 里程碑 | 内容 | 状态 |
| :--- | :--- | :--- |
| M0 | 可行性评估（工具链/签名/虚拟化） | ✅ 完成 → 本机无 WDK、CPU 虚拟化关闭、无 EV 证书 |
| **M1** | **注入与篡改检测**：Sysmon 8/10/25 + R17–R19 | ✅ 完成，自测 16/16、Pester 29/29 |
| M2 | 驱动工程骨架（minifilter + 进程回调 + 通信协议） | 🟡 代码就绪，**未编译** |
| M3 | 编译/签名/加载验证 + Driver Verifier | ⬜ 阻塞于 WDK 与 EV 证书 |

详见 [`docs/Stage3-Kernel-Roadmap.md`](docs/Stage3-Kernel-Roadmap.md) 与 [`driver/README.md`](driver/README.md)。

## 📦 供应链完整性（SBOM）


```powershell
tools\New-Sbom.ps1 -Mode New      # 生成 sbom.json（103 文件 SHA-256 + 依赖清单）

tools\New-Sbom.ps1 -Mode Verify   # 校验：任何篡改/缺失即非零退出

```

实测结果：**103/103 一致，0 篡改、0 缺失**。零第三方运行时依赖（PowerShell 5.1 + .NET；控制台用 Python 标准库）。
## 🏗️ 工程化与开源治理

### 比赛结束后的收尾：测试 62 → 143（2026-11-06 夜）

比赛结果公布后，做了一轮**纯加固、不改运行逻辑**的收尾。目标不是"覆盖率好看"，而是**把已经踩过的坑变成回归测试**。

| 批次 | 文件 | 数量 | 做法 | 目的 |
| :--- | :--- | ---: | :--- | :--- |
| 规则回归 | `tests/Sysmon-Collector.Tests.ps1` | 35 | 正例 + 反例事件 | 规则命中/不命中 |
| 纯函数 | `tests/Unit.Tests.ps1` | 27 | **源码提取法**（AST 截取函数） | 不碰生产代码也能测 |
| 加固回归 | `tests/Hardening.Tests.ps1` | 12 | 静态契约 + 函数提取 | 防"哨兵自伤""误删华硕驱动" |
| 生产纯函数 | `tests/Production.Tests.ps1` | 44 | 白名单匹配/进程判定/哈希链/随机源/注入扫描 | 把核心判定逻辑锁死 |
| Python 侧 | `tests/test_console.py` | 25 | 标准库 unittest + 临时目录夹具 | 控制台解析与**路径穿越防护** |

**方法论**：所有 PowerShell 测试都用 `[Parser]::ParseFile()` 提取函数定义，再 `[scriptblock]::Create()` 执行——**生产脚本 0 行改动**，行为等价由构造保证。

**这轮真正修掉的问题**：

1. **`asset_path()` 目录穿越**（唯一的生产代码改动，3 行）：`../secret.txt` 原本能逃出 assets 目录；已用 `basename` 归一化，并加了三个穿越用例锁死。
2. **`Deploy-All.ps1 -Uninstall` 是文档里的假命令**：Deploy-All 根本没有参数。改为新增独立脚本 `computer/Uninstall-Aegis.ps1`（默认预览、先备份任务 XML、保留数据，`-Confirm` 才执行）。
3. **CI 从 5 步扩到 6 步**：新增 Python 单元测试步骤；解释器探测会先跑 `--version`，避免 Windows 商店假 `python.exe`（返回 9009）导致误报。
4. **BOM 事故**：用脚本改 `.ps1` 时丢了 UTF-8 BOM，PowerShell 5.1 按 ANSI 读取 → 中文乱码、语法崩。已修复，并重申 `.editorconfig` 的「.ps1 必须带 BOM」规则。

> 这轮没有加任何新功能。所有改动只有三类：**测试、文档、一个卸载脚本**。
> 判断标准始终是那句：**"删了能不能再生？改坏了能不能回滚？"**



| 维度 | 交付物 |
| :--- | :--- |
| **许可与合规** | `LICENSE`（Apache-2.0）· `NOTICE` · 依赖清单见 `sbom.json` |
| **治理文件** | `CONTRIBUTING.md` · `GOVERNANCE.md` · `CODE_OF_CONDUCT.md` · `SECURITY.md`（含例外登记 E-001） |
| **版本管理** | 语义化版本 · `CHANGELOG.md` 逐版本记录 · annotated tag · `tools/Check-Version.ps1` 强制一致性 |
| **测试体系** | 16 项内置自测 + **118 项 Pester**（规则 35 + 单元 27 + 加固回归 12 + 生产纯函数 44） · `docs/TESTING.md`（含规则↔用例映射与未覆盖清单） |
| **CI 流水线** | `.github/workflows/ci.yml`（GitHub Actions）· `.workflow/ci.yml`（Gitee Go）· **本地 CI 执行器** `tools/Run-Local-CI.ps1`，报告见 [docs/ci/ci-report-latest.md](docs/ci/ci-report-latest.md) |
| **静态检查** | `PSScriptAnalyzerSettings.psd1` · 全脚本语法门禁 |
| **源与成品分离** | 视频/PDF **源文件入库**（`docs/video-src/`、`docs/项目介绍-通用版.md`），成品（mp4/pdf/pptx）不入库——可从源一键重建，避免"删了就没了" |
| **供应链完整性** | `sbom.json`（130 文件 SHA-256）· `tools/New-Sbom.ps1 -Mode Verify` |
| **架构与流程** | `docs/ARCHITECTURE.md` · `docs/RELEASE-PROCESS.md`（10 步发布清单）· `docs/ROADMAP.md` |
| **规范** | `.editorconfig`（PS1 强制 BOM）· `.gitattributes`（换行/二进制策略） |
| **模板** | `.gitee/ISSUE_TEMPLATE.zh-CN.md` · `.gitee/PULL_REQUEST_TEMPLATE.zh-CN.md` |
## 🙏 致谢

- **杭州深度求索人工智能基础技术研究有限公司**：本项目在架构设计、底层逻辑映射、PowerShell 脚本生成与 Git 工作流编排中，深度使用了 **DeepSeek 模型** 与 **DSH 智能体**。它不仅是代码生成器，更是本项目的联合架构师。
- **群内同学「雪豹（陈卓）」**：**三件事，一件比一件值钱**：① 一句"单元测试呢" → 当时 62 项、如今 143 项测试 + 抓出 R16 IFEO 正则盲区；② **两次追问「白皮书」**：先指出命名越界（行业白皮书需机构资质），再点破**文体错位**——"你那个最多算愿景"→ 文档正名为《设计蓝图（Vision & Roadmap）》并补《命名说明》；③ 为本仓库点 Star。
- **「蒋平」（1993 年生，吉林大学机械专业）**：TrueFellow / IAAP「执意对齐检测协议」作者。本项目在定位时参考了他的问题域（AI 信任链），由此明确了自己的坐标——**他管"方向是否被带偏"（认知层），我管"动作是否越权"（执行层）**；两者的边界已在 `docs/AI-CAP-v1.0.md` 中声明。感谢他为本仓库点星。
- **所有提出质疑与建议的同学**：这些意见比赞美更有价值。


![视频片尾鸣谢卡](docs/images/video-thanks-card.png)

> 上图为演示视频片尾的鸣谢卡（5:18–5:45）。文字版见 `README`、`项目介绍 PDF` 与 `项目介绍 PPT` 结语页。

## 📄 License


本项目采用 **Apache License 2.0** 开源许可证，详见 [LICENSE](./LICENSE)。
