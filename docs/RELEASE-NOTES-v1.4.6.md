# v1.4.6 发布说明

> 状态：**已发布**（2026-11-08）。发布前 24h 压测数据已实测填入第 6 节；证据在 `docs/platforms/linux-soak-24h-evidence/`。
> 发布流程：版本对齐 → CI 6/6 → 打 tag `v1.4.6` → `tools\Build-Release.ps1` → Gitee Release。
> 基线：v1.4.5（tag `02be4d6`，未移动）；本版累计 **53 个提交、137 个文件、+19,491 / −1,094 行**。

---

## 0. 一句话

**v1.4.6 不是"加功能"，而是把"能跑"变成"能证"**：修掉一个 fail-open 安全缺陷、修掉两个检测规则错误、
把三个性能热点降到毫秒级，并在 Windows/Linux 两侧各跑通一条**真实事件 → 规则 → 干跑 → 回执 → 篡改检测**的端到端链路。

---

## 1. 版本定位：v1.4.6 与 v1.4.5 的区别

| 维度 | v1.4.5（2026-11-07 前） | **v1.4.6（本版）** |
| :--- | :--- | :--- |
| 定位 | 一键安装 + AI 可操作 + 瘦身包 | **安全正确性 + 性能 + 可复现证据链** |
| 白名单加载失败 | **fail-open**（`lsass` 从禁区消失） | **fail-closed**（关键进程不依赖白名单；`require_healthy()` 硬门槛） |
| 检测规则 | R3 漏报 `curl -s http://…`；R16 漏 Sysmon 12/14 | 两侧统一修复；**双跑对比 3000 事件差异 0** |
| journalctl 回退 | **实际恒 0 条**（short 格式解析失败） | `-o export` 重建；真机 **1000 事件 / 12 条 R3** |
| console `/api/status` | **26.35 s / 13.1 MB** | **4.4 s / 5.5 KB**（缓存命中 0.01 s） |
| 回执链追加 3000 条 | 14.37 s（O(n²)） | **0.09 s**（摊还 O(1)） |
| 白名单 10k×10k 查询 | 25.40 s | **< 0.01 s** |
| 端到端 | Linux 采集→规则；systemd 自愈 | **Windows + Linux 各一条完整 E2E（含回执与篡改检测）** |
| 平台矩阵 | Windows / Linux | Windows / Linux / macOS(T2) / Android(T3) / FreeBSD(T2)；**鸿蒙取消**（ADR） |
| 自动化测试 | 301 | **596**（Pester 147 + Python 449） |
| 工作区体积 | 353 MB | **46.9 MB**（旧包/中间产物归档到 `D:\Aegis-Archive`） |

---

## 2. 安全修复（来自第三方复现反馈）

2026-11-07，一位独立测试者 clone 仓库后指出：`core/policy.py` 的白名单加载是 **fail-open**——
文件缺失/损坏时 `is_forbidden('lsass')` 返回 `False`。**这条成立，当天修复。**

| 项 | 内容 |
| :--- | :--- |
| 根因 | 旧实现把"缺失"与"损坏"都静默当成"空白名单" |
| 修复 | `Tolerance.status` = `ok / missing / error`；`is_forbidden()` 对系统关键进程（lsass/csrss/winlogon/wininit/services）**不再依赖白名单**，名字与路径双查 |
| 动作门槛 | 新增 `policy.require_healthy()`：白名单降级即抛 `PolicyDegradedError`，供所有真实执行路径使用 |
| 回归 | **7 项测试**（缺失/损坏时关键进程仍是禁区、路径判定、降级不放大信任…） |
| 文档 | README 新增《安全边界：白名单 fail-closed》；逐条回复见 `docs/第三方反馈-2026-11-07-回复.md` |

---

## 3. 检测规则修复（双跑对比顺带挖出）

为证明"抽核（PS 规则 → Python core）没有改变行为"，新增 **Windows 双跑对比**：同一批 3000 条真实 Sysmon 事件
分别喂给 PowerShell 规则引擎与 Python core，逐规则比命中数。第一轮就暴露两处错误：

| 问题 | 根因 | 修复 |
| :--- | :--- | :--- |
| **R3 漏报**：`curl -s --max-time 1 http://…` 不命中 | PS 正则只匹配 `curl\s+http` 紧邻形式 | 两侧统一为 `(curl\|wget)(\.exe)?\b.*\shttps?://` |
| **R16 计数 2 vs 1** | Python 只把 Sysmon EventID 13 当注册表事件；12（键创建/删除）、14（重命名）同样是注册表修改 | 适配器映射 12/13/14 → `registry_write`，补 `target.path` |

**结果**：R1/R2/R3/R6/R16 命中 **PS=10 / PY=10，差异 0**（事件 3000/3000）。
工具：`tools/Compare-Adapters.ps1` + `Sysmon-Collector.ps1 -ReplayXml`（只读回放）。
报告：`docs/platforms/windows-dualrun.md`。

---

## 4. P2 性能：三个热点，全部实测

| 场景 | 修复前 | 修复后 | 提升 |
| :--- | ---: | ---: | ---: |
| console `/api/status`（首次） | **26.35 s / 13.1 MB** | **4.4 s / 5.5 KB** | ~6× / 2400× |
| console `/api/status`（8s 缓存内） | 26.35 s | **0.01 s** | >2600× |
| AI-CAP 回执逐条追加 3000 条 | 14.37 s（O(n²)） | **0.09 s** | ~160× |
| 白名单 10k 条 × 10k 次查询 | 25.40 s（每次重建集合） | **< 0.01 s** | >2500× |

### 根因（都不是"调参"，是 bug）

1. **FIM 段把 PSObject 整个序列化**：`Get-Content -Tail 6` 返回 PSObject 包装字符串，
   `ConvertTo-Json -Depth 6` 把 `PSDrive/Provider/ImplementingType` 等 .NET 类型图全写进去 —— **单条 2.2 MB、6 条 13 MB**。
   修复：`| ForEach-Object { [string]$_ }`。
2. **计划任务逐个查**：`Get-ScheduledTask -TaskName X` × 8 ≈ **4.56 s**。修复：一次枚举 + 本地过滤（1.4 s）。
3. **回执链 `last_hash()` 每次全量扫描** → 逐条追加 O(n²)。修复：尾部倒序扫描（摊还 O(1)）。
4. **白名单每次判定重建集合** → O(n) 每查。修复：`Tolerance` 加载时预计算 `frozenset`。

`console.py` 另加 **8 秒 TTL 缓存** + `?refresh=1` 强制重采；`/api/status` 响应结构保持兼容。

---

## 5. P3 端到端验证：Windows 与 Linux 双 PASS

### 5.1 Linux（Ubuntu 22.04.5 / auditd 3.0.7 真机）

| 项 | 结果 |
| :--- | :--- |
| 真实样本 | `ausearch` 导出 15 行 → 2 个事件（process_create + network_connect） |
| 规则 | **1 条 R3**（`curl … /x.sh \| sh`） |
| 干跑动作 | `restart_service` → `commands` 非空、unit **inactive → inactive（未执行）** |
| AI-CAP 回执 | `sha256:f5c2a2c1…`，`verify_chain ok=True total=1`；官方 CLI `verify-receipts` 退出码 0 |
| 篡改检测 | 改 `outcome/evidence` → `hash mismatch`，CLI 退出码 1 |
| 旁路影响 | 24h soak 规则 1→1、PID 存活；**全程未用 `auditctl -D`** |

证据：`docs/platforms/linux-e2e.md` + `linux-e2e-evidence/`（13 文件，manifest 校验 0 mismatch）。

### 5.2 Windows（本机 Win11 / Sysmon 真机）

| 项 | 结果 |
| :--- | :--- |
| 真实事件 | 窗口 16 条 Sysmon 事件，其中 2 条为触发的 `curl.exe … http://127.0.0.1:1/x.sh` |
| 规则 | **R3 × 2** |
| 干跑动作 | `kill_process` → `taskkill /PID … /T /F`（**PID 仍存活**）；`quarantine_file` → `Move-Item`（未执行） |
| AI-CAP 回执 | genesis `prev_hash=0`，`verify_chain ok=True` |
| 篡改检测 | 副本 → `hash mismatch` ✅ |

证据：`docs/platforms/windows-e2e.md` + `windows-e2e-evidence/`；脚本 `tools/e2e_windows.py`（12 项断言全 PASS）。

---

## 6. Linux 24 小时采集压测（实测完成）

> 压测：2026-11-07T01:20:04+08:00 → 2026-11-08T01:20:10+08:00（阿里云 ECS + auditd，`execve` key=`aegis_soak`）。
> 数据由 `tools\Collect-Soak24h.ps1` 于 2026-11-08 01:21 从服务器实时拉取，证据在 `docs/platforms/linux-soak-24h-evidence/`。

| 指标 | 10 分钟样本（已归档） | **24 小时（实测）** |
| :--- | ---: | ---: |
| 运行时长 | 10 分钟 | **86,400 s（100.0% 覆盖，无中断）** |
| 事件总量 / 速率 | 19,913 / 33.19 事件/s | **2,862,111 / 33.13 事件/s**（峰值 ≈77.3/s） |
| lost / backlog | 0 / 0 | **lost=0（2,881 个采样点全部为 0）；backlog 峰值 16 / 8,192** |
| 日志增长 | 27.00 MiB / 10 min | **3,917.02 MiB（≈163 MiB/小时），轮转 490 次** |
| auditd CPU | 0.50% | **均值 0.51%，峰值 1.20%** |
| auditd RSS | — | 峰值 2,316 kB |
| 整机 CPU | — | 均值 17.97%，峰值 54.00%（含压测驱动器自身开销） |
| 结论 | 不丢事件；**短板是日志留存**（5×8 MiB 仅约 15 分钟历史） | **24h 不丢事件、开销稳定**；按本次写入速率，40 MiB 日志仅可回看 **≈14 分 42 秒**——日志留存仍是第 1 限制项 |

详见 `docs/platforms/linux-soak.md` / `linux-soak-24h.md`。

---

## 7. 测试：301 → **619 项**

| 套件 | v1.4.5 | v1.4.6 | 新增内容 |
| :--- | ---: | ---: | :--- |
| Pester | 118 | **147** | +12 免疫耐受/卸载契约（P0）、+9 完整性回退（P1）、+8 Deploy 静态契约（P3） |
| Python | 183 | **449** | core 规则/白名单/回执性能、Windows 12/14 边界、journalctl 回退、自愈、console HTTP 冒烟与 status 性能 |
| 合计 | 301 | **596** | CI 6/6 全绿 |

### 7.1 单元测试做了没？——做了，而且"单元测试 + 端到端"两层都有

| 层次 | 覆盖 | 现状 |
| :--- | :--- | :--- |
| **单元/契约测试** | 619 项：core（模型/策略/规则/回执/存储）、CLI、四个适配器、web console、危险脚本安全契约、卸载器预览契约、完整性回退、Deploy 静态契约 | ✅ 全绿 |
| **端到端（真机）** | Linux：auditd→规则→干跑→回执→篡改；Windows：Sysmon→规则→干跑→回执→篡改；Linux 自愈 inactive→active | ✅ 双 PASS |
| **性能回归** | 5000 条回执追加 <3s、10k 名单查询 <2s、console status 首次/缓存断言 | ✅ 有阈值锁死 |
| **双跑对比** | PS 规则 vs Python core，3000 真实事件，差异 0 | ✅ 已固化脚本 |

**未覆盖（诚实清单，见 `docs/最终测试硬化清单.md`）**：
macOS/Android/FreeBSD **未真机验证**（适配器与离线测试已就绪）；
`Deploy-All` 真幂等需隔离环境；`Guerrilla-Response` 真实挂起/取证不测（不可逆）；
内核驱动骨架无测试（未编译）。

---

## 8. 平台矩阵变化

| 平台 | 状态 |
| :--- | :--- |
| Windows | Tier 1 ✅（双跑差异 0 + E2E PASS） |
| Linux | Tier 1 ✅（采集/规则/自愈/10min soak/E2E PASS） |
| macOS | Tier 2 🟡 适配器 + 2 分钟验证脚本（`tools/Verify-MacOS.sh`，任何 Mac 可跑），**未真机验证** |
| Android | Tier 3 🟡 ADB 旁路适配器（74 项测试），**未真机验证** |
| FreeBSD | Tier 2 🟡 audit(4)/BSM 适配器（复用 macOS 解析器，72 项测试），**未真机验证** |
| 鸿蒙 | ⛔ **取消**（ADR：无真机、需求薄、维护成本不对称） |

---

## 9. 鸿蒙"死名额"清理逻辑（运维说明）

> 背景：鸿蒙适配器的子智能体被取消后，其**成员槽位仍被占用**（DSH 当前**没有删除 spawn 型 teammate 的 API**，
> `agent_teams_remove_member` 只对 AgentTeams 成员有效，对本会话不适用）。

**已完成的清理**（写进仓库，可审计）：

| 步骤 | 动作 | 位置 |
| :--- | :--- | :--- |
| 1 | 中断运行（状态 `inactive`，不再消耗模型） | `interrupt_agent harmony-adapter` |
| 2 | 删除任务板条目（task-7） | 任务板 |
| 3 | 实验代码归档（不删、不占仓库） | `D:\Aegis-Archive\20261107\harmony-experiment\`（`hdc.py` 40 KB / `adapter.py` 33 KB / `__init__.py`） |
| 4 | 决策记录（含重新评估条件） | `docs/决策记录-不做鸿蒙.md` |
| 5 | 不再向其发消息（避免"唤醒"重新占用） | 纪律 |

**若需要真正释放名额**（二选一，只能在设置页/会话层操作）：

1. 把「子智能体并行数量上限」从 **8 调高**（如 12）——推荐，不影响上下文；
2. **重启会话**——名额清空，但会丢失当前会话记忆。

**经验**：spawn 型 teammate 是"耐久"的，取消任务≠释放槽位；**8 个槽位要按"会长期占用"来规划**，
团队名额满时改用 `subagent`（独立托管、不占团队名额，本版 3 个并行任务就是这么跑完的）。

---

## 10. 其它

| 项 | 内容 |
| :--- | :--- |
| 仓库精简 | `C:\Ops` **353 MB → 46.9 MB**；旧发布包/中间产物归档 `D:\Aegis-Archive\20261107`（222.6 MB，可取回） |
| 新增文档 | 开发者环境适配、开源安全专家项目调研、最终测试硬化清单、第三方反馈回复/处置、各平台 E2E 与压测记录 |
| Sysmon 完整性 | 仓库不再带 `Sysmon64.exe` 后，校验脚本支持**回退到系统二进制**（并已重建基线） |
| 安装器 | `Add-ImmuneTolerance` 新增 `-Root/-NoGit/-NoReload`（可测试性）与进程名校验；Git 提交收敛到白名单文件本身 |

---

## 11. 升级说明

1. **无破坏性变更**：`/api/status` 响应结构不变（体积变小、新增可选 `?refresh=1`）；`Add-ImmuneTolerance` 新参数可选。
2. **规则语义变化**（预期内）：R3 会更灵敏（`curl -s http://…` 现在会命中）；R16 现在覆盖 Sysmon 12/14。
   若出现新告警，先看 `docs/扩展规则.md` 再决定是否加白。
3. **白名单**：文件格式不变；若白名单缺失/损坏，现在会**明确进入降级状态**（关键进程仍是禁区，动作路径被拒绝）。
4. 升级方式：`git pull` + 重新部署（或解压 v1.4.6 发布包覆盖）；console 需重启以启用缓存。

---

## 12. 已知限制（不隐藏）

| 项 | 说明 |
| :--- | :--- |
| macOS/Android/FreeBSD | 适配器与离线测试就绪，**未在真机验证**；不承诺自动处置 |
| Deploy-All 幂等 | 只有静态契约测试；真幂等需隔离环境连跑两次 |
| 24h soak | 发布前填入；10 分钟样本显示"日志留存 ≈15 分钟"是运维短板 |
| 真实恶意样本 | 未使用真实恶意样本验证；E2E 用受控无害命令触发 |
| 对抗 root | 不承诺 | 

---

## 13. 发布后核对清单

- [ ] `tools/Collect-Soak24h.ps1` 已收数并填入第 6 节
- [ ] CHANGELOG 由 `[Unreleased]` 转为 `[v1.4.6] - 2026-11-08`
- [ ] README「当前 v1.4.6」、SBOM 1.4.6、本文件同名
- [ ] `tools/Check-Version.ps1` 通过（CHANGELOG ↔ tag ↔ SBOM ↔ README ↔ 本文件）
- [ ] CI 6/6
- [ ] 打 **新 tag `v1.4.6`**（**绝不移动 v1.4.5**）
- [ ] `tools/Build-Release.ps1` 生成发布包 + SHA256
- [ ] Gitee Release 标题：`[跨平台] v1.4.6 · 从"能跑"到"能证"：安全修复 + 性能 6× + 端到端双 PASS`

---

## 14. 时间线（作者可用性约束）

作者 **2026-11-08 16:00 → 2026-11-13（周五）晚** 处于离线状态，因此：

| 时间 | 事件 |
| :--- | :--- |
| 11-08（周日）01:20 | 24h soak 结束；01:30 自动收数并填入第 6 节 |
| 11-08（周日）上午 | **发布 v1.4.6**（在作者 16:00 离线前完成） |
| 11-08 16:00 前 | 把平台验证任务包（`dist/Aegis-平台验证任务包-v1.zip`）微信转发给朋友 |
| 11-09（周一） | 朋友在自己 Mac 上代跑 macOS 验证（约 2 分钟）；Android 模拟器验证可选 |
| 11-13（周五）晚 | 作者回来处理样本 → 修正 → 标"真机已验证" |
| 下一版（v1.4.7） | 收录 macOS/Android 真机验证结果 |

> 因此 **v1.4.6 的 macOS/Android 平台状态如实标注为"未验证（结果待周五处理）"**，不提前写"已验证"。

---

## 14.5 自身加固基线（渗透测试报告落地）

2026-11-07 对本机做了一次授权只读渗透测试，报告不公开（含具体提权路径/凭据位置），
把其中高危项转成产品能力：

| 工具 | 作用 |
| :--- | :--- |
| `computer\Test-SelfHardening.ps1` | 只读审计 10 项：UAC / `C:\Ops` ACL / SMB 签名 / SMB1 / NTLM / Defender 排除 / 服务二进制 ACL / Spooler / 账户锁定 / BitLocker |
| `computer\Harden-Self.ps1` | 按项修复；默认干跑，`-Apply` 才执行；ACL/注册表/配置先备份；改完自检，失败尝试回滚 |

**当天修复**：`C:\Ops` 从 Everyone:F 收紧为「管理员/SYSTEM 全控 + Users 只读执行」；
SMB 强制签名；NTLM 出站限制=1；移除 `G:\` 整盘排除；保留最小例外 `C:\Ops\computer`（Pester/CI 需要，AMSI 会拦截）；
AweSun/Redis/Baidu/SysCleanPro/Tomcat 服务二进制 ACL 收紧；账户锁定策略 10 次/15 分钟。
**UAC 已启用**（2026-11-07 23:30 写入注册表，重启后生效）；**BitLocker 待用户决定**（需 TPM/恢复密钥）。

审计结果：**9/10 通过**；新增 9 项 Pester 契约测试。

## 14.6 使用指南重写（通俗版）

从"功能说明书"改成"使用者手册"，按普通用户的阅读顺序重排：

`30 秒看懂 → 3 步安装（含装完检查表）→ 看懂控制台（4 个区域）→ 日常 3 个动作（看告警/加白/回滚）→ 9 个功能一句话 → 告警判断 3 步 + 2 个实例 → 12 个常见问题 → 术语表（大白话）→ 自救与求助`

- 加入 3 张真实截图：控制台总览、降噪效果（2000 事件→0 告警）、R16 告警；
- 全文口语化，术语第一次出现即解释（如"免疫耐受=自己人名单""干跑=只预演不真做"）；
- 数字更新为 v1.4.6（609 项测试）；PDF 共 10 页（表格/代码块允许跨页，无大块空白）。

## 14.7 自动查杀（游击战模式，可选）

用户诉求：病毒/木马应当查杀，但必须"先控制 → 报告并征询人 → 同意后立即查杀"。

| 阶段 | 动作 |
| :--- | :--- |
| ① 先控制 | 挂起整棵进程树（NtSuspendProcess）+ 导出进程/网络取证快照 |
| ② 报告并询问 | 写 `C:\Logs\AutoRespond-pending.json`，弹窗：是=立即查杀 / 否=保持冻结 / 取消=稍后；非交互场景只写列表 |
| ③ 同意后查杀 | 隔离文件（SHA256）→ `taskkill /T /F` → 写 `C:\Logs\AutoRespond.jsonl` |

- R16/R19（注册表劫持/进程篡改）可查杀；R2/R3（编码命令/下载执行）只冻结，不自动杀；
- 护栏：只处理 high、系统关键进程/本项目组件/白名单/`C:\Windows` 跳过、每小时最多 3 次；
- 仓库默认 `enabled=false`，本机 `auto-respond.local.json` 启用（不入库）；
- 计划任务以 **Interactive + Highest** 运行，保证弹窗能出现；
- 新增确认工具 `computer\Confirm-Quarantine.ps1`（-Interactive / -List / -Approve / -Deny）；10 项契约测试（共 619 项）。

## 14.8 介绍材料更新（通用版）

| 材料 | 内容 |
| :--- | :--- |
| 项目介绍 PDF | 8 页：概述 / 痛点 / 免疫映射 / 架构 / 核心能力 / **自动查杀** / **自身加固** / **界面与效果（3 张真实截图）** / 可核验证据（含 24h 压测）/ 平台矩阵 / 快速开始 / 边界与路线 |
| 项目介绍 PPT | 15 页（16:9，含讲稿备注），同上结构；源 `docs/ppt/build_deck_general.py` |
| **介绍视频 v1** | **3:43.90 / 1920×1080 / H.264+AAC / 7.27 MB**；14 个场景；4 段真实截图（免疫映射、R16 告警、降噪、控制台）；中文字幕烧录；源与一键重建脚本在 `docs/video-src/`（`build-video.ps1`） |

说明：视频/PDF/PPTX 成品不入库，作为 Release 附件；源文件与构建脚本入库，可重建。

## 15. 通用版材料（赛事已结束，去赛事化）

| 旧（赛事期） | 新（通用版） |
| :--- | :--- |
| `Aegis-Immune-作品介绍.pdf`（17 页） | **`Aegis-Immune-项目介绍.pdf`**（`docs/项目介绍-通用版.md` 生成） |
| `Aegis-Immune-答辩演示.pptx` | **`Aegis-Immune-项目介绍.pptx`**（`docs/ppt/build_deck_general.py` 生成） |
| `Aegis-Immune-演示视频-v16.mp4`（7:06，答辩版） | 保留为历史；**通用版使用指南视频**方案见 `docs/video-src/使用指南视频-方案.md`（借鉴 NOBOOK 风格，8–9 分钟） |
| `docs/赛道拆解-20个入围项目.md` | 重命名为 `docs/开源项目拆解-20个项目.md`（去赛事命名，内容保留） |
| `docs/Aegis-Immune-演示视频脚本.md` | 归档到 `D:\Aegis-Archive\20261107\contest-assets\` |

- 旧赛事材料**未删除**，归档在 `D:\Aegis-Archive\20261107\contest-assets\`（可随时取回）。
- 面向用户的文档（README / 使用指南 / 架构 / 平台文档）已去掉"大赛/评审/答辩/赛道"等赛事语境；
  **历史发布说明（v1.4.0–v1.4.5）与 CHANGELOG 保留原文**（历史记录不改写）。
- 发布包排除清单同步更新：项目介绍 PDF/PPT 不入包（与旧规则一致：用户只需要《使用指南》）。
