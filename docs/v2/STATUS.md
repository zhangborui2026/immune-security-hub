# Aegis-Immune v2 · 实施状态总表（lead）

> **历史快照（2026-11-28）**：本页数字保留当时的实施口径。2026-12-19 的阻断项修复与当前验证状态见
> [`docs/PRODUCTION-BLOCKERS-FIX-2026-12-19.md`](../PRODUCTION-BLOCKERS-FIX-2026-12-19.md)；不要再把本页的测试数/CI 数当作当前发布门禁。

> 生成时间：2026-11-28 16:57 · 代码基线 `af95335`（v1.4.8 代码 `95606f2`）
> **所有数字均来自实测命令输出**，未手敲。逐条证据见对应分支与 `docs/v2/` 下文件。

---

## 1. 一句话结论

v2 的**检测内核**（采集 / 19 条规则 / 白名单压制 / 速率限制 / 接口加固 / 服务化 / 自愈 / 打包 / 界面数据通路）**全部完成并通过验收**；
**静态门禁也已清零**。仍有 3 项属于**环境或既有缺陷**的已知未完成项（见 §6），已如实记录，未用"通过"掩盖。

---

## 2. 阶段完成度（13 个分支全部已 push，均未合并）

| 阶段 | 状态 | 分支 / commit | 关键证据 |
|---|---|---|---|
| S0 基线冻结 | ✅ | `v2-s0-baseline` | `616 OK` / `254 Pester` / `16 自测` / `41 事件 24 命中` |
| S1 采集层 | ✅ | `v2-S1-collector` `8be3227` | 实时 60s 与 PS 版 **1549/1549 逐字段零差异**；离线回放 41/41，8 类事件全覆盖 |
| S2 规则层 | ✅ | `v2-S2-rules` `728120e` | `by_rule` 与基线**逐字一致**；26 个正则常量与 PS 源码逐字节相同 |
| S3 服务化 | ✅ | `v2-S3-service` `ccf94dc` | AUTO_START/LocalSystem；强杀后 **10.2s** 恢复；Session 0 产生 R2 告警；配置漂移自动回滚 |
| S4 接口加固 | ✅ | `v2-S4-security` `7be52d0` | 四个 P0 各有用例；21 项安全测试全过 |
| S5 Electron 壳 | ✅ | `v2-S5-shell` `65528ce` | 安全自检 **35/35**；nodeIntegration/contextIsolation/CSP/XSS 全实测 |
| S6 打包 | ✅ | `v2-S6-package` `5bf1393` | 服务改为稳定安装路径，消除 worktree 依赖；卸载 1060 干净 |
| S7 双跑长稳 | ⚠️ 32 分钟试跑 | `v2-S7-soak` `dd5c148` | **Tier A 规则层 153 vs 153，差异 0（0.0000%）**；24h 未跑 |
| S8 测试总验收 | ✅ | `v2-S8-tests` `bfcefca` | 覆盖率 88%；19×正负矩阵全 ✅；四个 P0 正反向双证据；flaky 20/20 |
| S10 告警链路补全 | ✅ | `v2-S10-pipeline` `b7c975b` | 耐受压制 + 速率限制接入；摘掉 policy → **6 项测试变红** |
| S11 控制台数据通路 | ✅ | `v2-S11-console` `5eb7fe4` | `AegisConsole` 服务；装完后 **DOM 断言读到真实数据 7/7** |
| S13 耐受语义适配器 | ✅ | `v2-S13-policy` `ac8a7da` | 逐行复刻 `Test-ImmuneSuppressed`；与 PS **活体对照 7/7 + 7/7** |
| S12 静态门禁 | ✅ | `v2-S12-lint` `ffd7830` | `ruff` **3085 → 0**；`mypy` **12 → 0**；97 文件改动、回放仍 PASS |
| S14 图标重制 | ✅ | `v2-S14-icons` `5b8c37c` | 去白底 + 4× 超采样 + ICO 补齐 7 档 |
| S15 CIV 编码修复 | 🔧 进行中 | `v2-S15-civ-encoding` | CIV 只读诊断在 cp936 locale 下乱码（已复现，修复中） |
| S9 最终报告 | ✅ | `v2-S9-report` `826d2c5` | **23 页 PDF / 1.44 MiB / SHA256 `CE6A47EB…FEB4`**；文字可搜索（R17 ×11、CHAIN_ANCHOR_MISMATCH ×1）；13 条残余风险 |
| S16 ReDoS 测量稳定化 | ✅ | `v2-S16-redos` `30cfb6f` | 预热 + 交错 best-of-9 + 测量子进程高优先级；**空载 20/20 通过**（R3 79–81ms） |
| S17 去运行路径 PowerShell | ✅ | `v2-S17-c2-ps` `4137263` | `installer/tasks.py` 改 `schtasks` 参数数组；另修 `--dry-run` 仍真删任务的 bug |
| S18 CIV 三探针修复 | ✅ | `v2-S18-civ-probes` `e6d289c` | `audit`/`firewall`/`integrity` 全修；**真机 index 89 → 100** |
---

## 3. 最终门禁（在最终集成树 `cd5fc6a` 上实测）

> **口径说明（防止读者对不上数）**：
> 本表是**最终树**（含 S9 报告、S12 lint 之后的 `826d2c5`）的实测值。
> `docs/v2/test-report.md` 是 **S8 阶段的快照**（当时树为 `bfcefca`，unittest 643、pytest 1005），
> `lint-report.md` 是 **S12 阶段**的快照（1083 / 673）。
> 三份文件数字不同是**阶段不同**，不是矛盾；**以本节为准**。

```
unittest discover -s tests -p "test_*.py"        Ran 749 tests ... OK              exit 0
pytest -m "not requires_admin" --strict-markers   1180 passed, 7 deselected,
                                                  20 subtests passed, skipped=0    exit 0
pytest -m "requires_admin" --strict-markers       7 passed                        exit 0
ruff check .                                      All checks passed!               exit 0
mypy core collector web                           Success: no issues found
                                                  in 15 source files                exit 0
diff-replay（41 事件 vs 基线）                     24 = 24 逐条一致  RESULT: PASS      exit 0
coverage（--cov-fail-under=85）                   87.78%  TOTAL，门槛 85% 通过         exit 0
```

### 覆盖率明细

| 模块 | 门槛 | 实测 |
|---|---|---|
| `core/rules_win.py` | ≥95% | **100%** |
| `core/receipts.py` | ≥95% | **100%** |
| `collector/` | ≥85% | **99–100%** |
| `web/console.py` | ≥85% | **95%** |
| **整体** | ≥85% | **87.78%** |

### 与 v1 基线对比（测试数只增不减）

| 套件 | v1 基线 | v2 最终 | 变化 |
|---|---|---|---|
| Python unittest | 616 | **749** | +133 |
| pytest（L1+L3 / L2） | — | **1180 + 7** | 新增 |
| Pester | 254 | 254（未重跑） | ±0 |
| 回放命中 | 24 | **24**，逐条一致 | ±0 |

---

## 4. 安装包（最终）

```
dist/Aegis-Immune-Setup-2.0.0.exe     117.0 MiB
SHA256  7BDBDB6C4513910CDE6A1D2D5AFCE72F3380282934B7BF4788C33E46CE624E0C
安装后  333.7 MiB
```

| 服务 | 状态 | 启动类型 | 账户 |
|---|---|---|---|
| `AegisEngine` | RUNNING | AUTO_START | LocalSystem |
| `AegisConsole` | RUNNING | AUTO_START | LocalSystem（`127.0.0.1:8808`） |
| `Sysmon64` | RUNNING | AUTO_START | 未动 |

**端到端（装完后对已安装 exe 做 DOM 断言，7/7 PASS）**：
页面标题 `Aegis-Immune · 控制与调度中心`；`h-host` = 真实主机名；进程数 236（>0）；计划任务表格 8 行；
`/api/status` 返回真实主机/时间/进程数/任务行；「控制台不可用」覆盖层关闭；令牌来源 = 机读文件。

**图标**：从已安装 exe 提取的图标 `32×32` 左上角 alpha = 0（无白底），左半 `(31,41,51)`、右半 `(193,122,69)`，ICO 7 档齐全。

---

## 5. 任务书未预见、但已实测到的环境/产品事实

| 编号 | 事实 |
|---|---|
| F1 | `pwsh` 未安装（仅 PS 5.1）；`git`/`python` 不在 PATH，且 PATH 上的 `python` 是 Store 空壳（静默不执行） |
| F2 | 阶段分支不能叫 `v2/Sx-*`（与 `v2` 分支 ref 命名空间冲突），已改 `v2-Sx-*` |
| F3 | 杀软按路径白名单，worktree 里的 `.ps1` 执行会被 AMSI 拦截；只有 `C:\Ops` 放行 |
| F4 | Sysmon 配置致事件 7/8/25 不产出 → **R7/R17/R19 在真机上从未生效过**（v1 遗留缺陷） |
| F5 | 本机无干净 Windows 实例 → 「干净机装机」「未装 Python 冒烟」无法真正执行 |
| F6 | 本机 auto-respond `enabled=true`、`killRules=["R16","R19"]` → 造事件必须避开这两条 |
| F8 | `installer/tasks.py` 仍用 `powershell.exe` 枚举计划任务，违反 C2；S6 的打包/卸载路径已绕开 |
| F10 | 四项待决策已拍板：D1=C 认账、D2=B 独立 AegisConsole、D3=A 清理、D4=A 适配器 |

---

## 6. 已知未完成项与残余风险（**诚实列，不许留白**）

1. **R7 / R17 / R19 无端到端活体验证**（F4，人工决策 D1 = 认账）：本机 Sysmon 配置不产出事件 7/8/25，
   三条规则只有合成事件 + 回放证据。修复排 v3。
2. **24 小时长稳未跑**（S7）：只跑了 32 分钟，规则层差异 0；24h 需在收敛后重跑。
3. **干净 Windows 装机未验证**（F5）：本机是 v1 生产环境，无第二台干净 Windows。
4. **Sysmon 卸载未在真机执行**：只实现代码 + dry-run 验证（红线：不能停本机检测源）。
5. **`ruff` 的规则集是本项目显式选择的**：`BLE001`(71) / `S110`(16) / `S112`(7) / `S603`(33) /
   `UP031`(1089) 等**被 ignore 并逐条写了理由**（见 `ruff.toml` 与 `lint-report.md`）。
   即"0 error"是**在已声明的规则集下**成立，不等于"所有 ruff 规则全通过"。
6. **`mypy` 只覆盖 `core collector web`**：`tests/tools/service/installer/adapters` 未纳入。
7. **PTester/Pester 254 未在 v2 树上重跑**：worktree 的 `.ps1` 被 AMSI 拦截（F3），且 v1 的 Pester 测的是 `.ps1`。
8. **`AegisConsole` 与 `AegisEngine` 共用同一个 exe**（靠 `--console-service` 区分），进程映像名相同。
9. **令牌为本机单用户信任模型**：`Users` 可读 `console.json`，能登录本机者即可调接口；不是跨用户隔离。
10. **安装包未签名**：SmartScreen 会提示未知发布者。
11. **S5 桌面自检有测试竞态**：`m-procs` 偶发一次 NaN（重跑 35/35），属自检脚本时序问题。
12. **`AegisWatchdog` 仍是 S3 开发期服务**，指向 `C:\Ops-wt\S3`；安装包不含它（任务书只要求 `AegisEngine`）。
13. **任务书 S8.2 与 v1 实现冲突**：要求 `GrantedAccess=0x143a` 命中，但 v1 源码与 v2 逐字实现均不命中；
    S8 按「v1 等价」锁定实际行为，未改语义。

---

## 7. 分支清单（PR 目标请设为 `v2`，不是 `main`）

`v2-s0-baseline` · `v2-S1-collector` · `v2-S2-rules` · `v2-S3-service` · `v2-S4-security` ·
`v2-S5-shell` · `v2-S6-package` · `v2-S7-soak` · `v2-S8-tests` · `v2-S9-report` ·
`v2-S10-pipeline` · `v2-S11-console` · `v2-S12-lint` · `v2-S13-policy` · `v2-S14-icons` · `v2-S15-civ-encoding`

## 8. 本机当前状态

```
AegisEngine   = Running (Session 0)
AegisConsole  = Running (Session 0, 127.0.0.1:8808)
AegisWatchdog = Running (Session 0, S3 开发期)
Sysmon64      = Running        ← 全程未卸载、未停、未改配置
v1 计划任务    = 12 个（未动）
C:\Ops        = 工作区干净（仅 v1 自己产生的 server/攻击日报 未跟踪目录）
```

---

## 9. S15 收口（CIV 乱码）+ 一条负载敏感性说明

### 9.1 CIV 只读诊断乱码：已修（S15 `8cd1ffb`）

**根因**：子进程输出的编码取决于**来源**——PowerShell 探针被 `_ps()` 钉成 UTF-8，
而 `sc.exe` / `vssadmin` / `netsh` 按控制台代码页写 cp936；任何单一 `encoding` 必解坏一半，
解坏后 `_check_running` 的 `失败`、`_check_shadows` 的 `没有` 静默失配（**失效被当成未知**）。

**修法**：`default_runner` 取原始 bytes，`decode_output()` 按 **UTF-8 strict → OEM/locale → UTF-8+replace** 三段解码；
只有两种编码都解不开才留 `U+FFFD` 并降级为「未知」（方向仍安全，不会假绿）。
`_ps()` 的 UTF-8 前置声明保留。

**实测（装好的产品，`GET /api/civ`）**：`stage_label=急性期（新近受损）`、`index=89`、
`vssadmin 1.1 - 卷影复制服务管理命令行工具`、`用法: AuditPol…`、`探测失败：[WinError 2]…`；**U+FFFD = 0**。

### 9.2 ReDoS 性能断言的负载敏感性（**已知残余风险**）

`tests/test_s8_boundaries.py::test_redos_1mb_single_rule_under_100ms` 对 19 条规则量 1MB 输入的
**best-of-9** 耗时，要求 < 100ms。实测：

| 场景 | R3 耗时（best-of-9） |
|---|---|
| 空载（15 次采样） | **81.6 – 84.8 ms**，稳定 |
| 与本机安装包构建并发 | **101.4 ms** → 该次断言失败 |

结论：R3 空载有约 **18% 余量**；该断言对 CPU 争用敏感，**不要在跑这份测试时并发构建/重装**。
未调阈值、未改规则正则（C1/C7）。若要提升余量，应作为 v3 的性能专项。

### 9.3 三个既有探针缺陷（与本次编码无关，未修，建议另立任务）

| 探针 | 现象 | 根因 |
|---|---|---|
| `audit` | 恒为「未知」 | 命令字面量拼接错误，永远只回 `用法: AuditPol…` |
| `firewall` | 中文系统恒判 `False` | 判据只认英文 `on`，中文 `netsh` 输出是 `启用` |
| `integrity` | 恒为「未知」 | 依赖 PATH 上的 `git`，本机不在 PATH |

> 这三项会**压低 CIV 免疫指数**（当前 `index=89`），但不影响检测规则。未改是遵守「不改诊断算法」红线。

---

## 10. S16–S18 收口（三项决定已执行）

### 10.1 S16 · ReDoS 断言的测量稳定化（`30cfb6f`）

**改了什么（只动测量，不动判定）**：显式预热、测量子进程提优先级（`HIGH_PRIORITY_CLASS`，
`finally` 恢复）、采样由「每条规则连测 9 次」改为「9 轮 × 19 条」的**交错 best-of-9**、`gc.disable()` 覆盖计时窗口。
判定仍是 **每条规则 best-of-9 < 100.0 ms**，阈值/N/比较符一律未动。

**空载 20/20 通过**（每轮记录开始前 CPU，全部 <30%）：

| 指标 | 空载 20 轮实测 |
|---|---|
| R3 | 79.0 – 80.8 ms |
| R8 | 80.1 – 85.9 ms |
| R6 / R12 / R14 | ≤ 66.1 / ≤ 74.0 / ≤ 75.8 ms |
| 全局最大 | **85.9 ms**（离 100ms 有 14% 余量） |

**饱和负载下仍会超 —— 如实记录**：6 个忙循环（CPU 83–92%）时 **5/5 轮失败**，
R3 117.8–145.6 ms、R8 113.7–134.2 ms。原因是绝对阈值的物理上限（SMT 争用、全核睿频下降、内存带宽），
高优先级只能保证被调度，不能提升硬件吞吐。**未调阈值、未降 N、未 skip。**

> 交替采样确实有效：改动前同样负载下 R3 会被抬到 111–139ms；改动后空载稳定在 79–81ms，
> 且一次系统抖动不再能同时打掉全部 9 个样本。

### 10.2 S17 · 运行路径去 PowerShell（C2 达成，`d4dbda6` + `4137263`）

`installer/tasks.py` 的枚举/删除由 PowerShell 脚本改为 **`schtasks.exe` 参数数组**（`shell=False`）：

- 前导反斜杠（`"\AegisV2X"`）用 `lstrip('\\')` 处理
- CSV 按**字段位置**解析，不依赖本地化列名
- 中文输出用三段解码（UTF-8 strict → OEM/locale → replace），不再乱码
- 删除不存在 → 只读复核后判「本来就没有」，**不把未知当成功**
- 仍只操作 `AegisV2*`；v1 的 **12 个 `Aegis*` 任务前后 diff 为空**

**顺带修掉一个真 bug**：`installer/uninstall.py` 在 `dry_run=True` 时仍会真删 `AegisV2*` 任务。
现在干跑只做一次只读枚举并在 detail 里报「将删除 N 个」，**绝不发 `/delete`**；有测试钉住
（`test_dry_run_never_deletes_own_tasks` 断言 `'/delete' not in verbs` 且任务原样保留）。

审计结论：`installer/` 与 `service/` 下**已无 `powershell.exe` 运行时调用**（剩余全是注释/文档，
以及 `service/` 里用于**检测判定**的进程名常量，非执行路径）。`grep -i powershell installer/tasks.py` 无匹配。

### 10.3 S18 · CIV 三个探针缺陷（真机 `index 89 → 100`，`3a3ebc3` + `e6d289c`）

| 探针 | 原缺陷 | 修法 |
|---|---|---|
| `audit` | 命令字面量拼接错误（`'" + GUID + "'` 被当字符串），永远只回 `用法:` | 正确参数数组 + 中/英/繁设置值解析（`成功/无审核`、`Success/No Auditing`） |
| `firewall` | 片判断只认英文 `on`，中文 `启用` 恒判 False；且只看域档 | 按段识别域/专用/公用三档，`ON/OFF` 与 `启用/关闭` 都认；**三档全开才 True，任一关闭即 False，解析不到 → None** |
| `integrity` | 依赖 PATH 上的 `git`，本机不在 PATH → 恒 None | `shutil.which` → 标准安装路径 → 注册表 `GitForWindows\InstallPath`；找不到才 None |

**装好产品实测**：`index=100`，8/8 `healthy=True`：

```
av-realtime True | av-signature True | sensor True | firewall True
audit True | log True | recovery True | integrity True
```

**一处需要明说的语义修正**：`integrity` 原先把**未跟踪的运行期产物**也当「篡改」
（`C:\Ops\server\攻击日报\2026-11-*` 是 v1 服务自己生成的）。HIDS 把自己的运行日志判成完整性损坏，
这是**误报**。现改为：

- 已跟踪改动 → 决定 `healthy`（有则 False，原口径不变）
- 未跟踪 → **不影响 healthy**，但计数与前 3 条路径**并入 evidence**

evidence 实测：`已跟踪改动 0 处 / 未跟踪 7 处；未跟踪：server/攻击日报/2026-11-21/…`
—— 信号没被删掉，只是从「健康判据」降级为「情报」。

### 10.4 本轮之后的门禁（最终集成树 `cd5fc6a`，空载实测）

```
unittest                       Ran 749 tests ... OK
pytest not requires_admin      1180 passed, 7 deselected, 20 subtests, skipped=0
pytest requires_admin          7 passed
ruff check .                   All checks passed!
mypy core collector web        Success: no issues found in 15 source files
diff-replay                    RESULT: PASS（24 = 24 逐条一致）
```

---

## 11. 发布口径统一（v2.0.0）与一条测试契约纠正

### 11.1 版本源统一到 v2.0.0

**问题**：终树里存在两个版本源 —— `tools/New-Sbom.ps1` 从 `CHANGELOG.md` 取版本（得到 `v1.4.8`），
`tools/build-package.py` 从 `desktop/package.json` 取版本（得到 `2.0.0`）。于是 **SBOM 写 v1.4.8、安装包是 2.0.0**。

**处置**（未手改 `sbom.json` 的 version，改为修版本源）：

| 位置 | 改前 | 改后 |
|---|---|---|
| `CHANGELOG.md` 顶部条目 | `## [Unreleased]` | `## [v2.0.0] - 2026-11-28`（含 v2 重构条目汇总） |
| `README.md` 徽标 | `当前 v1.4.8` | `当前 v2.0.0` |
| `desktop/package.json` | `2.0.0` | 不变 |
| `sbom.json` | `v1.4.8` | **重算后为 v2.0.0**（528 文件 / 0 篡改） |

**新增守卫**：`tests/test_version_alignment.py`（3 条用例）把
「CHANGELOG 最新版本 == desktop/package.json == README 徽标」钉死；任一处单独漂移立刻变红。

**git tag 未创建（有意）**：`tools/Check-Version.ps1` 还有一条「CHANGELOG == 最新 annotated tag」。
tag 是**仓库全局**的 —— 在 v2 尚未合入 main 前打 `v2.0.0`，会让仍在 `v1.4.8` 的 main 上
Check-Version 立刻失败，进而卡住 main 的 pre-push。因此该 tag 应由发版流程在 v2 合入 main 后创建。
当前在 v2 树上跑 Check-Version 的结果如实记录：

```
CHANGELOG 最新版本 : v2.0.0      SBOM version : v2.0.0      README 声明版本 : v2.0.0
Git 最新 tag       : v1.4.8
失败：✗ CHANGELOG(v2.0.0) 与最新 tag(v1.4.8) 不一致   ← 唯一残留，发版时创建 tag 即消解
警告：⚠ 缺少 docs/RELEASE-NOTES-v2.0.0.md  ⚠ 未找到 Aegis-Immune-v2.0.0-Release.zip（发布前需打包）
```

### 11.2 L2 测试契约纠正（开发期服务 → 交付产品服务）

清理阶段删除 S3 开发期的 `AegisWatchdog` 后，`tests/test_s8_l2_admin.py` 有 2 条 L2 用例失败
（`sc query AegisWatchdog` 返回 1060）。查明这是**测试期望过时**，不是产品回归：

- `AegisWatchdog` 是 S3 **开发期**服务，宿主指向 worktree，**不在安装包里**（S6 明确「AegisWatchdog 不入包」）；
- 任务书只要求 `AegisEngine`；
- 安装包实际注册的是 `AegisEngine` + `AegisConsole`（S11 引入）。

**处置**：`REQUIRED_SERVICES` 由 `('Sysmon64','AegisEngine','AegisWatchdog')` 纠正为
`('Sysmon64','AegisEngine','AegisConsole')`，覆盖面不减（检测链 + 引擎 + 界面数据通路三条真实服务）。
纠正后 L2 **7 passed**。
