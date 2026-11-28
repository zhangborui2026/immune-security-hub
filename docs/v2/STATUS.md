# Aegis-Immune v2 · 实施状态总表（lead）

> 生成时间：2026-11-28 15:58 · 基线 `af95335`（代码 `95606f2`）
> 所有数字均来自实测命令输出，未手敲。逐条证据见对应分支与 `docs/v2/` 下文件。

---

## 1. 一句话结论

**检测内核（采集 + 19 条规则 + 接口加固 + 服务化 + 打包 + 测试）已经做完且可复现；
但产品级交付还差三件事**：引擎到界面的数据通路、Sysmon 配置导致的三条规则真机不可达、以及 lint/type 门禁。

---

## 2. 阶段完成度

| 阶段 | 状态 | 分支 | 关键证据 |
|---|---|---|---|
| S0 基线冻结 | ✅ | `v2-s0-baseline` | `pytest.txt` `Ran 616 OK`；`pester.txt` `Passed: 254`；`selftest.txt` `16 通过/0 失败`；`replay.json` `events=41` 命中 24 |
| S1 采集层 | ✅ | `v2-S1-collector` | 实时 60s 与 PS 版 **1549/1549 逐字段零差异**；离线回放 41/41，**8 类事件全覆盖**，差异 0 |
| S2 规则层 | ✅ | `v2-S2-rules` | `by_rule` 与基线**逐字一致**（含 R2:3）；24 条 matches 逐条一致；26 个正则常量与 PS 源码**逐字节相同** |
| S3 服务化 | ✅ | `v2-S3-service` | `AegisEngine` RUNNING / AUTO_START / LocalSystem；强杀后 **10.2s** 恢复；Session 0 产生 R2 告警；配置漂移自动回滚 |
| S4 接口加固 | ✅ | `v2-S4-security` | 四个 P0 各有用例；21 项 security 测试全过；616 基线不退化 |
| S5 Electron 壳 | ✅ | `v2-S5-shell` | 安全自检 **35/35 PASS**；`nodeIntegration=false` / `contextIsolation=true` / CSP / XSS 转义均实测 |
| S6 打包 | ⚠️ 中间产物 | `v2-S6-package` | `Aegis-Immune-Setup-2.0.0.exe` 116.7 MiB；会话隔离达标；卸载 1060 干净；**但数据通路不通（见 F7）** |
| S7 双跑长稳 | ⚠️ 已实测 32 分钟 | `v2-S7-soak` | **Tier A 规则层 153 vs 153，差异 0（0.0000%）**；24h 未跑 |
| S8 测试总验收 | ⚠️ 功能门禁过、静态门禁不过 | `v2-S8-tests` | L1+L3 **1005 passed / 0 skipped**；L2 **7 passed**；覆盖率整体 **88%**（rules_win 100%、receipts 100%）；四个 P0 反向回滚均变红；**ruff 2498 / mypy 12 未清零** |
| S10 告警链路补全 | ✅ | `v2-S10-pipeline` | 耐受压制 + 速率限制接入；回放不变；摘掉 policy 调用 → **6 项测试变红** |
| S9 最终报告 | ⬜ 未开始 | — | 需等下面 3 个决策收敛后生成，否则报告里的数字立刻失真 |

**集成验证（`v2-w2-base` = 全部合入，commit `3ddb1dd`）**：

```
unittest            Ran 643 tests ... OK          (exit 0)
pytest L1+L3        1005 passed, 7 deselected, 20 subtests passed   (exit 0, skipped=0)
pytest L2           7 passed, 1005 deselected                        (exit 0)
replay              24 = 24 逐条一致  RESULT: PASS                   (exit 0)
```

---

## 3. 门禁对照（任务书 S8 完成定义）

| 条目 | 要求 | 实测 | 判定 |
|---|---|---|---|
| `pytest -m "not requires_admin"` | 0 failed，skipped=0 | 1005 passed / 0 skipped | ✅ |
| 覆盖率整体 | ≥85% | 88% | ✅ |
| `core/rules_win.py` | ≥95% | 100% | ✅ |
| `core/receipts.py` | ≥95% | 100% | ✅ |
| 19 条规则正负样本 | 19 行全 ✅ | 19/19 正样本命中、19/19 负样本不命中 | ✅ |
| 四个 P0 正向挡住 | 断言副作用不存在 | 全过 | ✅ |
| 四个 P0 反向变红 | 逐个回滚变红 | P0-1 2红 / P0-2 1红 / P0-3 2红 / P0-4 1红 | ✅ |
| 5 组边界用例 | 含 ReDoS <100ms | 全过 | ✅ |
| flaky 20/20 | 20/20 一致 | 20/20 一致（隔离 S6 干扰后） | ✅ |
| 乱序通过 | — | 994 passed | ✅ |
| **`ruff check .`** | **0 error** | **2498** | ❌ |
| **`mypy core collector web`** | **0 error** | **12 errors** | ❌ |
| 未装 Python 机器冒烟 | 正常输出版本 | 仅近似验证（本机有 Python） | ⚠️ 降级 |
| `test-report.md` 六项 | 齐全 | 齐全 | ✅ |

**结论：S8 按任务书原文「不通过」** —— 卡在 `ruff`/`mypy`，以及两个环境性降级项。
其余全部达标。

---

## 4. 需要人工决策的四件事（**agent 不得自行选择**）

### D1 · Sysmon 配置让 R7 / R17 / R19 真机永久不可达（见 `findings.md` F4）

`C:\Ops\tools\sysmon\aegis-sysmon.xml`：`<CreateRemoteThread onmatch="include"/>` 与
`<ProcessTampering onmatch="include"/>` **无任何过滤规则** → Sysmon 不产出事件 8/25；
`Image loading: disabled` 且无 `<ImageLoad>` 元素 → 不产出事件 7。
实测通道计数：`{"7":0,"8":0,"25":0}`。

→ **v1 在真机上这三条规则从未生效过**。选项 A（改配置重载，影响事件量与告警基线）／
B（隔离 VM 取证）／C（认账，记为已知未完成）。

### D2 · 打包后没有数据通路（见 `findings.md` F7）

引擎**没有内置 HTTP 接口**；S4 加固的 `web/console.py` 是另一个进程且**未打进包**。
装完的界面能开但取不到引擎数据 → S6「双击出看板」只证明到"窗口能渲染"。

→ 选项 A（引擎内置 HTTP，最合任务书原意，需重跑 S3/S4/S6）／
B（`web/console.py` 独立成 `AegisConsole` 服务打进包，改动最小）／C（认账，看板不可用）。

### D3 · `ruff` / `mypy` 未清零

2498 个 ruff 项（其中 1342 可自动修）与 12 个 mypy error 全部是**存量代码债务**。
S8 被禁止改业务代码，所以没修也没掩盖。

→ 选项 A（新开一卡做 lint/type 清理，改完必须重跑全量测试 + 回放证明语义零变化）／
B（把这两项作为「已知未达标」写进 S8 报告，v2 不带这一门禁合入）。

### D4 · S10 的一处语义差异（见 S10 回报第 6 条第 1 项）

v1 的 `Test-ImmuneSuppressed` 里针对 `powershell/pwsh` 有「非标准路径不按进程名放行」的额外逻辑；
S10 复用了 `core.policy.is_tolerated`（= `Test-ImmuneTolerance` 语义），**未逐行复刻那段分支**。
对本机现有白名单（`processNames` 无 powershell/pwsh）**无实际差异**，
但若将来往白名单加 `powershell`，行为会与 v1 不同。

→ 选项 A（加一层 policy 适配器补上，不碰 `core.policy.py`）／B（认账，记入残余风险）。

---

## 5. 任务书未预见、但已实测到的环境/产品事实

| 编号 | 事实 |
|---|---|
| F1 | `pwsh` 未安装（只有 PS 5.1）；`git`/`python` 不在 PATH，必须用绝对路径；`python` 在 PATH 上是 Store 空壳 |
| F2 | 阶段分支不能叫 `v2/Sx-*`（与 `v2` 分支 ref 命名空间冲突），已改 `v2-Sx-*` |
| F3 | 杀软按路径白名单，worktree 里的 `.ps1` 被执行会被 AMSI 拦截；只有 `C:\Ops` 放行 |
| F4 | Sysmon 配置致 R7/R17/R19 真机不可达（= D1） |
| F5 | 本机无干净 Windows 实例 → S6「干净机装机」、S8「未装 Python 冒烟」无法真正执行 |
| F6 | 本机 auto-respond `enabled=true`、`killRules=["R16","R19"]` → 造事件必须避开这两条 |
| F7 | 引擎无 HTTP 数据通路（= D2） |
| F8 | `installer/tasks.py` 用 `powershell.exe` 枚举计划任务，违反 C2「运行路径零 PowerShell」（S6 已绕开，S3 未改） |
| F9 | S6 安装包是中间产物，最终包待 D1/D2/S10 收敛后重打 |

另：任务书 S8.2 要求 `GrantedAccess=0x143a` 判命中，但 v1 源码与 v2 逐字实现**均不命中**，
基线 `R18:1` 也只来自 `0x1410`。S8 按「v1 等价」锁定实际行为，未改语义 —— 这是**任务书内部矛盾**，已记入 `test-report.md` §6.3。

---

## 6. 分支与 PR 清单（全部已 push 到 origin，**均未合并**）

| 分支 | PR 标题建议 |
|---|---|
| `v2-s0-baseline` | `[v2/S0] 基线冻结 + 任务卡 + 实施期发现` |
| `v2-S1-collector` | `[v2/S1] 采集层迁移：实时订阅 + 增量读取，与 PS 逐字段零差异` |
| `v2-S2-rules` | `[v2/S2] 规则迁移：19 条等价实现 + 41 条回放对比` |
| `v2-S3-service` | `[v2/S3] 服务化 + 自愈 + 安装卸载` |
| `v2-S4-security` | `[v2/S4] 四个 P0 接口加固 + 回归测试` |
| `v2-S5-shell` | `[v2/S5] Electron 壳 + 托盘常驻 + 安全基线 35/35` |
| `v2-S6-package` | `[v2/S6] 打包与安装验收（中间产物）` |
| `v2-S7-soak` | `[v2/S7] 双跑长稳：规则层差异 0（32 分钟试跑）` |
| `v2-S8-tests` | `[v2/S8] 测试总验收：1005+7 全绿，覆盖率 88%` |
| `v2-S10-pipeline` | `[v2/S10] 告警链路补全：耐受压制 + 速率限制` |

**PR 目标分支请设成 `v2`，不是 `main`**（Gitee 默认指向 main，需手动改）。

---

## 7. 本机当前状态（未遗留破坏）

```
AegisEngine     = Running (Session 0)
AegisWatchdog   = Running (Session 0)
Sysmon64        = Running      ← 全程未卸载、未停、未改配置
v1 计划任务      = 12 个（未动）
C:\Ops          = 工作区干净（仅 v1 自己产生的 server/攻击日报 未跟踪目录）
C:\Logs\AutoRespond.jsonl = 全程无新记录（未误杀任何进程）
```
