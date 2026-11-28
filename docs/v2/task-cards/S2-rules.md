# 任务卡 S2 · 19 条规则迁移（PowerShell → Python）

## 你的唯一产出

`core/rules_win.py`：19 条规则（R1–R19）的 Python 实现，判定行为与 PowerShell 版**逐条等价**。
外加回放/对比工具与规则测试。

---

## 环境事实（不用调研，直接用）

| 项 | 值 |
|---|---|
| 仓库根 | 你的 worktree 根（`GIT` 见下），基线来自 `C:\Ops` |
| Python | `C:\Tools\Miniconda3\python.exe`（3.13.11）— **禁止裸调 `python`** |
| git | `C:\Tools\Git\cmd\git.exe` |
| pytest | 已装（9.0.2） |
| 权限 | 已是 Administrator，无需提权 |

## 背景事实（已核实，禁止重新调研）

- **权威实现**：`computer/Sysmon-Collector.ps1` 的 `$script:Rules`（**第 228 行起**，共 19 条 R1–R19）
  - 规则引擎消费逻辑：`function Invoke-RuleEngine`（第 483 行起）
  - 事件规范化：`function ConvertFrom-SysmonEventData`（第 536 行起）
  - `CmdScan` 生成处：约第 549 行（**已取消 400 字符截断**）
- **Python 现状**：`core/rules.py` 仅 **104 行**，只镜像 R1/R2/R3/R6/R16 五条。**你要补 14 条**，新写 `core/rules_win.py`。
- **回放用例**：`tests/fixtures/sysmon-evasion-cases.xml`（41 个事件）
- **唯一基准**：`docs/v2/baseline/replay.json`

### 规则 → Sysmon 事件 映射

```
R1,R2,R3,R4,R8,R9,R10,R11,R12,R13,R14,R15 → 事件 1
R5 → 11      R6 → 3      R7 → 7      R16 → 13
R17 → 8      R18 → 10    R19 → 25
```

### 基线值（硬指标）

```
events = 41
by_rule = R1:1,R2:3,R3:1,R4:2,R5:1,R6:1,R7:1,R8:1,R9:1,R10:1,
          R11:1,R12:1,R13:1,R14:1,R15:1,R16:1,R17:3,R18:1,R19:1
合计 24 次命中
```

## 允许修改（只有这四个）

`core/rules_win.py`（新建）、`tools/replay.py`、`tools/diff-replay.py`、`tests/test_rules_v2.py`

## 禁止修改

任何 `.ps1`、`core/rules.py`（保留作对照）、`docs/v2/baseline/`（只读基准）、`web/`、`collector/`。

## 关键约束（违反即返工）

1. 判定条件、正则、端口集合、名单、阈值 **逐字照抄**。不优化、不合并、不调阈值。
2. **13 条已知绕过必须保持绕过**。迁移后仍漏 = 正确；顺手修好 = 破坏基准 = 返工。
   - 其中 1 条因 P0-4 取消 400 截断而变为命中，这是**唯一允许的差异**（体现在 R2 从 2 变 3）。
3. 唯一允许的行为偏离：`CmdScan` 取消 400 字符截断。必须在 PR 中单独标注并给出前后命中差异。
4. 注释里标注对应的 PS 行号或函数名，便于人工逐行核对。

## 验收（必须贴命令 + 完整输出原文）

```powershell
& 'C:\Tools\Miniconda3\python.exe' tools/replay.py --xml tests/fixtures/sysmon-evasion-cases.xml --out docs/v2/replay-v2.json
& 'C:\Tools\Miniconda3\python.exe' tools/diff-replay.py docs/v2/baseline/replay.json docs/v2/replay-v2.json
& 'C:\Tools\Miniconda3\python.exe' -m pytest tests/test_rules_v2.py -q
```

## 完成定义（全满足）

1. `diff-replay.py` 输出 `by_rule` 与基线**完全一致**（含 R2:3）。
2. 逐事件命中集合一致；除 CmdScan 相关用例外无任何差异，且差异逐条列出。
3. `tests/test_rules_v2.py` 覆盖 19 条规则，**每条至少 1 条对照用例证明能命中**。
4. 不破坏既有测试：`& 'C:\Tools\Miniconda3\python.exe' -m unittest discover -s tests -p "test_*.py"` 仍 `Ran 616 ... OK`。

## 卡住时

规则语义有歧义 → **以 PS 实现为准**，不做「更合理」的解读。
必须改行为才能实现 → 输出 `BLOCKED`，停下报告，**不要自己选**。
