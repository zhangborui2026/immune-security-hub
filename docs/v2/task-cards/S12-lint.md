# 任务卡 S12 · 静态门禁清理（ruff / mypy）

## 为什么有这一卡

任务书 S8.7 要求 `ruff check .` 与 `mypy core collector web` **0 error**，实测：

```
ruff check .              → Found 2498 errors   (exit 1)
mypy core collector web   → Found 12 errors     (exit 1)
```

S8 阶段被禁止改业务代码，所以**没修、也没用配置掩盖**，如实记为未达标。人工拍板：新开一卡清理。

---

## 环境事实

| 项 | 值 |
|---|---|
| 工作副本 | `C:\Ops-wt\S12`（分支 `v2-S12-lint`，基线 = **S11 + S13 合入之后**的最新 `integration`） |
| Python | `C:\Tools\Miniconda3\python.exe` — **禁止裸调 `python`** |
| ruff | 0.17.6 |
| mypy | 已装 |
| 权限 | 已是 Administrator |

## 🔴 红线
1. 不要动 `C:\Ops`；不要停 `AegisEngine` / `AegisWatchdog` / `AegisConsole` / `Sysmon64`；不要执行 `sysmon64 -u`。
2. **不得改变任何检测语义**：19 条规则的判定条件、正则、端口集合、名单、白名单语义、告警文案，一律不得因"清理"而变。
3. 不得用 `# noqa` 批量压掉；不得改 `pytest.ini` 的 marker；不得删测试。
4. 不得为了让 mypy 通过而把类型注解改成 `Any` 敷衍 —— 该修的是真类型问题。

---

## 一个必须先搞清的事实（重要）

**仓库里没有任何 ruff 配置文件**（`pyproject.toml` / `ruff.toml` / `setup.cfg` 都没有），
但 `ruff check .` 却启用了 UP / S / BLE / SIM / PLW 等一整套规则，且：

```
ruff check .              → 2498
ruff check --isolated .   → 2917      ← 换环境/换版本结果会变
```

**结论：这个门禁当前是不可复现的**——它依赖 ruff 的默认值，而默认值随版本变化。

所以本卡第一件事：**把规则集显式化并提交**，让"0 error"这个结论在任何机器上都可复现。

## 任务

### 1. 提交显式规则策略
新建 `ruff.toml`（或 `pyproject.toml` 的 `[tool.ruff]`），**显式写出** `target-version`、
`line-length`、`select` / `ignore`，并**逐条注释说明为什么 ignore**。

原则：
- `E4,E7,E9,F` 必须开（语法级错误、未定义名、未使用导入）——这是底线，**必须清零**。
- `B`（bugbear）、`S`（bandit 安全）、`BLE`、`SIM`、`PLW` 这类**可能掩盖真 bug 的**，
  能修就修；确实要 ignore 的，逐条写理由（例如 `S603`/`S607` 对 `subprocess` 调用报了，但我们已用列表参数 + 白名单校验）。
- `UP`（pyupgrade 现代化）属于纯风格：如果全量修会造成大面积无意义 diff，**可以 ignore，但必须在配置文件里写明理由与后续计划**。
  - 尤其 `UP031` 有 **1035 处**（`%` 格式化）、`UP006` **860 处**（`typing.List`）——这两个不许为了清零而盲改业务代码。
- 不得把 `select` 收窄到只剩 `E4,E7,E9,F` 就算完事——那样等于用配置掩盖。要在"能守住质量"和"不制造大爆炸"之间给出**有理由的**选择。

**这一条是本卡的核心判断**：交一个**能自证合理性**的规则集，而不是交一个漂亮的 0。

### 2. 清零（在你选定的规则集下）
- `ruff check . --fix`（**只用安全修复**；`--unsafe-fixes` 需逐条人工复核，默认别开）。
- 剩余项手工修。
- 目标：`ruff check .` → `All checks passed!`，exit 0。

### 3. mypy 清零
```powershell
& 'C:\Tools\Miniconda3\python.exe' -m mypy core collector web
```
当前 12 errors / 5 files（含 `web/console.py:114` 的 `float | None` 参与减法）。
修**真类型问题**（补 `None` 检查、窄化类型），不要 `# type: ignore` 了事；确需 ignore 的逐条写理由。

### 4. 证明语义零变化（**这是本卡最重要的验收**）

改动面很大，必须用**回归 + 回放**双证据证明没改坏：

```powershell
& 'C:\Tools\Miniconda3\python.exe' -m unittest discover -s tests -p "test_*.py"        # 期望 Ran 643 ... OK
& 'C:\Tools\Miniconda3\python.exe' -m pytest -m "not requires_admin" -q --strict-markers    # 期望 ≥1005 passed, skipped=0
& 'C:\Tools\Miniconda3\python.exe' -m pytest -m "requires_admin" -q --strict-markers        # 期望 7 passed
& 'C:\Tools\Miniconda3\python.exe' tools/replay.py --xml tests/fixtures/sysmon-evasion-cases.xml --out docs/v2/replay-v2.json
& 'C:\Tools\Miniconda3\python.exe' tools/diff-replay.py docs/v2/baseline/replay.json docs/v2/replay-v2.json
```

**回放必须是 `RESULT: PASS`、`by_rule` 与基线逐字一致。**
如果回放变了 → 你把逻辑改坏了，**回退重做，不要解释**。

另需：`python tools/replay.py` 的 24 条 matches **逐条字段**不得变化（`diff-replay.py` 会报，看它的 matches 段）。

## 允许修改
`ruff.toml`（或 `pyproject.toml`）、**所有 Python 文件**（仅限静态清理与类型注解，不得改逻辑）

## 严格禁止
- 改任何判定条件/正则/端口/名单/阈值/告警文案
- 改测试的断言强度、删测试、加 `noqa` 批量压制
- 改 `.ps1`、`docs/v2/baseline/`
- 动服务、动 Sysmon、动 `C:\Ops`

## 交付物
1. `ruff.toml`（含逐条 ignore 理由）
2. `docs/v2/lint-report.md`：清理前后 ruff/mypy 数字对比、规则策略说明、每类修复的做法与数量、
   **明确写出哪些规则被 ignore 及理由**、回归与回放的证据
3. 全部命令的**输出原文**

## 工作纪律
- 完成后 `git commit`，消息 `[v2/S12] <简述>`；**不要 push、不要 merge**。
- 建议**分批提交**（先配置、再自动修、再手修、再 mypy），便于审阅。
- 卡住输出 `BLOCKED` + 阻塞点 + 3 个备选方案。
  如果发现某条规则**必须改语义才能通过** → 停下报告，**不要改语义**。

## 回报格式
1. 变更清单（按批次）
2. 清理前 / 后的 ruff 与 mypy 数字
3. 规则策略：select / ignore 全表 + 每条的 ignore 理由
4. 全量回归 + 回放 `RESULT: PASS` 的输出原文
5. commit hash（可能多个）
6. 已知未完成项（诚实列，例如你刻意 ignore 了哪一类、为什么）
