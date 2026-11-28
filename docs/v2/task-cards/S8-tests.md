# 任务卡 S8 · 单元测试总验收（合并 main 前的最后一道闸门）

## 你的唯一产出

一套能在**无特权环境跑全绿**的测试，加上一份能被审核采信的 `docs/v2/test-report.md`。
**本阶段不写业务代码。发现 bug 开 Issue，不许自己顺手修。**

---

## 环境事实（不用调研）

| 项 | 值 |
|---|---|
| 工作副本 | `C:\Ops-wt\S8`（分支 `v2-S8-tests`） |
| 分支基线 | 从 S1–S7 合入后的最新 `v2` 派生 |
| Python | `C:\Tools\Miniconda3\python.exe` — **禁止裸调 `python`** |
| pytest | 已装 9.0.2 |
| 待装 | `pytest-cov`、`pytest-random-order`、`ruff`、`mypy`：`& 'C:\Tools\Miniconda3\python.exe' -m pip install pytest-cov pytest-random-order ruff mypy` |
| 权限 | 已是 Administrator（L2 可直接跑，无需提权申请） |

## 基线（**只增不减**）

| 项 | v1 实测值 |
|---|---|
| Python | **616 passed / 0 skipped** |
| Pester | **254 passed / 0 failed** |
| 合计 | **870** |

- 文件：`docs/v2/baseline/pytest.txt`、`pester.txt`、`selftest.txt`、`replay.json`（**全部只读**）
- 回放基线：`events=41`，命中 **24**，`by_rule` = `R1:1,R2:3,R3:1,R4:2,R5:1,R6:1,R7:1,R8:1,R9:1,R10:1,R11:1,R12:1,R13:1,R14:1,R15:1,R16:1,R17:3,R18:1,R19:1`
- 回放用例：`tests/fixtures/sysmon-evasion-cases.xml`（41 事件）

## 允许修改

`tests/`（新增文件）、`tools/flaky-check.py`（新建）、`tools/verify-elevated.ps1`（扩充）、
`docs/v2/test-report.md`、`coverage.txt`、`rule-matrix.md`、`p0-reverse.md`、`pytest-L1.txt`、`pytest-L2.txt`

## 禁止修改

`core/`、`collector/`、`web/`、`service/`、`desktop/` 的**任何业务代码**、`docs/v2/baseline/`、`tests/` 下**已有**文件。

---

## S8.0 先定测试分层（不分层就根本跑不起来）

| 层 | 标记 | 依赖 | 环境 | 占比 |
|---|---|---|---|---|
| **L1 纯单元** | 无标记 | 无，边界全 mock | 任意机器 / 无特权 | **≥ 70%**（与 L3 合计） |
| **L2 契约集成** | `@pytest.mark.requires_admin` | 真实 Sysmon / 服务 / 注册表 | 提权 Windows | ≤ 30% |
| **L3 回放** | 无标记 | 仅文件（XML in → 命中 JSON out） | 任意机器 | 必须存在 |

两条强制命令，**都要绿**：

```powershell
# 1) 无特权环境（判绿关键：skipped 必须为 0）
& 'C:\Tools\Miniconda3\python.exe' -m pytest -m "not requires_admin" -q --strict-markers

# 2) 提权环境（本机已是管理员，直接跑）
& 'C:\Tools\Miniconda3\python.exe' -m pytest -m "requires_admin" -q --strict-markers
```

## S8.1 覆盖率硬门槛

```powershell
& 'C:\Tools\Miniconda3\python.exe' -m pytest -m "not requires_admin" --cov=. --cov-report=term-missing --cov-fail-under=85
```

| 模块 | 门槛 |
|---|---|
| `core/rules_win.py` | **≥ 95%** |
| `core/receipts.py` | **≥ 95%** |
| `collector/` | ≥ 85% |
| `web/` | ≥ 85% |
| 整体 | ≥ 85% |

`# pragma: no cover` 只能用于 `if __name__ == "__main__"` 与平台不可达分支，每处写注释说明；**不得用于业务逻辑分支**。

## S8.2 19 条规则正负样本矩阵（**本阶段核心**）

每条规则**至少 2 个用例**：
- **正样本**：构造事件 → 必须命中，命中理由字段与 v1 一致
- **负样本**：同形但**只差一个条件** → 必须不命中

为什么必须测负样本：HIDS 主要失败模式不是漏报，是**误报淹没**。只测命中等于只验证了一半。

矩阵写进 `docs/v2/rule-matrix.md`，**19 行必须填满**：

| 规则 | 事件ID | 正样本 | 负样本 | 负样本差在哪一个条件 |
|---|---|---|---|---|
| R1 | 1 | ✅ | ✅ | … |
| …（19 行全部） | | | | |

**另需 5 组边界用例，缺一不可**：
1. **`CmdScan` 长度边界**：399 / 400 / 401 / 4096 / 1 MB —— 断言 400 之后的内容仍被扫描（P0-4 回归）
2. **`GrantedAccess` 取值**：`0x1410`（命中）/ `0x143a`（命中）/ `0x1000`（不命中）/ 十进制与十六进制字面量等价
3. **端口集合边界**：集合内 / 集合外 / 边界值各一条
4. **正则 ReDoS**：1 MB 恶意构造字符串，单条规则判定 **< 100 ms**（`time.perf_counter` 断言，不是肉眼观察）
5. **脏数据**：空 `CommandLine` / 字段 `None` / 非法 XML —— 不得抛未捕获异常

## S8.3 四个 P0：正向挡住 + 反向验证

正向，**断言副作用不存在，而不是「没报错」**：
```python
resp = client.post("/api/proc/kill", json={"name": 'x"; touch /tmp/pwned; echo "'})
assert resp.status_code == 400
assert not os.path.exists("/tmp/pwned")      # ← 这条才是关键断言
```

反向（**必做，否则无法证明测试有效**）：把四个 P0 的修复逐个回滚（临时改回旧实现），
**对应测试必须变红**。把变红的输出贴进 `docs/v2/p0-reverse.md`。
若某个 P0 回滚后测试仍然绿 → 那条测试写错了，**重写，不要解释**。

## S8.4 测试本身的质量检查

| 检查项 | 做法 | 门槛 |
|---|---|---|
| 无顺序依赖 | `--random-order` 与默认顺序各跑一次 | 结果一致 |
| 无 flaky | 全量连跑 20 次（`tools/flaky-check.py --runs 20`） | 20/20 一致 |
| 无外网 | 断网后跑 L1 + L3 | 全绿 |
| 无端口占用 | 测试用 `port=0` 动态分配 | 不许写死 8808 |
| 无慢测试 | 单用例 < 3 s（`slow` 标记 ≤ 5 条） | |
| 静态检查 | `ruff check .`、`mypy core collector web` | 0 error |

## 以下写法一律打回

- `@pytest.mark.skip` / `pytest.skip()` 让难测的地方消失
- `try: ... except: pass` 包住断言
- `assert result is not None` 这类恒真式
- `time.sleep(5)` 等异步
- 删掉 v1 已有测试来提升覆盖率
- 为了测试通过去改业务代码（改了就说明这是 bug，**开 Issue**）

## 交付物

| 文件 | 内容 |
|---|---|
| `docs/v2/test-report.md` | 下列六项，缺一不可 |
| `docs/v2/coverage.txt` | `--cov-report=term-missing` **输出原文** |
| `docs/v2/rule-matrix.md` | 19 条 × 正负样本矩阵 |
| `docs/v2/p0-reverse.md` | 四个 P0 回滚后变红的证据 |

`test-report.md` 必含六项：
1. 两条强制命令的**完整输出原文**（不是摘要、不是「已通过」）
2. 覆盖率表格，含 `Missing` 列
3. 与 S0 基线对比：v1 `616 passed / 0 skipped` → v2 `N passed / M skipped`。**N 只增不减**；删任何一条 v1 已有测试必须单列说明理由
4. `skipped` 清单：M 条，逐条写原因
5. flaky check 20/20 的结果
6. **已知未测项**：诚实列出，不许留白。**留白视为隐瞒**

## ⚠️ 本机固有限制（**必须在 test-report 的「已知未测项」里写明**）

任务书 S8.4 要求「在**未装 Python** 的机器上跑 `AegisEngine.exe --version`」。
本机装了 Python（`C:\Tools\Miniconda3`），**无法真正验证「未装 Python 的机器」**。
替代做法：在**清空 PATH 且 `PYTHONHOME`/`PYTHONPATH` 置空**的子进程里运行 `AegisEngine.exe --version`，
并在报告里**明确标注这只是近似验证，不等于干净机验证**。不许写成已通过。

## 完成定义（checklist，全打勾才算过）

- [ ] `pytest -m "not requires_admin" -q` → 0 failed，**skipped = 0**
- [ ] `--cov-fail-under=85` 通过；`rules_win.py` ≥ 95%、`receipts.py` ≥ 95%
- [ ] 19 条规则正负样本矩阵 19 行全 ✅
- [ ] 四个 P0：正向挡住 + 反向回滚变红，双份证据齐全
- [ ] 5 组边界用例全过（含 ReDoS 性能断言）
- [ ] flaky 20/20、乱序通过、断网通过
- [ ] `ruff` / `mypy` 0 error
- [ ] `docs/v2/test-report.md` 六项齐全

## 卡住时

某条测试在无特权环境测不了 → 标 `requires_admin` 并说明原因，**同时**在 `test-report.md` 的「已知未测项」列出。
**不要静默跳过。** 输出 `BLOCKED` 而非假装通过。
