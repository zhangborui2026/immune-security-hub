# S12 · 静态门禁清理报告（ruff / mypy）

> 任务卡：S12-lint（静态门禁清理，合并 main 前最后一道代码门禁）
> 工作副本：`C:\Ops-wt\S12`，分支 `v2-S12-lint`，基线 `cdbf1b1`（已含 S1–S11、S13、S14）
> 工具：`C:\Tools\Miniconda3\python.exe`（Python 3.13.11）、ruff **0.17.6**、mypy **2.4.1**
> 生产目录 `C:\Ops` **未读未写**；未停/删任何服务（AegisEngine / AegisConsole / AegisWatchdog / Sysmon64 全程在跑）；
> 未执行 `sysmon64 -u`；未创建注册表 Run 自启；未造 R16/R19 事件。

---

## 1. 结论（TL;DR）

| 门禁 | 清理前 | 清理后 | 结果 |
| :--- | ---: | ---: | :--- |
| `ruff check .`（无配置时的实际表现） | **3085** errors | — | 依赖 ruff 默认值，不可复现 |
| `ruff check .`（显式规则集，未修代码前） | **471** errors | — | 规则集已固化 |
| `ruff check .`（现状） | — | **0** | `All checks passed!`，exit 0 |
| `mypy core collector web` | **12** errors / 5 files | **0** | `Success: no issues found in 15 source files`，exit 0 |

回归与回放（全部为改动后实测，输出原文见 §8）：

* `unittest discover -s tests -p "test_*.py"` → `Ran 673 tests` / `OK`
* `pytest -m "not requires_admin" -q --strict-markers` → `1083 passed, 7 deselected, 20 subtests passed`
* `pytest -m "requires_admin" -q --strict-markers` → `7 passed, 1083 deselected`
* `tools/replay.py` + `tools/diff-replay.py` → **`RESULT: PASS`**，`by_rule` 与基线**逐字一致**，24 条 matches **逐条一致**

**检测语义零变化**：19 条规则的判定条件、正则、端口集合、名单、白名单语义、告警文案均未被修改；
触及检测/处置链路的文件（`core/rules_win.py`、`service/policy_adapter.py`、`collector/sysmon.py`、`web/console.py`）
只做了局部变量改名、类型注解、`check=False` 显式化与定点豁免（逐文件核对见 §9.2），
`normalize_sysmon_event()` 的字段映射逻辑与入参契约不变，回放 24 条命中逐条一致即为证据。

---

## 2. 为什么第一件事是"把规则集显式化"

仓库里原本**没有任何 ruff 配置**（无 `pyproject.toml` / `ruff.toml` / `.ruff.toml` / `setup.cfg`），
但 `ruff check .` 却启用了 UP / S / BLE / SIM / PLW / RUF / YTT / ASYNC 等一整套规则
（`ruff check --verbose` 打印 `Using Ruff default settings`）。也就是说：**门禁结果由 ruff 自身默认值决定**。

本机实测（ruff 0.17.6，基线 `cdbf1b1`）：

```
$ python -m ruff check .
Found 3085 errors.
[*] 1624 fixable with `--fix` (891 unsafe fixes available with `--fix --unsafe-fixes`).

$ python -m ruff check --isolated .
Found 3085 errors.
```

任务卡上记录的 2498 / 2917 与本机实测不一致——这本身就是"**换机器/换版本结果会变**"的直接证据
（不同 ruff 版本的默认规则集不同，用户级 ruff 配置也会改变结果）。本仓库此前的问题不是"错误多"，
而是"**门禁不可复现**"。

因此本卡按以下顺序落地：

1. 新增 `ruff.toml`，显式写死 `target-version` / `line-length` / `preview` / `select` / `ignore` / `per-file-ignores`，并**逐条注明理由**；
2. 在显式规则集下清零（先安全修复，再人工复核 unsafe 修复，最后手修）；
3. mypy 清零（修真类型问题，仅 4 处类型存根豁免写理由）；
4. 全量回归 + 回放证明语义零变化。

---

## 3. 规则策略（`ruff.toml`）

### 3.1 基础设置

| 项 | 值 | 理由 |
| :--- | :--- | :--- |
| `target-version` | `py310` | README「环境要求」写明跨平台内核需 Python 3.10+；仓库大量使用运行期 `X \| Y` 注解，不能更低 |
| `line-length` | `100` | 仅用于排版类规则；**未 select E501**（见 §3.3），不制造行长噪声 |
| `preview` | `false` | preview 规则随版本增删，会破坏可复现性 |
| `select` 方式 | 显式列表（**不用 `ALL`**） | `ALL` 集合随 ruff 版本漂移，等于把"不可复现"换个写法 |

### 3.2 `select`：开启的规则族

| 族 | 含义 | 为什么开 |
| :--- | :--- | :--- |
| `E4` | E401 一行多 import、E402 模块级 import 不在顶部 | 导入级错误，语法/结构问题 |
| `E7` | E701/E702 单行多语句、E731 lambda 赋值、E741 易混淆变量名 | 语句级错误（本仓库 54 处 E702 全部清零） |
| `E9` | 语法/运行时错误 | 硬错误，必须为 0 |
| `F` | pyflakes：未定义名、未使用导入/变量、重复定义 | 最接近"真 bug"的一族，红线要求清零 |
| `B` | flake8-bugbear：可变默认值、循环变量泄漏、zip 无 strict、except 用法 | 真 bug 模式 |
| `BLE` | flake8-blind-except：裸 except / except Exception | 可能掩盖真 bug（豁免理由见 §4） |
| `ISC` | 集合字面量里的隐式字符串拼接 | **漏逗号类 bug 高发**，本仓库 22 处逐一人工看过 |
| `PLW` | pylint 警告子集：subprocess 未显式 check、循环变量被覆盖、global 等 | 真 bug / 可维护性 |
| `RUF` | ruff 自有：失效 noqa、隐式 Optional、可变类属性、__all__ 排序等 | 清理"假豁免"与类型/默认值陷阱 |
| `S` | flake8-bandit：exec/eval、subprocess、硬编码口令、`shell=True` 等 | 安全面；`S602`（shell=True）始终开启且为 0 |
| `I` | isort 导入顺序 | 纯机械、安全修复 |
| `UP` | pyupgrade（**只保留零语义风险子集**，大迁移项见 §4） | 低风险现代化 |

### 3.3 明确**不**纳入门禁的内容（不是遗漏，是取舍）

* **E501 行长**：仓库存在生成式长行（最大 675 字符，`tools/AttackMonthlyReport.py`），
  开 E501 只会制造上千条与质量无关的噪声，且与"语义零变化"目标无关。
* **C4 / SIM / PIE / TRY / FURB / FLY / PERF / RET / PTH / D / ANN / N** 等族：
  纯风格或高度主观，纳入会显著扩大 diff 而不增加"真 bug"覆盖率。若后续要纳入，
  应作为独立 PR 并按目录分批（与 §9 的 UP 迁移同策略）。

---

## 4. `ignore` 全表 + 逐条理由（与 `ruff.toml` 内注释一致）

| 规则 | 实测处数（基线） | ignore 理由 | 后续计划 |
| :--- | ---: | :--- | :--- |
| `RUF001` / `RUF002` / `RUF003` | 3725 / 5075 / 1583 | 本仓库是中文项目，报的是字符串/文档串/注释里的"易混淆 Unicode 字符"，实际几乎全是中文全角标点（，。：；）与中文引号。属语言事实，不是缺陷 | 不计划关闭；如需，按 `allowed-confusables` 白名单收敛，而不是改文案 |
| `BLE001` | 71 | 防御型代理的语义要求"任何异常输入都不能中断"：收窄异常类型 = 改变失败传播路径 = **改变运行时行为**，与 S12"语义零变化"红线直接冲突。71 处已逐类人工确认：HTTP 路由分发（web/console.py 30）、Win 服务主循环（service/*）、各平台适配器解析器（adapters/*）、回执链 best-effort 追加（core/receipts.py 8） | S12-followup「结构化日志 + 异常收窄」：先给 web/console.py 的 30 处 handler 加统一错误日志，再按文件分批收窄并补"异常逃逸"回归用例 |
| `S110` / `S112` | 16 / 7 | 与 BLE001 同族：进程退出/socket 收尾/文件清理路径的**有意静默**；在这些路径加日志会在关闭阶段产生噪声或二次异常 | 同上，随 followup 一并处理（改用 `contextlib.suppress` 不改变行为，但 23 处集中改造收益低） |
| `S314` | 7 | S314 建议的 `defusedxml` 会**引入第三方依赖**，而 `core/` 与 `web/` 是零依赖实现（README 硬约束）；XML 输入来自本机 Sysmon 通道与仓库自带 fixture，非网络不可信数据 | 若未来允许依赖，再评估 defusedxml |
| `S603` | 33 | 仓库内所有 subprocess 调用均为"参数列表 + 未用 shell"；真正的危险项 **S602（shell=True）保持开启且当前为 0**。为 33 处补写 `shell=False` 不增加安全性，只扩大 diff | 不计划关闭；新代码若用 shell=True 仍会被 S602 拦住 |
| `S310` | 12 | urlopen 仅出现在 tests/ 与 tools/ 的本地回环（127.0.0.1）请求，不接收外部 URL | 无 |
| `UP031` | 1089 | `%` 格式化 → f-string。属纯风格，**不许为清零而盲改业务代码**（会把 diff 扩大到无法人工审阅，与"证明语义零变化"冲突） | S12-followup「typing/格式化现代化」独立 PR，按目录分批，每批附全量回归 + 回放 |
| `UP006` | 898 | `typing.List` → `list` 等，同属大规模迁移 | 同上 |
| `UP045` | 313 | `Optional[X]` → `X \| None`，同属大规模迁移 | 同上 |
| `UP035` | 199 | `typing` 废弃导入，同属大规模迁移 | 同上 |
| `UP009` | 86 | 文件头 `# -*- coding: utf-8 -*-` 清理：86 个文件、纯注释、无任何质量收益，却制造 86 个文件的 diff | 单独批次处理 |

### 4.1 `per-file-ignores`（按路径豁免，最小化）

| 路径 | 豁免 | 理由 |
| :--- | :--- | :--- |
| `**/tests/**` | `E402`、`S101`、`S104`、`S105`、`S106`、`S108`、`S607` | 测试代码：`assert` 就是断言机制（S101）；临时文件、假令牌、假绑 0.0.0.0、可执行文件短路径都是测试装置；`sys.path` 注入后再 import 是测试引导的固定写法（E402） |
| `docs/**` | `E402` | 文档站点的 Python 是一次性构建脚本（PPT/视频素材），同样先注入 `sys.path` 再导入；其余规则照常生效 |

> 测试目录内的其它规则（F/B/ISC/PLW/RUF/UP…）**未被豁免**，仍按全局规则集检查。

---

## 5. select / ignore 一览（可直接对照 `ruff.toml`）

```toml
select = ["E4","E7","E9","F","B","BLE","ISC","PLW","RUF","S","I","UP"]
ignore = ["RUF001","RUF002","RUF003","BLE001","S110","S112","S314",
          "S603","S310","UP031","UP006","UP045","UP035","UP009"]
```

---

## 6. 清理前后数字

### 6.1 ruff

| 阶段 | 诊断数 | 可自动修复 | 说明 |
| :--- | ---: | ---: | :--- |
| 清理前（无配置，ruff 0.17.6 默认集） | **3085** | 1624（含 891 unsafe） | 不可复现：结果由 ruff 默认值决定 |
| 显式化规则集后、修代码前 | **471** | 259（含 96 unsafe） | 规则集固定，作为本次清理的真实起点 |
| 安全自动修复后 | 213 | — | 266 处被 ruff 安全修复 |
| 已复核的 unsafe 自动修复后 | 118 | — | 96 处 unsafe 修复（逐条预览复核） |
| 手工修复后 | **0** | — | `All checks passed!` |

> 说明：两次 `--fix` 期间诊断总数会短暂多于 471（`--fix` 删除失效 `# noqa` 后会**暴露**此前被压制的诊断，
> ruff 的行为是"边修边重新诊断"），因此各阶段数字不是简单相减；上表以每阶段实测为准。

基线 471 条按规则分布（实测，来自基线工作树 + 本卡 `ruff.toml`）：

| 规则 | 处数 | 规则 | 处数 | 规则 | 处数 |
| :--- | ---: | :--- | ---: | :--- | ---: |
| RUF100 失效 noqa | 118 | PLW1510 subprocess check | 15 | B007 未用循环变量 | 3 |
| E702 单行多语句 | 54 | RUF059 解包未用 | 9 | B905 zip 无 strict | 3 |
| UP015 冗余 open 模式 | 46 | UP037 引号注解 | 8 | RUF012 可变类属性 | 2 |
| I001 导入顺序 | 38 | RUF046 多余 int() | 6 | UP028 yield 循环 | 2 |
| RUF005 字面量拼接 | 37 | RUF022 __all__ 排序 | 6 | E741 / B017 / UP032 | 1 / 1 / 1 |
| PLW2901 循环变量覆盖 | 25 | PLW0603 global | 4 | B008 / S104 / E731 | 1 / 1 / 1 |
| ISC004 隐式拼接 | 22 | RUF015 单元素切片 | 4 | UP007 / B013 / RUF034 | 1 / 1 / 1 |
| UP020 io.open 别名 | 21 | F841 未用变量 | 4 | | |
| F401 未用导入 | 17 | S105 / RUF013 / B904 | 3 / 3 / 3 | | |
| | | S607 / UP012 / PLW0108 | 3 / 3 / 3 | | |

### 6.2 mypy

```
清理前：Found 12 errors in 5 files (checked 15 source files)
清理后：Success: no issues found in 15 source files
```

---

## 7. 每类修复的做法与数量

### 7.1 批次 A — 规则集显式化（1 个提交）

新增 `ruff.toml`（§3、§4）。**未改任何代码。**

### 7.2 批次 B — 自动修复（1 个提交）

**B-1 安全修复（`ruff check . --fix`，266 处）**

| 类别 | 处数 | 做法 | 为什么语义不变 |
| :--- | ---: | :--- | :--- |
| RUF100 失效 noqa | 118 | 删除无效 `# noqa` | 删除的是**已不生效**的抑制；其中 15 处带理由的注记以普通注释保留（见下） |
| UP015 冗余 open 模式 | 46 | `open(p,'r')` → `open(p)` | `'r'` 是默认值 |
| I001 导入顺序 | 38 | isort 重排（只调顺序/拆括号） | 已脚本核对：**无任何模块被删除**；唯一被整行删除的导入是手工处理的 `docx.shared.Pt` |
| UP020 `io.open` 别名 | 21 | `io.open` → `open` | py3 中二者等价 |
| UP037 引号注解 | 8 | `'Event'` → `Event` | 相关文件均有 `from __future__ import annotations`，注解不求值 |
| RUF022 `__all__` 排序 | 6 | 重排 `__all__` | 列表顺序不影响语义 |
| UP012/UP032/UP007/B013 | 3/1/1/1 | `encode('utf-8')`→`encode()`、`.format`→f-string、`Union`→`\|`、except 冗余元组 | 逐条等价 |
| F401 未用导入 | 16 | 移除多名称导入中的未使用名称（`sys`/`tempfile`/`io`/`typing.Iterable`/`pptx.*`/`datetime.*`/`collections.defaultdict`/`adapters.linux.selfheal`） | 未使用 = 无引用；已核对无"整模块删除" |

> RUF100 的自动修复会连带删掉 `# noqa: BLE001 - <理由>` 里的**中文理由**。为不丢失项目知识，
> 已把 15 处带理由的注记改写为普通注释保留（例如
> `except Exception as exc:  # 统一成可读错误`、`# 只用于证据，失败返回空串`、`# 关闭阶段的异常不覆盖主错误`）。

**B-2 已逐条复核的 unsafe 修复（96 处）**

`ruff check . --diff --unsafe-fixes` 的 953 行预览**逐条人工过目**后才应用，全部为等价变换：

| 规则 | 处数 | 做法 | 风险复核结论 |
| :--- | ---: | :--- | :--- |
| RUF005 | 37 | `a + [b]` → `[a, *b]`；`(a,) + t` → `(a, *t)` | 列表/元组内容与顺序完全一致 |
| ISC004 | 22 | 隐式拼接加**显式括号** | 仍是一个字符串，**没有加逗号**，集合元素个数不变（不是"改 bug"，只是消除歧义） |
| RUF059 | 9 | 未使用解包变量改名 `_x` | 赋值目标不变，只是命名 |
| RUF046 | 6 | `int(round(x))` → `round(x)` | py3 中 `round()` 返回 `int`，类型与值都相同 |
| F841 | 4 | 去掉未使用赋值，**保留右侧调用** | 有副作用的调用未被删除（如 `local_month()`/`_proc_ev(...)`） |
| RUF015 | 4 | `[x for …][0]` → `next(x for …)` | 仅测试断言辅助；成功路径等价（失败时空列表异常类型由 IndexError 变 StopIteration，仍是失败） |
| RUF013 | 3 | `x: int = None` → `x: int \| None = None` | 仅注解，运行时不变 |
| PLW0108 | 3 | `lambda: f()` → `f` | 等价可调用对象 |
| B905 | 3 | `zip(a,b)` → `zip(a,b,strict=False)` | 显式写出默认行为 |
| UP028 | 2 | `for x in it: yield x` → `yield from it` | 普通迭代等价 |
| E731 | 1 | `f = lambda: …` → `def f()` | 等价 |

### 7.3 批次 C — 手工修复（118 → 0，1 个提交）

| 规则 | 处数 | 做法 |
| :--- | ---: | :--- |
| E702 单行多语句 | 54（39 行） | 拆分：`s = add_slide(BLANK); bg(s)` → 两行；`x.fill.solid(); …` → 四行。均在 `docs/ppt/*` 与 `tools/*Report.py` 的顶层脚本中 |
| PLW2901 循环变量覆盖 | 25 | 循环目标改名 `raw_xxx`，内层 `line = raw_line.strip()` 与后续 `line` 用法不变（`service/policy_adapter.py` 的 `if not pattern` 同步改为 `if not raw_pattern`，保持"先判空再转字符串"的原顺序） |
| PLW1510 subprocess 未显式 check | 15 | 补 `check=False`（Python 默认值，行为完全不变） |
| PLW0603 global | 4（3 条语句） | 定点 `# noqa: PLW0603 - 理由`（web/console.py 的 `OPS/DATA_DIR` 同一行两条 + `TOKEN`；weekly_audit 的 `_requests` 是延迟导入缓存） |
| S607 可执行文件短路径 | 4 | 定点 `# noqa: S607 - 系统自带工具，按 PATH 短名调用`（`schtasks`×2、`taskkill.exe`、`tasklist.exe`）；改成绝对路径会改变行为，选择保留行为 |
| S105 硬编码口令 | 3 | 定点 `# noqa: S105 - 理由`：`CONSOLE_TOKEN_FILE_ENV` 是**环境变量名常量**，`SYSMON_APPLY_TOKEN/UNINSTALL_TOKEN` 是**人工确认口令**（防误触发），均非凭据 |
| B904 except 内 raise | 3 | `raise … from exc`（保留原因链）/ `from None`（压缩噪声）；仅影响 traceback 显示 |
| RUF012 可变类属性 | 2 | 测试替身加 `ClassVar[...]` 注解（显式声明"这是类级共享"） |
| E402 模块级 import | 1 | `tools/e2e_windows.py`：isort 合并导入时丢掉了行尾 noqa，补 `# noqa: E402 - 必须在 sys.path 注入后导入` |
| F401 未用导入 | 1 | `tools/AttackMonthlyReport.py`：删掉 try 块内未使用的 `from docx.shared import Pt`（可用性探测由 `from docx import Document` 承担） |
| B017 盲测 Exception | 1 | 收窄为 `FrozenInstanceError`（`EngineConfig` 是 `@dataclass(frozen=True)`）——**增强**了断言强度，测试仍通过 |
| B008 默认参数函数调用 | 1 | `def note(..., top=Inches(6.35))` → 模块级 `NOTE_TOP = Inches(6.35)`（值相同，只求值时机不同） |
| RUF034 无用三元 | 1 | `'' if not self.create_rc else ''` → `''`（两分支相同） |
| E741 易混淆变量名 | 1 | `for n, l in …` → `for n, lbl in …` |
| E731 lambda 赋值 | 1 | 测试内改为 `def` |

**新增豁免统计（全部为定点、带理由）**：12 处 `# noqa: <规则> - 理由`（S607×4、PLW0603×3、S105×3、S104×1、E402×1），
4 处 `# type: ignore[import-untyped]  # pywin32 无官方类型存根`。**没有**任何"批量 noqa"。

### 7.4 批次 D — mypy 清零（12 → 0，1 个提交）

| # | 位置 | 原错误 | 修法 | 为什么不改行为 |
| ---: | :--- | :--- | :--- | :--- |
| 1 | `core/rules_win.py:114,115,130` | `no-redef` + `union-attr` | 参数 `data` 不再被重复注解，改用局部 `fields: Mapping[str, Any] = data or {}` | 表达式完全相同，只是不再对参数重新注解 |
| 2 | `collector/sysmon.py:64–67` | `import-untyped` ×4（pywin32） | 逐行 `# type: ignore[import-untyped]  # pywin32 无官方类型存根` | pywin32 无官方类型存根；不为过门禁而新增第三方依赖 |
| 3 | `collector/sysmon.py:490` | `assignment`（`object` → `str`） | `payload: Dict[str, Any] = {…}` 注解 | 值不变，只广播字典值类型 |
| 4 | `collector/sysmon.py:625` | `Iterator 无 close()` | `subscribe()` / `follow()` 是生成器，返回类型由 `Iterator[...]` 改为 `Generator[CollectedEvent, None, None]`（含 `main()` 内局部注解） | 运行时是同一个生成器对象；`close()` 本来就是生成器方法，**修的是注解不是代码** |
| 5 | `core/receipts.py:170` | `int(Any \| None)` | 显式先判 `is None` 再 `int()` | 原先 `int(None)` 抛 `TypeError` 被同一 `except` 捕获后 `return False`，结果一致 |
| 6 | `core/civ.py:271` | `union-attr`（`raw` 可能为 None） | `assets = data.get('assets'); raw: Dict[str, Any] = assets if isinstance(assets, dict) else data` | 原表达式对纯 dict 的 `.get()` 调用两次，无副作用；结果对象相同 |
| 7 | `web/console.py:114` | `float \| None` 参与减法 | `STATUS_CACHE: Dict[str, Any] = {'ts': 0.0, 'data': None}` | 只加注解；缓存运行时结构不变（`web/console.py` 是 AegisConsole 服务端代码，**接口行为未改**） |

**未使用 `cast()`、未把注解退化成 `Any` 敷衍**；仅有 4 处"缺类型存根"的导入豁免，逐行写了理由。

---

## 8. 回归与回放证据（命令输出原文）

以下为 **最终提交 `8657b26` 工作树**上的实测输出（PowerShell，`python` 均指 `C:\Tools\Miniconda3\python.exe`）。

### 8.1 ruff

```
$ python -m ruff check .
All checks passed!
exit=0
```

### 8.2 mypy

```
$ python -m mypy core collector web
Success: no issues found in 15 source files
exit=0
```

### 8.3 unittest

```
$ python -m unittest discover -s tests -p "test_*.py"
Ran 673 tests in 11.088s
OK
exit=0
```

### 8.4 pytest（L1 + L3，非管理员）

```
$ python -m pytest -m "not requires_admin" -q --strict-markers
.......................                                                  [100%]
1083 passed, 7 deselected, 20 subtests passed in 35.48s
exit=0
```

### 8.5 pytest（L2 契约，需管理员）

```
$ python -m pytest -m "requires_admin" -q --strict-markers
.......                                                                  [100%]
7 passed, 1083 deselected in 1.10s
exit=0
```

### 8.6 回放 + 基线比对

```
$ python tools/replay.py --xml tests/fixtures/sysmon-evasion-cases.xml --out docs/v2/replay-v2.json
replay: events=41 hits=24 out=docs/v2/replay-v2.json

$ python tools/diff-replay.py docs/v2/baseline/replay.json docs/v2/replay-v2.json
events: 基线=41 候选=41 OK
by_rule 基线: R1:1,R2:3,R3:1,R4:2,R5:1,R6:1,R7:1,R8:1,R9:1,R10:1,R11:1,R12:1,R13:1,R14:1,R15:1,R16:1,R17:3,R18:1,R19:1
by_rule 候选: R1:1,R2:3,R3:1,R4:2,R5:1,R6:1,R7:1,R8:1,R9:1,R10:1,R11:1,R12:1,R13:1,R14:1,R15:1,R16:1,R17:3,R18:1,R19:1
by_rule: 完全一致
by_rule 合计: 基线=24 候选=24
matches: 基线=24 候选=24 逐条一致
RESULT: PASS
exit=0
```

> `docs/v2/replay-v2.json` 重跑后与仓库既有内容**逐字节相同**（`git status` 无改动），说明回放产物未漂移。

---

## 9. 语义零变化的论证（为什么可以"不动检测语义"地清零）

1. **改动类型封闭**：全部 471 条修复只属于以下类型——删除失效抑制（RUF100）、导入排序（I001）、
   默认参数显式化（UP015/UP020/PLW1510/B905）、注解与类型（UP037/UP007/RUF013/RUF012/Generator/局部注解）、
   命名（PLW2901/B007/RUF059/E741）、等价表达式重写（RUF005/ISC004/RUF046/PLW0108/UP028/E731/RUF034/B008）、
   异常链显示（B904）、断言语义增强（B017）。**没有一条**改动 `if` 条件、正则、阈值、端口集合、名单或告警文案。
2. **检测链路文件只动"装配"不动"判定"**：`core/rules_win.py` 仅把参数 `data` 复制到局部 `fields`；
   `FIELD_MAP`、`_as_str`、截断逻辑、`SysmonEvent` 字段全部未动。
   `service/policy_adapter.py`（免疫耐受的命令行模式匹配）**仅循环变量改名**
   （`for pattern` → `for raw_pattern`，`if not pattern` 同步改），匹配分支、正则翻译、`re.search/fullmatch` 参数全部未动。
   `collector/sysmon.py`（事件采集）只有导入顺序、`# type: ignore` 注释、生成器返回类型注解与一个字典类型注解，
   无运行期代码改动；`web/console.py` 为 `check=False` 显式化、循环变量改名、定点 noqa 与一个缓存字典注解，接口与路由行为不变。
3. **回放是最强证据**：41 个事件、19 条规则、24 条命中（含 R2×3、R17×3 等多命中规则），
   `by_rule` 逐字一致、`matches` 逐条一致。
4. **测试是最广证据**：673 unittest + 1083 pytest + 7 管理员契约，全部通过，跳过 0。
5. **编码未被无意改写**：曾发现 3 个文件（`core/civ.py`、`tools/DailyReport.py`、`tools/e2e_windows.py`）
   因编辑器写入丢失 UTF-8 BOM，已恢复；最终 `cdbf1b1 → HEAD` 的 BOM 变化为 **0**。
6. **未误删导入**：脚本核对 `cdbf1b1 → HEAD` 的全部导入行，除手工删除的 `docx.shared.Pt` 外，
   **没有任何模块级导入被整行删除**（其余均为重排/合并）。

---

## 10. 提交记录与复现

```
97d206e [v2/S12] 显式化 ruff 规则集：新增 ruff.toml（target-py310/行宽100/显式 select 与逐条 ignore 理由）
d6f048c [v2/S12] ruff 安全+已复核的 unsafe 自动修复：删除失效 noqa、导入排序、open 模式、字符串拼接/解包等（96 处 unsafe 逐条预览复核）
c4c2ce3 [v2/S12] 手工清零 ruff 剩余项：E702 分号拆分、PLW2901 循环变量、PLW1510 check=False、S105/S607/S104/PLW0603 定点 noqa、RUF012 ClassVar、B904/B017/B008/RUF034/F401
8657b26 [v2/S12] mypy 清零：补 None 窄化（receipts/civ/console）、修 no-redef、Generator 返回类型、pywin32 存根豁免；同批含这 5 个文件的 ruff 收尾
```

改动规模（`git diff --stat cdbf1b1 HEAD`，含本报告）：**97 files changed, 1178 insertions(+), 570 deletions(-)**；
其中代码改动 96 个文件（95 个 `.py` + `ruff.toml`），新增文档 1 个（本报告）。
变更文件全部为 `.py` / `.md` / `.toml`——`.ps1`、`desktop/renderer/*.js`、`docs/v2/baseline/`、`pytest.ini` 均未被触碰（已用 `git diff --name-only` 核对）。

复现命令（仓库根目录）：

```powershell
& 'C:\Tools\Miniconda3\python.exe' -m ruff check .                              # 期望 All checks passed!
& 'C:\Tools\Miniconda3\python.exe' -m mypy core collector web                   # 期望 Success
& 'C:\Tools\Miniconda3\python.exe' -m unittest discover -s tests -p "test_*.py" # 期望 Ran 673 ... OK
& 'C:\Tools\Miniconda3\python.exe' -m pytest -m "not requires_admin" -q --strict-markers
& 'C:\Tools\Miniconda3\python.exe' -m pytest -m "requires_admin" -q --strict-markers
& 'C:\Tools\Miniconda3\python.exe' tools/replay.py --xml tests/fixtures/sysmon-evasion-cases.xml --out docs/v2/replay-v2.json
& 'C:\Tools\Miniconda3\python.exe' tools/diff-replay.py docs/v2/baseline/replay.json docs/v2/replay-v2.json
```

---

## 11. 已知未完成项（如实列出）

| # | 事项 | 现状 | 为什么本次不做 | 建议 |
| ---: | :--- | :--- | :--- | :--- |
| 1 | **异常兜底未收窄**（BLE001 71 处 + S110/S112 23 处） | 配置级 ignore | 收窄异常类型 = 改变失败传播 = 违反"语义零变化"红线；且 94 处集中打 noqa 属于"批量 noqa" | S12-followup：先结构化日志，再按文件分批收窄并补异常逃逸用例，届时删除 ignore |
| 2 | **UP 家族大迁移未做**（UP031 1089 + UP006 898 + UP045 313 + UP035 199 + UP009 86 ≈ 2585 处） | 配置级 ignore | 纯风格、跨 100+ 文件，会淹没 review，且与"证明语义零变化"冲突 | 独立 PR，按目录分批，每批附回归 + 回放证据 |
| 3 | 中文全角标点（RUF001/2/3，约 10383 处） | 配置级 ignore | 语言事实，不是缺陷 | 保持；如需要可用 `allowed-confusables` 收敛 |
| 4 | S603/S310/S314 | 配置级 ignore | 理由见 §4（无 shell=True、本地回环 urlopen、零依赖约束） | 保持 |
| 5 | **门禁未接入流水线** | 仅人工执行 | 卡片禁止修改 `.ps1` 与 `.github/`，本次范围只有 Python 源码与 ruff 配置 | 后续把 `ruff check .` 与 `mypy core collector web` 加入 `tools/Run-Local-CI.ps1` 与 `.github/workflows/ci.yml`，并在 PR 模板里要求跑这两条 |
| 6 | **工具版本未锁定** | 依赖环境（ruff 0.17.6 / mypy 2.4.1） | 卡片未授权新增 `requirements-dev.txt`（允许清单只到 `ruff.toml`/`pyproject.toml`） | 建议在 dev 依赖里钉死 `ruff==0.17.6`、`mypy==2.4.1`，否则未来 ruff 升级仍可能改变默认行为（虽然本配置已大程度免疫） |
| 7 | mypy 覆盖面 | 仅 `core collector web`（按卡片） | 卡片指定范围；`tests/`、`tools/`、`service/`、`installer/` 未跑 | 后续扩面（预计需要更多存量类型修复，建议独立卡） |
| 8 | 新代码的盲 except 不会被拦 | BLE001/S110/S112 全局 ignore | 同 #1 | 同 #1；过渡期可在 code review checklist 中人工把关 |
| 9 | 24h soak / 性能门禁 | 未跑 | 不在本卡范围（S7 已有记录） | 合并 main 前按 S7 结果复核即可 |

**没有**做但不该做的事（声明）：未改任何测试断言强度（唯一的 B017 是**增强**断言）、未删任何测试、
未改 `pytest.ini` 的 marker、未改 `.ps1`、未改 `docs/v2/baseline/`、未改 `desktop/renderer/*.js`、
未写 `C:\Ops`、未停/删服务、未 push、未 merge。
