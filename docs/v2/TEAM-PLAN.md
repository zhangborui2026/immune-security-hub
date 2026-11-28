# Aegis-Immune v2 · 团队拆分与调度计划（lead 编写）

> 依据 `docs/v2/TASKBOOK.md` §0.4（拆法自定）、§9（子任务卡自包含）。
> 本文件是**调度件**，不是验收件。验收口径一律以 TASKBOOK 为准。

---

## 0. 本机实测环境（与任务书有 4 处漂移，已核实）

| 项 | 任务书假设 | 本机实测 | 影响 |
|---|---|---|---|
| 仓库路径 | 未指定（`C:\Ops` 为例） | `C:\Ops`，已是 git 仓库 | 直接用 |
| HEAD | `71d41b1` | **`af95335`**（`71d41b1` 的下一提交，只改文档） | 无阻塞，仅文档漂移 |
| `pwsh`（PS 7） | 命令里写 `pwsh` | **未安装**，只有 Windows PowerShell 5.1 | 所有 `pwsh` 一律改 `powershell` |
| `git` / `python` | 在 PATH 上 | **不在 PATH** | 必须用绝对路径（见下） |

### 0.1 工具链绝对路径（**所有子智能体必须内联使用，禁止裸调 `python`**）

```
python      C:\Tools\Miniconda3\python.exe        # Python 3.13.11；裸 `python` 是 Microsoft Store 空壳，会静默不执行
git         C:\Tools\Git\cmd\git.exe              # git 2.52.0
PowerShell  powershell.exe                        # 5.1.26100；没有 pwsh 7
node/npm    node v24.13.0 / npm 11.6.2            # registry = https://registry.npmmirror.com
Edge        C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe   # S9 转 PDF 用
```

pip 镜像 `https://pypi.tuna.tsinghua.edu.cn/simple/` 可达，可正常 `pip install`。
git 远端 `git@gitee.com:zhangborui_2026/immune-security-hub.git` SSH 可达（`ls-remote` exit 0）。

### 0.2 权限现状

- 当前会话**已是 Administrator**（`IsInRole(Administrator)` = True），且审批提示已关闭。
- 因此 **S3/S6/S8 的提权验证可以直接跑**，不需要 `sandbox_permissions` 升级（设了也会被自动拒绝）。
- **禁止**为了绕权限而改用计划任务「最高权限」；本机不需要。

---

## 1. 已验证的基线（S0 产出，禁止任何阶段回退）

| 资产 | 实测值 |
|---|---|
| `docs/v2/baseline/pytest.txt` | `Ran 616 tests` / `OK`（0 failed / 0 skipped） |
| `docs/v2/baseline/pester.txt` | `Passed: 254 Failed: 0 Skipped: 0` |
| `docs/v2/baseline/selftest.txt` | `自测结果：16 通过 / 0 失败（共 16 项）` |
| `docs/v2/baseline/replay.json` | `events=41`，命中 **24** 次 |

`by_rule` 基线（**唯一比对基准**）：

```
R1:1,R2:3,R3:1,R4:2,R5:1,R6:1,R7:1,R8:1,R9:1,R10:1,R11:1,R12:1,R13:1,R14:1,R15:1,R16:1,R17:3,R18:1,R19:1
```

合计 616 + 254 = **870**，与任务书 §2.1 完全一致。

---

## 2. 波次与文件归属（冲突规则：一个文件只能有一个负责人）

| 波次 | 智能体 | 阶段 | 独占写入路径 | 依赖 |
|---|---|---|---|---|
| W1 | `collector` | S1 采集层 | `collector/`、`tools/compare-collectors.py`、`tests/test_collector_contract.py` | 无 |
| W1 | `rules` | S2 规则层 | `core/rules_win.py`、`tools/replay.py`、`tools/diff-replay.py`、`tests/test_rules_v2.py` | 无（**回放基于 XML 文件，不依赖 S1**） |
| W1 | `security` | S4 接口加固 | `web/console.py`、`core/receipts.py`、`tests/test_console_security.py` | 无 |
| W2 | `service` | S3 服务化 | `service/`、`installer/`、`tools/verify-elevated.ps1` | S1 + S2 |
| W2 | `shell` | S5 Electron | `desktop/` | S4（接口契约） |
| W3 | `packaging` | S6 打包 | `desktop/electron-builder.yml`、`installer/nsis/` | S3 + S5 |
| W3 | `soak` | S7 双跑 | `docs/v2/soak-report.md`、`tools/soak-v2.py` | S2 + S3 |
| W3 | `qa` | S8 测试闸门 | `tests/`（新增）、`tools/flaky-check.py`、`docs/v2/test-*.md`、`coverage.txt`、`rule-matrix.md`、`p0-reverse.md` | S1–S6 |
| W4 | `report` | S9 报告 | `tools/build-report.py`、`docs/v2/report.html`、`docs/v2/templates/` | S8 |

**关键洞察**：S1 / S2 / S4 **三者无文件重叠、无数据依赖**，可真正并行。
S2 的输入是 `tests/fixtures/sysmon-evasion-cases.xml`（静态文件）+ 基线 JSON，**不需要等 S1 完成**。

### 2.0 分支命名的一处必要偏离（实测发现）

任务书 §5 要求阶段分支名为 `v2/S1-collector` 这种形式，同时要求合并目标是 `v2` 分支。
**这两件事在 git 里互斥**：`refs/heads/v2` 已存在时，无法再创建 `refs/heads/v2/...`
（git 报 `cannot lock ref ... 'refs/heads/v2' exists`）。

**处置**：阶段分支改用连字符 `v2-Sx-<slug>`，PR 目标仍为 `v2`。语义不变，只避开 ref 命名空间冲突。

| 阶段 | 分支名 |
|---|---|
| S0 | `v2-s0-baseline`（提交 `14a1033`） |
| S1 | `v2-S1-collector` |
| S2 | `v2-S2-rules` |
| S3 | `v2-S3-service` |
| S4 | `v2-S4-security` |
| S5 | `v2-S5-shell` |
| S6 | `v2-S6-package` |
| S7 | `v2-S7-soak` |
| S8 | `v2-S8-tests` |
| S9 | `v2-S9-report` |

### 2.0.1 worktree 布局（每个智能体独立副本，互不覆盖）

```
C:\Ops                 主仓库，停在 main = af95335（与 origin/main 一致，干净）
C:\Ops-wt\S0           v2-s0-baseline    ← 基线 14a1033
C:\Ops-wt\S1           v2-S1-collector   ← 基线 14a1033
C:\Ops-wt\S2           v2-S2-rules       ← 基线 14a1033
C:\Ops-wt\S4           v2-S4-security    ← 基线 14a1033
C:\Ops-wt\S3 / S5 / S6 / S7 / S8 / S9    ← 等上游合入后再建
```

> `C:\Ops` 是**生产安装目录**（v1 计划任务指向它），只作只读参考。
> 任何智能体都**不得写 `C:\Ops`**。

### 2.1 冲突裁决

- 任何跨路径需求 → 回报 lead，由 lead 改派，**不许自己改别人的文件**。
- `docs/v2/baseline/` 是**只读基准**，任何阶段不得改写。
- `computer/*.ps1`、`core/rules.py` 是**对照基准**，S7 验收前不得删除或修改。

---

## 3. 每阶段固定交付格式（否则 PR 打回）

每个 PR 必须含：

1. 变更清单（新增/修改文件逐一列出）
2. **测试证据：命令 + 输出原文**（不接受「已验证」）
3. 与 `docs/v2/baseline/replay.json` 的对比（涉及规则/采集时）
4. 已知未完成项（诚实列，不许留白）
5. 分支名按 `v2-Sx-<slug>`（连字符，理由见 §2.0），PR 标题 `[v2/Sx] 简述`
6. **不推 main、不自行合并**（分支保护已开）

---

## 4. 遇到阻塞怎么办

子智能体输出：

```
BLOCKED
阻塞点：<具体到什么命令、什么报错、什么退出码>
已尝试：<命令 + 输出>
备选方案：<≥3 个，含代价>
需要谁决定：lead / 人工
```

**绝对禁止**：假装通过、静默 skip、改写命令绕过权限、修改检测语义来自洽。

---

## 5. 本机无法满足的验收项（**现在就要认账**）

见回复正文「做不到的三件事」：S6 干净机装机、S8.4 未装 Python 机器冒烟、S8.5 Gitee Go CI 进分支保护。
这三项需要在验收报告里**显式降级说明**，不能默认打勾。
