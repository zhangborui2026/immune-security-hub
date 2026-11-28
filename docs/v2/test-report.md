# S8 · 单元测试总验收报告（v2）

| 项 | 值 |
|---|---|
| 分支 | `v2-S8-tests` |
| 基线提交 | `7d3fbb3`（Merge branch 'v2-s0-baseline' into v2-w2-base，含 S1–S5） |
| 工作副本 | `C:\Ops-wt\S8`（**未写 `C:\Ops`**） |
| 主机 / OS | Windows / PowerShell 5.1.26100.9818 |
| Python | `C:\Tools\Miniconda3\python.exe`（3.13.11） |
| pytest | 9.0.2（pytest-cov 7.1.0、pytest-random-order 1.2.0、ruff 0.17.6、mypy 2.4.1） |
| 权限 | Administrator（L2 直接跑，未申请提权） |
| 报告时间 | 2026-11-28（Asia/Shanghai） |

> **一句话结论**：L1 + L3 共 987 条全绿（0 failed / **0 skipped**），L2 7 条全绿；
> 覆盖率 88%（`rules_win.py` 100%、`receipts.py` 100%、`collector/` 99%、`web/` 95%）；
> **在隔离了 S6 并发服务变更的窗口内** flaky 20/20 一致；四个 P0 均有正向副作用断言
> + 反向回滚变红证据。**未达成项**：`ruff` / `mypy` 未能 0 error（存量业务代码债务，
> S8 禁止改业务代码）；任务书 GrantedAccess 的 `0x143a`/十进制语义与 v1 实现冲突
> （详见 §6）。

---

## 1. 两条强制命令的输出原文

### 1.1 L1 + L3（无特权 / 无标记 + 回放）

```powershell
& 'C:\Tools\Miniconda3\python.exe' -m pytest -m "not requires_admin" -q --strict-markers
```

```text
.................................................... [  5%]
........................................................................ [ 12%]
........................................................................ [ 19%]
........................................................................ [ 27%]
........................................................................ [ 34%]
........................................................................ [ 41%]
........................................................................ [ 49%]
........................................................................ [ 56%]
........................................................................ [ 63%]
........................................................................ [ 70%]
........................................................................ [ 78%]
........................................................................ [ 85%]
........................................................................ [ 92%]
.......................................................................  [100%]
987 passed, 7 deselected, 20 subtests passed in 32.02s
```

### 1.2 L2（`@pytest.mark.requires_admin`）

```powershell
& 'C:\Tools\Miniconda3\python.exe' -m pytest -m "requires_admin" -q --strict-markers
```

```text
.......                                                                  [100%]
7 passed, 987 deselected in 0.73s
```

**判绿关键**：两条命令 `skipped` 均为 0；`--strict-markers` 未报未注册 marker
（`requires_admin` / `slow` 已在根目录 `pytest.ini` 注册）。

---

## 2. 覆盖率（含 Missing 列）

命令（任务卡 S8.1）：

```powershell
& 'C:\Tools\Miniconda3\python.exe' -m pytest -m "not requires_admin" -q --strict-markers --cov=. --cov-report=term-missing --cov-fail-under=85
```

原始输出见 [`coverage.txt`](coverage.txt)，下表为逐字粘贴：

```text
=============================== tests coverage ================================
_______________ coverage: platform win32, python 3.13.11-final-0 _______________

Name                                           Stmts   Miss  Cover   Missing
----------------------------------------------------------------------------
adapters\android\__init__.py                       5      0   100%
adapters\android\adapter.py                      331     69    79%   157-158, 169-171, 181-183, 188-189, 191-192, 208-210, 215-216, 225-227, 229-230, 236-238, 248, 251, 254, 256, 283-284, 315-316, 321-322, 332-333, 342, 351, 461-463, 483-484, 491-492, 501, 567, 620-631, 639-650
adapters\android\adb.py                          280     12    96%   151, 166, 189, 244, 250, 312, 345, 425, 456, 495, 629, 634
adapters\freebsd\__init__.py                       6      0   100%
adapters\freebsd\adapter.py                      210     49    77%   63, 135-136, 152-153, 158, 162-163, 169-171, 177, 189, 191, 203-206, 215-216, 225-242, 254-255, 257, 309, 311, 318, 356, 359, 361, 364-365, 378-380, 382
adapters\freebsd\audit.py                        147     11    93%   100, 103-104, 157, 160, 202-204, 209, 271, 325
adapters\linux\__init__.py                         6      0   100%
adapters\linux\adapter.py                        154     18    88%   85, 92, 101-102, 159-161, 297-306, 311
adapters\linux\auditd.py                         281     24    91%   115, 118-119, 126, 143, 159, 166-167, 169, 177-178, 189, 230-231, 254, 256-257, 286, 321, 343-344, 347-348, 405
adapters\linux\retention.py                      185     13    93%   101-102, 104, 174-175, 186, 238-239, 287, 355-358, 411
adapters\linux\selfheal.py                        94      2    98%   37, 86
adapters\macos\__init__.py                         5      0   100%
adapters\macos\adapter.py                        173     70    60%   105, 111-112, 121-123, 128, 132-134, 138-152, 156-177, 185-196, 241-248, 254, 290, 293, 295, 298-299, 312-314, 316
adapters\macos\openbsm.py                        291     11    96%   122, 190, 227, 230, 298, 301, 305-306, 356, 487, 514
adapters\windows\__init__.py                       5      0   100%
adapters\windows\adapter.py                      134     10    93%   69, 79-80, 155-156, 158, 189, 217, 244, 263
adapters\windows\civ.py                          113     38    66%   35, 45-50, 54-57, 61-66, 70-73, 81-90, 160-161, 165-168, 320
adapters\windows\sysmon.py                       294     32    89%   86-92, 94, 101, 147-148, 154, 161, 164, 171, 200, 203-204, 215, 240, 284, 291, 306-309, 315, 318, 329, 350, 366, 373
collector\__init__.py                              5      0   100%
collector\__main__.py                              5      0   100%
collector\models.py                               57      0   100%
collector\normalize.py                           102      1    99%   151
collector\sysmon.py                              311      2    99%   207, 623
core\__init__.py                                   3      0   100%
core\civ.py                                      488     32    93%   176, 267, 273, 287, 296, 302, 328, 369, 371, 373, 389, 407-408, 411, 413, 425, 427, 491, 499-500, 522, 587-590, 836, 863, 890, 928-940
core\cli.py                                       80      2    98%   75, 114
core\models.py                                   122      2    98%   165, 193
core\policy.py                                    54      2    96%   36, 87
core\receipts.py                                 229      0   100%
core\rules.py                                     62      3    95%   66, 117-118
core\rules_win.py                                330      0   100%
core\store.py                                     42      5    88%   19, 40, 47, 50-51
installer\__init__.py                              2      0   100%
installer\__main__.py                             83     83     0%   7-135
installer\acceptance.py                          413     82    80%   167-168, 172, 199, 234-249, 302-303, 313-316, 346, 349, 367-368, 372-373, 385, 400-402, 456-458, 498-499, 507-508, 512-513, 517-518, 526-528, 534, 541-559, 565-569, 577-578, 589, 621-627, 641, 654, 658
installer\install.py                             157     45    71%   52, 70, 84, 114-116, 169-171, 176, 184-185, 189-190, 193-195, 205-206, 209-211, 216-218, 227-229, 233, 239-241, 262-282
installer\probe_session0.py                      148     27    82%   66, 83, 123, 126-128, 132, 134, 153, 158-159, 181-182, 214, 239-244, 251-253, 256, 261-263
installer\runtime.py                             154     68    56%   118-119, 156-160, 166-174, 189-250, 255-261, 279, 287-289, 300, 316-317, 321-322
installer\services.py                            194    103    47%   128-129, 135-140, 145, 150-162, 166-181, 186-204, 208-220, 225-246, 250-258, 262-273, 277-285, 290-298
installer\tasks.py                                41      5    88%   52, 66-69
installer\tests\__init__.py                        0      0   100%
installer\tests\test_installer_acceptance.py     285      2    99%   18, 455
installer\tests\test_installer_core.py           141      4    97%   13, 97-98, 196
installer\tests\test_installer_uninstall.py      286      7    98%   21, 72-73, 97, 130, 134, 453
installer\uninstall.py                           109     20    82%   48, 64, 108, 122-124, 132-134, 143, 153-154, 171-172, 179-180, 191-192, 204-205
service\__init__.py                                6      0   100%
service\__main__.py                               91     91     0%   7-155
service\alerts.py                                 82      6    93%   98, 101-102, 132, 139-140
service\config.py                                176     19    89%   93, 108, 125, 127, 140-141, 151, 161, 218, 305-308, 313-315, 330-331, 336
service\engine.py                                237     27    89%   108-115, 149-150, 216, 222-223, 244, 252, 261, 271-272, 325-326, 374-376, 385-386, 396-397, 399, 414, 417-418
service\host.py                                   51     38    25%   24-25, 33-40, 45-52, 60-71, 76, 81-86, 91
service\logging_util.py                           28     18    36%   36-56, 61-62
service\paths.py                                  92     17    82%   39, 119, 134, 139, 181-197
service\selfheal.py                              194     26    87%   104, 127, 182-184, 194, 217, 230, 245, 255-259, 287-288, 314, 320, 348, 352-355, 368-370, 378-379
service\tests\__init__.py                          1      0   100%
service\tests\test_service_config.py             154      2    99%   14, 194
service\tests\test_service_engine.py             160      3    98%   17, 155, 238
service\tests\test_service_selfheal.py           217      3    99%   14, 53, 300
service\version.py                                17      5    71%   22-23, 30-32
service\watchdog.py                               80     12    85%   43, 66-67, 89, 97-98, 125, 129, 140-141, 149-150
service\watchdog_service.py                       91     91     0%   11-138
service\winservice.py                             97     97     0%   25-172
tests\test_adapter_android.py                    511      3    99%   25, 148, 921
tests\test_adapter_freebsd.py                    448      4    99%   32, 559-560, 707
tests\test_adapter_linux.py                      459      6    99%   22, 419, 437, 522, 563, 573
tests\test_adapter_macos.py                      296      3    99%   23, 435, 461
tests\test_adapter_windows.py                    414      4    99%   23, 127-128, 664
tests\test_civ.py                                337      2    99%   20, 500
tests\test_cli.py                                150      3    98%   14, 121, 140
tests\test_collector_contract.py                 246     10    96%   32, 123, 411, 425, 427, 442-445, 459
tests\test_console.py                            192      7    96%   35, 51-55, 262
tests\test_console_civ.py                        243      3    99%   22, 113, 348
tests\test_console_http.py                       156     11    93%   40, 78, 80, 89-90, 97-101, 176
tests\test_console_security.py                   343      3    99%   373, 377, 543
tests\test_core.py                               328      4    99%   18, 96, 351, 409
tests\test_daily_report.py                       102      2    98%   12, 76
tests\test_feishu_monthly.py                     260      1    99%   415
tests\test_linux_retention.py                    206      3    99%   21, 263, 306
tests\test_rules_v2.py                           168      3    98%   25, 230, 390
tests\test_s8_boundaries.py                      159      1    99%   27
tests\test_s8_collector_units.py                 376      4    99%   21, 110, 152, 527
tests\test_s8_console_units.py                   535      1    99%   821
tests\test_s8_l2_admin.py                         42     30    29%   31, 36-40, 45-61, 67-71, 76-84
tests\test_s8_p0.py                              208      3    99%   91-93
tests\test_s8_receipts_units.py                  145      1    99%   19
tests\test_s8_replay.py                           26      1    96%   15
tests\test_s8_rule_matrix.py                      47      2    96%   24, 186
tests\test_selfheal.py                           127      3    98%   20, 43, 192
tools\AttackMonthlyReport.py                     262    200    24%   30, 44-49, 70-71, 74-78, 90-93, 95-96, 116-132, 145, 150-154, 158-171, 175-187, 191-224, 228-254, 258-279, 317-363, 367-392, 396-440, 444
tools\DailyReport.py                             384    196    49%   54, 56, 62, 68, 71-72, 97-109, 119-133, 144-154, 158-165, 187, 192-195, 241-243, 279-303, 307-315, 330-349, 371-407, 464, 470-472, 479-490, 492-498, 506, 518-554, 558
tools\Push-FeishuMonthly.py                      372     51    86%   88, 97, 135, 143-151, 159-160, 183-184, 194, 198, 215, 219, 223, 232, 243, 340-341, 345-346, 348, 379, 405, 410-412, 452-453, 456-457, 463-464, 472-473, 497, 558-560, 562-563, 583, 604-608, 612
tools\compare-collectors.py                      203     83    59%   42, 157, 162, 164, 203, 208, 220, 223-224, 226, 240-256, 282, 287, 325-326, 331-332, 339-341, 343-345, 350-354, 358-359, 371-375, 388-399, 410-430, 440-451, 461-484, 488
tools\replay.py                                  118     34    71%   27, 48, 51, 59-62, 66, 73, 86, 97-99, 107, 121, 148-149, 162-167, 172-185, 189
web\console.py                                   733     37    95%   30, 91-102, 181, 252-253, 263-264, 338, 671-672, 694, 726-727, 733-734, 1263-1264, 1276, 1326-1327, 1360-1361, 1385-1386, 1400-1401, 1453
----------------------------------------------------------------------------
TOTAL                                          16987   2028    88%
Required test coverage of 85% reached. Total coverage: 88.06%
987 passed, 7 deselected, 20 subtests passed in 38.46s
```

### 2.1 硬门槛对照

| 模块 | 门槛 | 实测 | 结论 |
|---|---|---|---|
| `core/rules_win.py` | ≥ 95% | **100%** | ✅ |
| `core/receipts.py` | ≥ 95% | **100%** | ✅ |
| `collector/`（models/normalize/sysmon/__main__） | ≥ 85% | **99%**（1 行未覆盖：`normalize.py:151`） | ✅ |
| `web/console.py` | ≥ 85% | **95%**（37 行未覆盖，见 coverage.txt Missing 列） | ✅ |
| 整体（`--cov=.`） | ≥ 85% | **88%** | ✅ |

`# pragma: no cover` 仅出现在业务代码既有的平台不可达分支（如
`collector/sysmon.py` 的 `if __name__ == '__main__'` 与 pywin32 导入失败分支），
S8 **没有新增**任何 `# pragma: no cover`。

---

## 3. 与基线对比（只增不减）

| 套件 | 基线 | S8 实测 | 变化 | 结论 |
|---|---|---|---|---|
| `unittest discover`（v1 既有 643 条锁） | 643 passed / 0 skipped | **643 passed / 0 skipped** | ±0（未删/未改任何已有测试） | ✅ 不减 |
| pytest（`tests` + `service/tests` + `installer/tests`） | 838 passed / 20 subtests / 0 skipped | **987 passed / 20 subtests / 0 skipped**（L1+L3） + **7 passed**（L2） = **994 passed** | **+156** | ✅ 只增 |
| Pester | 254 passed（历史基线） | S8 未重跑（worktree `.ps1` 被 AMSI 拦截，见 §6） | — | ⚠ 如实说明 |
| 回放基准 | `events=41`，24 hits，`by_rule` 19 条 | `tests/test_s8_replay.py` 与 `docs/v2/baseline/replay.json` **逐条相等** | ±0 | ✅ 不减 |

新增 156 条测试的分布（全部为 pytest 函数风格，因此 **unittest 的 643 计数不变**）：

| 文件 | 用途 | 条数（约） |
|---|---|---|
| `tests/test_s8_rule_matrix.py` | 19 条规则正/负样本 + 矩阵结构校验 | 3 |
| `tests/test_s8_boundaries.py` | 5 组边界 + 脏数据 + 规则异常路径 | 33 |
| `tests/test_s8_p0.py` | 四个 P0 正向（副作用断言） | 9 |
| `tests/test_s8_replay.py` | L3 回放（无标记） | 3 |
| `tests/test_s8_l2_admin.py` | L2 契约集成（`requires_admin`） | 7 |
| `tests/test_s8_collector_units.py` | collector 纯单元（假 win32，不碰真实通道） | 39 |
| `tests/test_s8_console_units.py` | console 纯单元（HTTP 动态端口 0） | 41 |
| `tests/test_s8_receipts_units.py` | 回执锚点/密钥异常分支 | 18 |

> 没有删除、跳过、弱化任何 v1 已有测试；`tests/` 下已有文件**一个字未改**。

---

## 4. `skipped` 清单

**0 条。** 两条强制命令的输出均为 `0 skipped` / `no skipped` 字段。

说明：

- L1 命令中的 `7 deselected` 是 `-m "not requires_admin"` **主动排除 L2**，
  不是 skip；L2 命令中 `987 deselected` 同理。
- 既有测试内部有 `unittest.SkipTest` 分支（非 Windows / 无 PowerShell 等），
  本机是 Windows + 管理员，这些分支**没有触发**，因此 skipped = 0。
- S8 新增测试**没有**任何 `pytest.mark.skip` / `pytest.skip()` / `xfail`。

---

## 5. flaky check（全量连跑 20 次）

命令：

```powershell
& 'C:\Tools\Miniconda3\python.exe' tools\flaky-check.py --runs 20
```

原始逐轮输出见 [`flaky-check.txt`](flaky-check.txt)（工具同时写 UTF-8 日志），
结构化报告见 [`flaky-check.json`](flaky-check.json)。原文：

```text
[run 01/20] OK         34.11s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 02/20] OK         34.40s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 03/20] OK         31.78s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 04/20] OK         35.19s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 05/20] OK         32.69s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 06/20] OK         35.19s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 07/20] OK         36.80s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 08/20] OK         35.51s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 09/20] OK         34.75s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 10/20] OK         33.16s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 11/20] OK         33.16s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 12/20] OK         33.00s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 13/20] OK         34.60s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 14/20] OK         33.95s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 15/20] OK         36.96s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 16/20] OK         36.03s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 17/20] OK         35.15s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 18/20] OK         33.54s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 19/20] OK         33.44s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
[run 20/20] OK         33.43s  rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0

========================================================================
FLAKY CHECK: 20/20 一致
基准签名: rc=0 passed=994 failed=0 skipped=0 subtests=20 deselected=0 errors=0
========================================================================
JSON 报告: C:\Ops-wt\S8\docs\v2\flaky-check.json
```

> **口径**：这是「**在隔离了 S6 并发干扰的窗口内**跑满 20/20」，不是“无干扰环境
> 20/20”。协调过程与未隔离时的 7 轮失败证据见 §6.10。

---

## 6. 已知未测项 / 未达成项 / 冲突（诚实列出，无留白）

### 6.1 「未装 Python 的机器」跑 `AegisEngine.exe --version` —— 仅近似验证，**不是干净机验证**

任务书 S8.4 要求“在未装 Python 的机器上”验证宿主。本机装有 Python
（`C:\Tools\Miniconda3`），**无法真正构造未装 Python 的环境**。按任务书允许的
替代做法，在**清空 `PATH`、移除 `PYTHONHOME`/`PYTHONPATH`** 的子进程里运行：

```text
C:\ProgramData\Aegis-Immune\engine\AegisEngine.exe C:\Ops-wt\S8\service\winservice.py --version
RC = 0
STDOUT = Aegis-Immune v1.4.8 (v2/S3 service)
STDERR = (empty)
```

**明确标注**：这只是“宿主不依赖系统 PATH/Python 环境变量”的近似验证，
**不等于**在干净机（未装 Python、无 Miniconda、无本机 VC 运行库差异）上的验证。
此外 `AegisEngine.exe` 由 S3 安装器生成在 `C:\ProgramData\Aegis-Immune\engine\`，
**不在 git 仓库内**；S8 分支本身不含该二进制。

### 6.2 真机 7 / 8 / 25 事件不可达 → R7 / R17 / R19 无端到端活体验证

见 `docs/v2/findings.md` **F4**：部署用 `tools/sysmon/aegis-sysmon.xml` 中
`ImageLoad` 未启用、`CreateRemoteThread` / `ProcessTampering` 是空 `include`，
真机 Sysmon 永远不产出 7 / 8 / 25 事件。因此：

- R7 / R17 / R19 的**规则逻辑**由合成事件 + 41 条回放 fixture 覆盖（本报告 §2 的
  覆盖率与 `docs/v2/rule-matrix.md` 19 行矩阵）；
- **没有**在真机上制造这三类事件并观察到端到端告警。**不许把它写成“已通过”。**
- 造事件时避开 R16/R19（本机 `auto-respond` 的 `killRules=["R16","R19"]` 会真杀进程）。

### 6.3 任务书 `GrantedAccess` 边界与 v1 实现冲突（`0x143a` / 十进制）

任务卡 S8.2 要求 `0x143a` 命中、十进制与十六进制等价；v1 权威实现
`computer/Sysmon-Collector.ps1:457`（v2 `core/rules_win.py:287` 逐字一致）
实测：

| 取值 | 任务书预期 | 实测 v1/v2 | 证据 |
|---|---|---|---|
| `0x1410` | 命中 | **命中** | 矩阵 + 回放 `R18:1` |
| `0x143a` | 命中 | **不命中** | fixture 第 13 条不贡献命中；基线 R18 仅 1 次 |
| `0x1000` | 不命中 | 不命中 | ✅ 一致 |
| `5136`（=0x1410） | 与 `0x1410` 等价 | **不命中**（正则只认 `0x…` 字面量） | `tests/test_s8_boundaries.py` 事实记录 |

S8 **没有改业务代码**去迎合任务书（任务卡明确禁止；v2 目标是 v1 等价迁移）。
若要让 `0x143a`/十进制命中，属于**规则语义变更（v3）**，需改 PS + Python 两侧并
重设回放基线，不能混在 S8。

### 6.4 `ruff` / `mypy` 未达到 0 error（存量债务，S8 无权修）

任务卡 S8.4 要求 `ruff check .`、`mypy core collector web` 均 0 error。实测基线与
S8 结束状态一致（**S8 未新增任何业务代码**）：

```text
ruff check .                       → Found 2498 errors（ruff 0.17.6 默认规则集；基线 2351 + 新增测试/工具 147）
ruff check --select E4,E7,E9,F .   → Found 99 errors（历史基础规则集；S8 新增文件 0 条）
mypy core collector web            → Found 12 errors in 5 files
```

`ruff` 0.17.6 的默认规则集比历史版本宽得多（`UP`/`RUF`/`BLE` 等），把存量代码
全量计为错误；`mypy` 的 12 条是业务代码既有类型问题（`rules_win.py`、
`collector/sysmon.py`、`web/console.py`、`core/civ.py`、`core/receipts.py`）。
**修它们必须改业务代码，违反 S8 红线**，因此本项**未达成**，不以“新增配置/忽略
规则”掩盖。S8 新增的 8 个测试文件 + `tools/flaky-check.py` 在**历史基础规则集**
（E4/E7/E9/F）下为 **0 error**；在 ruff 0.17.6 扩大的默认规则集下另有 147 条
（主要是 `UP031 %` 格式化、`UP006/UP045` 注解风格、`RUF100` 未使用 noqa 等风格项）。
为保证 flaky 20/20 证据与提交内容逐字对应，报告定稿后未再改动测试文件。

### 6.5 断网测试未独立执行

S8 新增测试不使用外网：L1/L3 只读文件 + 合成事件，L2 只查本机 Sysmon/服务/注册表，
HTTP 测试只连 `127.0.0.1:0`。代码审查可证无外网调用，但**没有**在“物理断网/防火墙
全阻断”环境下重跑一遍（本机是生产宿主，未改网络策略）。如实记为未独立验证。

### 6.6 单用例 < 3 s / `slow` ≤ 5 条

S8 新增用例的单条耗时均 < 3 s（ReDoS 子进程约 2–3 s，是本项目里最长的 S8 用例）。
**既有**测试中有少量 > 3 s 的用例（如 `tests/test_console_http.py` 的
`/api/status` 缓存用例、`tests/test_core.py` 的 5000 条回执性能用例），按“不得修改
已有测试”的红线**未动**，也未新增 `slow` 标记掩盖。这些用例在 flaky 20 次中一致通过。

### 6.7 Pester 254 条未在 S8 重跑

本 worktree 的 `.ps1` 被执行会被本机 AMSI 以 “malicious content” 拦截
（`docs/v2/findings.md` F3；只能从 `C:\Ops` 只读执行）。S8 的职责是 Python 单元
测试总验收，未从 `C:\Ops` 重跑 Pester；254 为历史基线，**未在本阶段重新证明**。

### 6.8 L2 未进 CI / 干净机安装

- Gitee Go 无 Windows runner 且需要网页管理员权限：L2 由
  `tools/verify-elevated.ps1 -RunTests` 在本机人工执行，**未进 CI**；
- 本机已装 v1（`C:\Ops`）、Sysmon、Aegis 服务，**没有干净 Windows 实例**做
  从零装机验收（`docs/v2/findings.md` F5）。

### 6.9 性能断言与覆盖率插桩的说明（ReDoS）

`tests/test_s8_boundaries.py` 的 1 MB ReDoS 断言在**干净子进程**里用
`time.perf_counter` 测量（GC 关闭、min-of-9），因为 pytest-cov 的逐行插桩会把同一段
正则扫描放大约 1.3–2 倍，在插桩进程里断言 100 ms 会把“覆盖率开销”误判成算法退化。
子进程跑的是仓库真实实现；本机实测最慢的 R3 为 **79–88 ms**（< 100 ms），
R4 ≈ 49–52 ms，R2 ≈ 40 ms。该做法在报告中明确标注，不隐瞒。

### 6.10 flaky 20/20 的“隔离窗口”说明（**不是无干扰环境**）

S8 与 S6（packaging）、S7（soak）是**并行**验收。第一次全量 flaky 跑到第 17 轮时
出现 **7 轮失败**，失败项全部是 L2 的 `AegisEngine` 服务/注册表断言：

```text
FAILED tests/test_s8_l2_admin.py::test_required_windows_service_is_running[AegisEngine]
FAILED tests/test_s8_l2_admin.py::test_service_registry_keys_are_readable
```

根因不是测试本身 flaky，而是 S6 当时按任务卡在做“安装→验收→卸载→重装”循环：
系统日志 `Service Control Manager` 事件 **7045** 在 14:22 / 14:26 / 14:29 连续记录
服务安装，`sc query AegisEngine` 在卸载窗口内返回 **1060（服务不存在）**。
L2 断言的是真实服务状态，因此在这些窗口内失败是**正确行为**，不是误报。

**处置**：由 lead 协调 S6 暂停一切 `AegisEngine`/`AegisWatchdog` 的
stop/delete/install/start 操作，S6 先恢复到 S3 布局并拉起服务（14:31:57 确认
`AegisEngine`/`AegisWatchdog`/`Sysmon64` 均 RUNNING），随后 S8 在**隔离窗口**
（约至 14:55）内重跑全量 20 轮。

**措辞边界**：因此本报告的 flaky 结论是
「**在隔离了 S6 并发干扰的窗口内 20/20 一致**」，
**不是**「无干扰环境 20/20」。若没有这个窗口，全量套件的 L2 会因外部服务
卸载而间歇失败——这是测试环境的限制，已在 `docs/v2/flaky-check.txt` 中保留
隔离窗口内的逐轮原文；未隔离时的失败轮次与根因也如实记录在本节。

### 6.11 L2 基于 S3 开发期布局验证；S6 定稿布局下需复核

S8 的 L2 是在**当前运行的 S3 开发期布局**上验证的：

```text
AegisEngine  ImagePath = "C:\ProgramData\Aegis-Immune\engine\AegisEngine.exe" "...\service\winservice.py"
```

S6 已把服务宿主切换为 PyInstaller `--onedir` 冻结 exe
（`C:\Program Files\Aegis-Immune\resources\engine\AegisEngine.exe`，零参数）。
S8 的注册表断言只要求 `ImagePath` **存在且非空**、服务查询返回 RUNNING，
没有写死 `AegisEngine.exe + winservice.py` 的 binPath 形态；但**服务宿主形态本身
确实变了**，因此：

> **在 S6 定稿布局下，L2（尤其 `test_service_registry_keys_are_readable` 与
> `test_required_windows_service_is_running`）需要在 S6 最终安装件上复核一次。**
> S8 记录的是“S3 布局下 L2 7/7 通过”，不能推断为“S6 冻结 exe 布局也已通过”。

### 6.12 架构缺口：AegisEngine 服务无内置 HTTP 接口（S8 未兜底、也未测）

任务书 §3.2 要求 `AegisEngine` 内含“仅 127.0.0.1 + Token”的 HTTP 服务端；
S4 加固的是**独立的** `web/console.py`，而 S6 打包时未包含它。因此安装后的
看板取不到数据。这是**架构/交付缺口，不是测试问题**：

- S8 没有在测试里为它写死兜底断言，也没有把 `web/console.py` 的单测结果
  冒充成“引擎内置 HTTP 已可用”；
- S8 的 `web/console.py` 95% 覆盖率只证明**独立控制台**的实现质量；
- 安装后“看板端到端取数”**未验证**（依赖 S6/S9 决策：把 console 打包进
  engine，或把该能力标记为未交付）。

### 6.13 `tools/verify-elevated.ps1` 已扩充但未能在本 worktree 执行

S8 给 `tools/verify-elevated.ps1` 增加了：
`-RunTests` 同时跑 L1/L2、`-RunCoverage`（`--cov-fail-under=85`）、
`-RunFlaky`（20 次一致性），并把结果写回 JSON 门禁。

但本 worktree 的 `.ps1` 被执行会被本机 AMSI/Defender 拦截
（`docs/v2/findings.md` F3：按路径白名单，只允许从 `C:\Ops` 执行）。
因此该脚本**只做了代码扩充，未在本目录实际执行/语法验收**；
应在 S6 安装目录或 `C:\Ops` 环境执行一次 `verify-elevated.ps1 -RunTests` 复核。

---

## 7. S8.4 质量检查项

| 检查项 | 做法 | 结果 |
|---|---|---|
| 无顺序依赖 | `pytest --random-order` 与默认顺序各跑一次 | ✅ `--random-order`：**994 passed / 20 subtests**（42.81s）；默认顺序：flaky 20 轮均 994 passed，结果一致 |
| 无 flaky | `tools/flaky-check.py --runs 20` | ✅ **20/20 一致**（隔离 S6 干扰窗口；见 §6.10） |
| 无外网 | 代码审查（L1/L3/L2 均只连本机）；物理断网未执行 | ⚠ 见 §6.5 |
| 无端口占用 | 所有 HTTP 测试 `ThreadingHTTPServer(('127.0.0.1', 0))`，无 8808 硬编码 | ✅ |
| 无慢测试 | S8 新增单条 < 3 s；既有少量 > 3 s 未改 | ⚠ 见 §6.6 |
| 静态检查 | `ruff check .` / `mypy core collector web` | ❌ 见 §6.4（存量债务） |
| 产物冒烟 | `AegisEngine.exe --version` | ⚠ 仅近似验证，见 §6.1 |

---

## 8. 交付物与证据索引

| 文件 | 内容 |
|---|---|
| [`docs/v2/test-report.md`](test-report.md) | 本文件（六项齐全） |
| [`docs/v2/coverage.txt`](coverage.txt) | `--cov-report=term-missing` 输出原文 |
| [`docs/v2/rule-matrix.md`](rule-matrix.md) | 19 条规则 × 正/负样本矩阵 + 5 组边界 |
| [`docs/v2/p0-reverse.md`](p0-reverse.md) | 四个 P0 回滚后变红的输出原文 |
| [`docs/v2/pytest-L1.txt`](pytest-L1.txt) | L1 命令输出原文 |
| [`docs/v2/pytest-L2.txt`](pytest-L2.txt) | L2 命令输出原文 |
| `tests/test_s8_*.py`（8 个新文件） | 156 条新增测试 |
| `tools/flaky-check.py` | 20 次一致性检查工具 |
| `tools/verify-elevated.ps1` | 扩充 `-RunCoverage` / `-RunFlaky` / L1/L2 门禁 |
| `pytest.ini` | 注册 `requires_admin` / `slow` marker + testpaths（避免误收集 Linux 专用 server 测试） |
