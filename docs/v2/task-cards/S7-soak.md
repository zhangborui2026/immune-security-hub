# 任务卡 S7 · 双跑长稳（v1 PS vs v2 Python）

## 你的唯一产出

`docs/v2/soak-report.md`：v1 与 v2 在同一台机器、同一份 Sysmon 事件流上并行 **24 小时** 的对齐报告。

---

## 环境事实（不用调研）

| 项 | 值 |
|---|---|
| 工作副本 | `C:\Ops-wt\S7`（分支 `v2-S7-soak`） |
| 分支基线 | 从 S2 + S3 合入后的最新 `v2` 派生 |
| Python | `C:\Tools\Miniconda3\python.exe` — **禁止裸调 `python`** |
| PowerShell | `powershell.exe`（5.1） |
| v1 实现 | `computer/Sysmon-Collector.ps1`（**禁止修改**，它是对比基准） |
| v2 实现 | `core/rules_win.py` + `collector/` |
| 权限 | 已是 Administrator |
| Sysmon | `Sysmon64` Running |

## 允许修改

`docs/v2/soak-report.md`、`tools/soak-v2.py`（新建）、`tools/Compare-Collectors.ps1`（若需，新建）

## 禁止修改

任何 `.ps1` 原有文件、`core/`、`collector/`、`web/`、`service/`、`docs/v2/baseline/`。

## 任务

1. 用 `tools/Compare-Adapters.ps1` 的思路（同一批事件喂两套实现，比输出），改成 **v1 PS vs v2 Python** 的双跑对齐。
2. 在同一台机器上并行运行 **24 小时**，输入同一份 Sysmon 事件流。
3. 用**后台任务**跑，不要用单次阻塞调用等 24 小时；定时检查进度。
4. 记录工作集内存曲线（每 10 分钟采一次 `WorkingSet64`）。

## 验收

- 24 小时告警条数差异 **≤ 1%**（边界时差需**逐条说明**）。
- 无内存泄漏（工作集 24h 增长 **< 10%**）。
- 产出 `docs/v2/soak-report.md`，含：
  - 开始/结束时间、运行时长
  - v1 告警数 / v2 告警数 / 差异数与差异率
  - 差异逐条清单（规则、时间、Image、CommandLine、为何差异）
  - 内存曲线表（起始/每 10 分钟/结束/增长率）
  - 异常与中断记录（有就写，没有写「无」）

## ⚠️ 时间成本（如实报账）

24 小时是墙钟时间。若 lead 要求缩短（例如先跑 1 小时冒烟确认链路通、再排 24 小时全量），
**按 lead 的指示分段执行并如实标注实际时长**，不许把短跑写成 24 小时。

## ⚠️ 本机实测约束（必须遵守，否则 v1 侧根本跑不起来）

**从 worktree（如 `C:\Ops-wt\S7`）执行 `computer\Sysmon-Collector.ps1` 会被杀软 AMSI 拦截：**

```
This script contains malicious content and has been blocked by your antivirus software.
    + FullyQualifiedErrorId : ScriptContainedMaliciousContent
```

原因：杀软按**路径**白名单，只有 `C:\Ops` 在白名单里；`C:\Ops-wt\*` 不在。
**同一脚本从 `C:\Ops` 执行则正常（实测 EXIT=0）。**

**处置**：
- v1 侧一律以 `C:\Ops` 为工作目录执行（**只读运行，禁止修改 `C:\Ops` 下任何文件**）。
- v2 侧从你的 worktree 执行 Python。
- **不要**为了跑通而把 `C:\Ops-wt` 加进免疫耐受白名单——那是改产品数据，属于越界。

## 卡住时

输出 `BLOCKED` + 阻塞点 + 3 个备选方案。
**不许**为了让差异变小而修改任一实现的判定条件。
