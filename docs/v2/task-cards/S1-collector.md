# 任务卡 S1 · 采集层迁移（Sysmon → Python）

## 你的唯一产出

`collector/` 包：能在 Windows 上以**服务身份（Session 0）**读取 `Microsoft-Windows-Sysmon/Operational` 的
Python 模块，实时订阅 + 增量读取两种模式，规范化输出与 PowerShell 版**逐字段一致**。

---

## 环境事实（不用调研，直接用）

| 项 | 值 |
|---|---|
| 仓库 | `C:\Ops`（git 仓库，HEAD `af95335`） |
| Python | `C:\Tools\Miniconda3\python.exe`（3.13.11）— **禁止裸调 `python`**，PATH 上是 Store 空壳 |
| git | `C:\Tools\Git\cmd\git.exe` |
| PowerShell | `powershell.exe`（5.1，**没有 pwsh 7**） |
| 权限 | 已是 Administrator，无需提权申请 |
| Sysmon | `Sysmon64` 服务 Running，通道可读 |
| 已有依赖 | `pywin32` **未安装** → `& 'C:\Tools\Miniconda3\python.exe' -m pip install pywin32` |

## 必须读的源码（细节以源码为准，不要凭记忆）

- `C:\Ops\computer\Sysmon-Collector.ps1`
  - `function ConvertFrom-SysmonEventData`（**第 536 行起**）← 你要逐字段对标的函数，输出字段名/类型/时间格式全看它
  - `function Invoke-RuleEngine`（第 483 行起）← 下游消费者，看它读哪些字段
  - 事件订阅与时间窗处理（`Invoke-Once` / `Invoke-Follow`）
- `C:\Ops\tools\Compare-Adapters.ps1` 和 `C:\Ops\tools\compare_adapters.py` ← 双跑对比的既有思路，复用其口径

## 允许修改（只有这三个）

- `collector/`（新建包：`__init__.py`、`sysmon.py`、`normalize.py`、`models.py`）
- `tools/compare-collectors.py`（新建）
- `tests/test_collector_contract.py`（新建）

## 禁止修改

任何 `.ps1`、`core/rules.py`、`web/console.py`、`tests/` 下已有文件。

## 任务

1. `win32evtlog.EvtSubscribe` 实现实时订阅；按 `EventRecordID` 做增量读取（断点续读，落位点文件）。
2. 规范化输出与 `ConvertFrom-SysmonEventData` 等价：**字段名、类型、时间格式全部对齐**。
3. 必须能读全 8 类事件：**`1, 3, 7, 8, 10, 11, 13, 25`**。少一类即不通过。
   - 注意：`ImageLoad`(7) 在 PS 版需 `-IncludeImageLoad` 才采，你的实现要能开关。
   - 注意：`-Once` 历史上漏订 `8/10/25` 导致 R17–R19 永久不可达（PR #2 已修），**不要重犯**。
4. Session 0（服务上下文）下也能读到通道——用 `AegisEngine` 服务或计划任务提权 shell 验证。

## 验收（必须贴命令 + 输出原文）

```powershell
& 'C:\Tools\Miniconda3\python.exe' -m pytest tests/test_collector_contract.py -q
& 'C:\Tools\Miniconda3\python.exe' tools/compare-collectors.py --duration 60
```

## 完成定义（全满足）

1. 同一时段同一机器，Python 与 PS 读到的事件：**数量一致、EventID 分布一致、关键字段逐条一致，差异 = 0**。
2. 8 类事件全部读到。
3. `tools/compare-collectors.py` 能输出差异报告：缺哪些事件、哪个字段不一致（逐条，不是汇总）。
4. 规范化字段集合与类型有契约测试（这是 S2 的输入契约，S2 会照此实现）。

## 卡住时

输出 `BLOCKED` + 阻塞点 + 3 个备选方案，等 lead 决定。
**不要**自己改检测语义、不要放宽字段对齐标准来「凑一致」。
