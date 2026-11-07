# Windows 端到端（E2E）真机验证

> 2026-11-07 在本机（Windows 11，Sysmon 运行中）完成。
> 目标：补上 Windows 侧最后两环——**真实 Sysmon 事件 → core 规则 → 干跑动作（不执行）→ AI-CAP 回执哈希链 → 篡改检测**。
> 与 Linux 的 [`linux-e2e.md`](linux-e2e.md) 对称；Linux 侧已真机 PASS。

## 1. 链路

```
Sysmon（Microsoft-Windows-Sysmon/Operational）
   ▲ 触发：curl.exe -s --connect-timeout 1 --max-time 1 http://127.0.0.1:1/x.sh
   │        （回环 1 秒超时，不联网；同时产生 R3「下载执行」特征）
   ▼
WindowsAdapter().collect(since=触发前 2s, limit=3000)   ← wevtutil qe 只读导出
   ▼  真实事件（本次窗口 16 条，其中 2 条为触发命令）
core.rules.evaluate_all() → R3 × 2
   ▼
WindowsAdapter().act('kill_process', {'pid': …})        ← 干跑：taskkill /PID … /T /F
WindowsAdapter().act('quarantine_file', {...})          ← 干跑：Move-Item → quarantine\
   ▼  断言 dry_run=True、commands 非空、**PID 仍存活**
core.receipts.append_receipt() → receipts.jsonl（hash + prev_hash）
   ▼
verify_chain → ok=True, total=1
   ▼
篡改副本 → verify_chain → hash mismatch（负向验证）
```

## 2. 真机结果（2026-11-07 12:24 前后）

| 项 | 结果 |
| :--- | :--- |
| Sysmon 可用性 | ✅ `wevtutil:Microsoft-Windows-Sysmon/Operational` |
| 窗口内事件 | **16 条** |
| 触发命令命中 | **2 条**（`curl.exe … http://127.0.0.1:1/x.sh`） |
| 规则命中 | **R3 × 2** |
| 干跑 `kill_process` | `dry_run=True`，`commands=["taskkill /PID 20476 /T /F"]`，**PID 存活（未杀）** |
| 干跑 `quarantine_file` | `dry_run=True`，`commands=["powershell … Move-Item … → C:\Ops\quarantine\…"]` |
| 回执链 | `ok=True`，`total=1`，genesis `prev_hash=sha256:000…` |
| 篡改检测 | 改 `outcome` 后 → `hash mismatch`（✅ 检出） |
| 结论 | **PASS**（12/12 断言通过） |

证据目录：[`windows-e2e-evidence/`](windows-e2e-evidence/)（`summary.txt`、`summary.json`、`receipts.jsonl`、`receipts.tampered.jsonl`、`manifest.txt`）。

## 3. 复现

```powershell
cd C:\Ops
& "<python>" tools\e2e_windows.py            # 需 Sysmon 运行中
# 或指定输出目录：
& "<python>" tools\e2e_windows.py --out D:\temp\win-e2e
```

退出码：`0` = PASS；`1` = 有断言失败；`2` = 前置不满足（非 Windows / Sysmon 未运行）。

## 4. 边界（不要过度解读）

| 项 | 说明 |
| :--- | :--- |
| 动作层 | **只干跑**。真实 kill/quarantine 需人工确认，不在本验证范围 |
| 触发 | 回环 + 1 秒超时，不联网、不代表真实攻击样本 |
| 事件窗口 | 只取触发前后数秒，16 条事件不足以证明规则召回率 |
| 覆盖规则 | 只覆盖 R3（本触发能命中的规则）；R1/R2/R6/R16 由单测与双跑对比覆盖 |
| 回执链 | 单条回执只验证 genesis + 篡改；多条衔接由 `core/receipts` 单测覆盖（5000 条性能测试） |
