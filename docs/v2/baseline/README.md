# v2 回放基线

- `replay.json`：2026-11-27 迁移冻结基线，41 事件 / 24 命中；供历史报告和
  `docs/v2` 对比材料保留，**不要直接改动**。
- `replay-rules-2026-12-20.json`：2026-12-20 规则修复后的当前回归基线，
  41 事件 / 28 命中。差异：
  - R2 +1：`powershell -e`（`-EncodedCommand` 别名）
  - R3 +1：`Invoke-RestMethod -OutFile`
  - R4 +2：`reg.exe add …\Run`、`sc.exe create`
- 当前测试使用 `replay-rules-2026-12-20.json`；生成命令：

```powershell
python tools\replay.py --xml tests\fixtures\sysmon-evasion-cases.xml `
  --out docs\v2\baseline\replay-rules-2026-12-20.json
```

规则有意变更时，先更新测试期望和 `BYPASS_CASES`，再生成新的日期版本基线；
不要覆盖历史基线，除非明确决定重建历史口径。
