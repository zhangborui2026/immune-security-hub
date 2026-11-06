# Windows 双跑对比（PowerShell 规则引擎 vs Python core）

- 时间：2026-11-07T00:32:37+08:00
- 主机：PC-20220104SHNB / Microsoft Windows NT 10.0.26200.0
- 事件来源：`Microsoft-Windows-Sysmon/Operational`（wevtutil 导出 3000 条）
- 口径：两侧都不做免疫耐受压制、不做速率抑制；只比可移植规则 R1/R2/R3/R6/R16
- PS 侧：`Sysmon-Collector.ps1 -ReplayXml`（真实规则表，只读回放）
- PY 侧：`tools/compare_adapters.py`（adapters.windows.sysmon → core.rules）
- 结论：**完全一致（差异 0）**

| 规则 | PowerShell | Python core | 差异 |
| :--- | ---: | ---: | ---: |
| R1 | 0 | 0 | 0 |
| R2 | 6 | 6 | 0 |
| R3 | 2 | 2 | 0 |
| R6 | 0 | 0 | 0 |
| R16 | 2 | 2 | 0 |

| 合计 | 10 | 10 | 0 |

PS 侧全部规则命中（含 Windows 专属规则，仅供参照）：

```
R2=6 R17=11 R3=2 R16=2
```

事件类型分布（Python 侧）：

```json
{"file_create":1586,"network_connect":988,"other":197,"process_access":27,"process_create":199,"registry_write":3}
```

> 复现：`powershell -ExecutionPolicy Bypass -File tools\Compare-Adapters.ps1`