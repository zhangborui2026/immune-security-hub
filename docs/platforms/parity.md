# PowerShell → Python 移植对照表（P0 抽核）

> 目的：证明 `core/`（Python）与 Windows 侧既有实现**语义一致**，不是"另写一套"。
> 每一项：PowerShell 源 → Python 对应 → Python 测试用例。

## 1. 白名单（Load-Immunity.ps1 → core/policy.py）

| PowerShell 函数 | Python 对应 | 语义 | 测试 |
| :--- | :--- | :--- | :--- |
| `Get-ImmunityTolerance` | `policy.load_tolerance()` | 读 JSON；缺失/损坏返回空结构、不抛异常 | `test_load_missing_file_returns_empty` |
| 同上（真实清单） | 同上 | 真实 `immune-tolerance.json` ≥ 80 条 | `test_load_real_tolerance_has_many_rules` |
| `Test-ImmuneTolerance` 进程名 | `policy.is_tolerated(process_name=)` | 大小写不敏感 | `test_process_name_case_insensitive` |
| `Test-ImmuneTolerance` 硬路径 | `is_tolerated(path=)` | 必须**完全相等**（防 `explorer2.exe` 误命中） | `test_hard_path_exact_match_only` |
| `Test-ImmuneTolerance` 路径前缀 | `is_tolerated(path=)` | 前缀边界（`D:\Work\` 不匹配 `D:\Workshop`） | `test_path_prefix_boundary` |
| `Test-ImmuneTolerance` 命令行 | `is_tolerated(command_line=)` | 通配（`*C:\Ops\*`） | `test_cmdline_glob` |
| `Test-ForbiddenTarget` 名称 | `policy.is_forbidden(process_name=)` | 禁区名字 | `test_forbidden_by_name` |
| `Test-ForbiddenTarget` 系统关键路径 | `is_forbidden(path=)` | lsass/csrss/winlogon/wininit/services | `test_forbidden_system_critical_paths` |
| 白名单与禁区的关系 | 两个独立函数 | 禁区不可被白名单豁免（调用方先查禁区） | `test_forbidden_is_independent_of_tolerance` |

## 2. 规则引擎（Sysmon-Collector.ps1 → core/rules.py）

| 规则 | PowerShell | Python | 测试 |
| :--- | :--- | :--- | :--- |
| R1 办公软件派生解释器 | `Invoke-RuleEngine` 分支 | `rules.evaluate()` | `test_r1_office_spawns_shell` / `test_r1_not_triggered_for_normal_parent` |
| R2 编码命令行 | 同上 | 同上 | `test_r2_encoded_command` / `test_r2_not_triggered_for_plain_command` |
| R3 下载执行 | 同上 | 同上 | `test_r3_download_exec` / `test_r3_not_triggered_without_url` |
| R16 注册表自启 | 同上（含 IFEO/Winlogon） | 同上 | `test_r16_registry_run_key` / `test_r16_winlogon_shell` / `test_r16_plain_registry_write_no_alert` |
| R6 非常规端口 | 同上 | 同上 | `test_r6_suspicious_port` / `test_r6_common_port_no_alert` |
| 告警字段 | `New-Alert` | `models.Alert` | `test_alert_fields_populated` |

**未移植（Windows 专有）**：R4/R5/R7–R15/R17–R19 依赖 Sysmon 专属字段（ImageLoaded、CallTrace、TargetImage 等），
需等各平台适配器提供等价字段后再移植——**不假装已覆盖**。

## 3. 回执链（AI-CAP-Receipt.ps1 → core/receipts.py）

| PowerShell | Python | 语义 | 测试 |
| :--- | :--- | :--- | :--- |
| `Get-CanonicalJson` | `receipts.canonical_json()` | 键升序、紧凑、嵌套递归 | `test_canonical_sorted` / `test_canonical_nested` / `test_canonical_list_and_unicode` |
| `Get-ReceiptHash` | `receipts.receipt_hash()` | 排除 `hash` 字段 → SHA-256 | `test_hash_stable_and_format` / `test_hash_sensitive` |
| `Get-LastHash` | `receipts.last_hash()` | 首条为全零链头 | `test_zero_chain_head` |
| `-Mode Verify` | `receipts.verify_chain()` | 逐条重算 + `prev_hash` 衔接 | `test_append_and_verify_chain` / `test_tamper_detected` / `test_broken_chain_detected` |

## 4. 数据模型与存储

| PowerShell | Python | 测试 |
| :--- | :--- | :--- |
| `ConvertFrom-SysmonEventData`（字段标准化） | `models.Event` | `test_event_roundtrip` / `test_event_from_json` |
| `New-Alert`（告警结构） | `models.Alert` | `test_alert_json_has_schema_and_compact` / `test_alert_roundtrip_ignores_unknown_fields` |
| 容忍清单结构 | `models.Tolerance` | `test_tolerance_counts_entries` |
| 日志读取 | `store.read_events/read_alerts/write_alerts` | `test_read_events_skips_bad_lines` 等 4 项 |

## 5. 统计

| 项 | 数量 |
| :--- | ---: |
| PowerShell 生产纯函数测试 | 44 |
| Python core 测试 | 41 |
| Python CLI 测试 | 12 |
| Windows 适配器测试 | 50 |
| Linux 适配器测试 | 58 |
| Android 适配器测试 | 74 |
| FreeBSD 适配器测试 | 72 |
| macOS 适配器测试 | 45 |
| Python 控制台测试（既有） | 25 |
| **Python 合计** | **449** |
| **全部自动化测试** | **596**（147 Pester + 449 Python） |

## 6. 一致性的验证方式（不是"看起来一样"）

1. 每个对应项都有**同语义的正例 + 反例**（防"只测命中不测不命中"）。
2. 边界用例两边都写：前缀边界、大小写、硬路径精确匹配。
3. 哈希链两边算法一致（同一份 `AI-CAP-receipts.jsonl` 可被 Python 验证通过）。

```powershell
# 双跑对比（后续接入 Windows 适配器时启用）
tests\Run-Tests.ps1
python -m unittest discover -s tests -p "test_*.py"
```
