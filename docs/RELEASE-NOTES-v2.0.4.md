# Aegis-Immune v2.0.4 发布说明

日期：2026-12-20  
基线：v2.0.3 服务化安装版  
范围：检测规则修复、真实遥测回归、原地升级验证

## 主要变更

- 修复 5 个已确认漏报：
  - R2：`powershell -e` / `-ec` 编码别名；
  - R3：`Invoke-RestMethod -OutFile`；
  - R4：`reg.exe add …\Run`（并覆盖同类 `sc.exe create`）；
  - R5：盘根 `X:\Temp` 可执行文件落盘；
  - R13：带引号的 `winrs.exe` / `wmic.exe`。
- 收敛 3 类真实背景误报：
  - R3：合法 API `curl` 查询（`NUL` 输出/HEAD）不再命中；
  - R19：System32 与已知沙箱运行时的 `Image is replaced` 降噪；
  - R2：`-Command` 负载内的 `-WindowStyle Hidden` 文本不再视为顶层隐藏参数。
- 新增真实本机遥测评估集（813 条）与最终 267 条留出验证；全量 Python 测试 1380 项通过。
- v2 规则引擎与桌面端重新打包；v1 PowerShell 旧规则源未同步。

## 验证

- 构建：`C:\Ops\dist\Aegis-Immune-Setup-2.0.4.exe`（117.1 MiB）；桌面端/引擎版本均为 2.0.4。
- Python 回归：**1380 passed, 20 subtests passed**；Ruff（CI 范围）与 mypy 通过。
- Node 单元：**25/25**；API 安全：**69/69**；`--check-release` 与 `--selftest` 通过。
- 升级：在运行中的 2.0.3 上静默安装 2.0.4，安装器退出码 0；`AegisEngine`/`AegisConsole`/`Sysmon64` 均为 Running；安装目录版本 2.0.4，卸载登记版本 2.0.4。
- 数据保留：`engine-config.json` SHA-256 前后一致；`alerts.jsonl` 从 12533 行/7,264,537 字节增长到 12535 行/7,265,414 字节，原告警保留。
- 新规则实机验证：升级后向 `D:\Temp` 写入无害 `.exe` 探针，生成 R5 告警（record 5484100）；旧 2.0.3 会因 Temp 排除漏报。探针文件已删除。
- 签名门禁：3/3 **NotSigned**，`RESULT: FAIL`（无受信任证书；未购买、未自签）。

## 签名状态

本轮没有受信任的代码签名证书，**不购买/不申请付费证书，也不使用自签名证书冒充生产签名**。因此 2.0.4 构建保持未签名，`--require-signing` 仍会阻断发布；本版本只能作为内部验证构建，不能作为受信任生产发布。

## 升级与回滚

- 升级入口：`Aegis-Immune-Setup-2.0.4.exe`（管理员）。
- 升级前备份：`C:\ProgramData\Aegis-Immune` 的配置/告警与当前 2.0.3 安装目录。
- 回滚入口：保留的 `C:\Ops\dist\Aegis-Immune-Setup-2.0.3.exe`；先停止服务再重装旧版本，恢复 `C:\ProgramData\Aegis-Immune` 备份。
