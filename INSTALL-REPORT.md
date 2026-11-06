# Aegis-Immune 安装验收报告

- 时间：2026-11-06T22:56:15+08:00
- 主机：PC-20220104SHNB / Microsoft Windows NT 10.0.26200.0
- 路径：C:\Ops
- 结果：1 项失败

| 检查项 | 结果 | 证据 |
| :--- | :--- | :--- |
| 守护进程 | PASS | 4 / 4 在线 |
| 计划任务 | PASS | 5 个：Aegis360Sentinel, AegisBaselineDaily, AegisSysmonDetect, AegisSysmonIntegrity, AegisWallpaperGuard |
| Sysmon 服务 | PASS | Running |
| 规则自测 | PASS | 16 通过 / 0 失败 |
| 检测 / Pester | SKIP | -SkipTests |
| SBOM 完整性 | FAIL | 一致      : 167 / 被篡改    : 1 / 缺失      : 0 / [篡改] docs/使用指南.md |
| 控制台 | PASS | 未运行，可用 web\启动控制台.bat 启动 |