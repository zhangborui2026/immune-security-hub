# 服务器攻击日报 / 月报索引

## 日报

- 位置：`server/攻击日报/<YYYY-MM-DD>/<YYYY-MM-DD>.json` + `.md`
- 来源：阿里云 ECS 上 OpenCanary/蜜罐日志，每日 01:05 生成前一天日报，由 `Refresh-MonthlyReport.ps1` 通过 `server/scripts/sync_daily.ps1` 拉取入仓。
- 覆盖：2026-11-01 ~ 2026-11-20（20 天）。

## 月报

- 位置：本目录
- 文件：
  - `服务器攻击月报-YYYY-MM.pdf` / `.json`
  - `电脑攻击月报-YYYY-MM.pdf` / `.json`
- 生成：`tools/AttackMonthlyReport.py`，每天 01:15 由 `AegisMonthlyRefresh` 任务刷新；
- 同时保留在运行目录 `C:\Logs\reports\monthly\`（脚本/飞书仍读该目录）；
- 本目录是**归档副本**，方便随仓库一起交付/审查。

## 分析

- `攻击面分析-2026-11.md`：基于 11-01~11-20 日报聚合，结论与服务器加固建议。
- 关键结论：330,842 事件；SSH 2222 占 99.6%；Top 15 攻击源占 83.5%；Top20 已同步 Windows 防火墙阻断（`Aegis-ThreatIntel` 入站/出站各一条）。

## 口径

- 日报是聚合摘要，不是原始日志全量；`unique_ips` 按天累加、跨天未去重；
- 日报只记录攻击尝试，不能据此断言成功入侵；
- 月报 `missing_days` 只统计真正缺失的过去日期；当天/未来日期在 `future_days` 中，不算异常。
