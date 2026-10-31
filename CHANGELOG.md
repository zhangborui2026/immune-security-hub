# 变更日志（Changelog）

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [v1.2.0] - 2026-10-31

### 新增
- **游击战响应引擎** `Guerrilla-Response.ps1`：敌进我退（NtSuspendProcess 挂起 + netsh 断网）、敌驻我扰（认知欺骗诱饵）、敌疲我打（独占锁 + SHA256 + 隔离区 + 占位符）、敌退我追（内存 Dump + 威胁情报 + WinSCP 云端上传）。
- **服务级看门狗** `WatchdogSvc`（NSSM 包装），不依赖计划任务。
- **Deep-Cleaner**：安全深度清理（白名单 + 预览/执行 + 大文件扫描）。
- **RotateCanaries**（每小时轮换诱饵）+ **MonthlyDeepClean**（每月 1 号 04:00）计划任务。
- Deploy-All 自动下载 NSSM。

### 变更
- 重新设计品牌视觉（墨+铜 / 墨+青），新增 SVG 全套 + favicon。

### 修复
- 修正 FIM 告警阻塞问题（改为非阻塞蜂鸣）。

## [v1.1.0] - 2026-10-31

### 新增
- 免疫耐受清单 `immune-tolerance.json` + 公共加载模块 `Load-Immunity.ps1`；
- 白名单生命周期工具 `Add-ImmuneTolerance.ps1`（预览/新增/回滚/热生效）；
- 完整性监控 `Verify-ImmuneTolerance.ps1`（FIM）；
- 提示词注入扫描器 `Scan-PromptInjection.ps1`；
- 动态诱饵 `Rotate-Canaries.ps1` + `canaries.json`。

## [v1.0.0] - 2026-10-31

### 新增
- 双沙箱架构（computer 本地 / server 阿里云）；
- Guardian / PopupBlocker / Monitor / Cleaner / Watchdog；
- Deploy-All 一键部署；
- Git 基线。