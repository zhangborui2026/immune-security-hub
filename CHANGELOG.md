# 变更日志（Changelog）

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [v1.3.4] - 2026-11-01

### 新增
- **致谢**：README、作品介绍文档（第十四章）、演示视频片尾（v5）新增对杭州深度求索人工智能基础技术研究有限公司的特别致谢，说明 DeepSeek 模型与 DSH 智能体在架构设计、逻辑映射、脚本生成与 Git 编排中的深度参与，并明确"架构决策与最终责任由作者承担"的协作边界。

### 阶段二完成情况（补充记录）
- 规则扩充至 **15 条 / 21 项 ATT&CK 技术**（R1–R15）。
- 基线采集脚本 `Test-AegisBaseline.ps1` 完成并产出数据：Sysmon 内存 **21.5 MB**、平均 CPU **0.49%**（DoD < 3% ✅）。
- 计划任务 `AegisSysmonDetect`（每 15 分钟）与 `AegisBaselineDaily`（每日 03:20）已注册。
- 实测发现 R5（敏感目录落盘）在开发机误报率约 89%，已记录为下一步收敛目标。
## [v1.3.3] - 2026-11-01

### 变更
- **规则去奇技淫巧**：`Sysmon-Collector.ps1` 检测规则由 base64 存储 + 运行时解码，**改回明文可读正则**（15 条），便于审计与维护。
- **新增 `computer/Maintain-DefenderExclusion.ps1`**：Defender 排除项维护工具（`-Apply` / `-Revert` / `-Status`），带审计日志 `C:\Logs\DefenderExclusion.log`。
- **SECURITY.md 新增「已知例外登记 E-001」**：把 `C:\Ops` 的 AV 排除登记为受审计例外，写明风险、范围、撤销方式与复审周期。

### 修复
- 修复自测区残留的字符串拼接引用，恢复 8/8 自测通过。
## [v1.3.2] - 2026-11-01

### 新增
- **Sysmon 事件驱动采集与行为规则引擎**（`computer/Sysmon-Collector.ps1`）：从 WMI 轮询升级为事件日志订阅，实现 R1–R7 七条行为规则并映射 MITRE ATT&CK 技术编号；每条告警前先过 `immune-tolerance.json` 免疫耐受白名单以压制噪声。
  - 支持 `-SelfTest`（8 个合成事件自测，无需 Sysmon）/ `-Once`（单次回溯）/ `-Follow`（增量订阅）。
  - 输出结构化 JSONL（`C:\Logs\Sysmon-Alerts.jsonl`）。
- **Web 控制台新增「事件驱动告警（Sysmon）」面板**：表格式告警列表（等级 / 规则 / ATT&CK / 详情）+ 一键运行检测（`/api/alerts`、`sysmon_once`）。
- 新增文档 `docs/Sysmon-事件驱动采集与规则.md`；PRR 报告补充「4.3 进度更新」。
## [v1.3.1] - 2026-11-01

### 新增
- **生产环境可用性评估报告**（`Production-Readiness-Review.md` / PDF）：以企业级 EDR 能力模型为基准的自我审查，含现状定位（TRL 4–5）、技术创新度评估、13 项能力差距分析、MITRE ATT&CK 与等保/PCI DSS 合规映射、四阶段演进路线图（含 DoD 与风险登记）。
- 白皮书新增「第九章 生产可用性评估」。
- `docs/build_pdf.py`：Markdown → 品牌样式 PDF 的可复用构建脚本。
## [v1.3.0] - 2026-10-31

### 新增
- **Web 控制与调度中心**（`web/`）：纯 Python 标准库实现，零第三方依赖，本地 `127.0.0.1:8808`，离线可运行。
  - 实时资源（CPU / 内存 / C 盘 + 历史趋势）、进程全量搜索与结束、事件流聚合；
  - 计划任务启停、WatchdogSvc 服务控制、守护进程一键重启；
  - 免疫耐受加白 / 预览 / 回滚，日志关键字过滤，Markdown 巡检报告导出；
  - 可携带设计：`--ops-root` 探测防御系统根目录，未连接时降级为只读视图。
- 开源治理文件：`CONTRIBUTING.md`、`SECURITY.md`、`GOVERNANCE.md`、`CODE_OF_CONDUCT.md`、`.gitee/` Issue 与 PR 模板。

### 变更
- README 新增「控制与调度中心」「贡献与治理」章节；作品介绍文档补充项目背景、应用场景、创新点与控制台章节。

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