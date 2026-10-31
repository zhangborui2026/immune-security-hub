# 安全策略（Security Policy）

## 支持的版本

| 版本 | 支持状态 |
| :--- | :--- |
| v1.2.x | ✅ 活跃维护 |
| < v1.2 | ❌ 不再维护 |

## 报告漏洞

**请勿通过公开 Issue 报告安全漏洞。** 请发送邮件至 `m13899938033@163.com`，并包含：

- 影响组件（Guardian / PopupBlocker / Monitor / Cleaner / Watchdog / gdrive-immunity / 服务端）；
- 复现步骤与 PoC；
- 影响范围（本地提权 / 绕过白名单 / 持久化 / 证据破坏）。

我们会在 **72 小时内**确认，并在修复后致谢。

## 设计层面的已知边界（视为特性而非漏洞）

- 白名单基于路径 + 命令行，**不依赖进程名**；
- 默认 `RansomAutoKill=false`（仅告警，不自动查杀）；
- 免疫耐受清单以 Git 为唯一审计源，手改 JSON 会被 FIM 自动还原。

## 安全基线

- 不提交任何密钥、令牌、`.env`、日志；
- `.gitignore` 已排除 `*.key` / `*.pem` / `*.ppk` / `tools/`（NSSM 等本地二进制）；
- 服务端（server/）与本地（computer/）为**物理隔离**的两套沙箱。