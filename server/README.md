> **本目录仅存放云端情报同步与审计工具，本地实时行为拦截（EDR）已完全独立至 `C:\Ops\computer\`，两者物理隔离，互不影响。**
>
> **服务器防御系统与电脑防御系统作为两套完全独立的体系，两个沙箱，各干各的；防御系统尽量不要东一个西一个。**

# P4 蜜罐 / 攻击日报系统

## 安全架构

> **本项目采用 WireGuard 自建内网穿透，彻底隔离公网 SSH 风险。**

SSH / SFTP 全部经由 WireGuard 内网（`10.66.66.1`）访问，公网 22 端口已从阿里云安全组移除，服务器在公网上仅暴露蜜罐诱捕端口与 WireGuard 的 UDP `51820` 握手端口。

> **状态（2026-10-30 已闭环）**：服务器侧 WG 路由已于 2026-10-30 恢复；Windows 端已通过 **14/14 文件拉取测试**（10-23~10-29 日报全部下载成功），计划任务 `HoneypotSync` 运行结果 `0`。此前自 2026-10-19 起的归档超时问题**已闭环**。蜜罐分析与日报脚本位于服务器 `/opt/opencanary/scripts/`，现已通过 `server_audit/pull_server_scripts.ps1` 定期拉取到本地 `server_audit/` 纳管，可纳入 Git 审计（详见「服务器端代码审计」）。

## 目录结构

- `攻击日报/`、`待审批/` — **本地**归档目录（由 `pull_reports.py` 写在本机，不入库）
- `scripts/` — 拉取与运维脚本（sync_daily 系列、WireGuard 相关）
- `docs/` — 运维手册

## 运维手册

- [WireGuard 部署与运维手册](docs/wireguard-guide.md)
- [阿里云安全组动态 IP 自动更新手册（已停用归档）](docs/auto-update-sg-guide.md)
- [飞书主动推送闭环（P5）](docs/feishu-push-guide.md)

---

## 从零配置（新系统 / 重装后恢复）

> 本机蜜罐运行时集中在 `C:\Ops\server\`（脚本 / 配置 / WinSCP / 日报 / 日志全在一起）。
> **G 盘是便携急救盘，已刻意清除所有 .env、SSH 私钥、攻击日志**——重装后不要从 G 盘找它们。

### 1) 恢复 `.env`（阿里云 AccessKey）
- 复制模板：`C:\Ops\server\scripts\.env.example` → `scripts\.env`
- 填入真实值（从密码管理器/安全处获取）：
  - `ALIYUN_ACCESS_KEY_ID` / `ALIYUN_ACCESS_KEY_SECRET`
  - `ALIYUN_REGION_ID` / `ALIYUN_SECURITY_GROUP_ID` / `ALLOWED_PORT`
- 说明：`.env` 仅 `auto_update_sg` 用；WinSCP 日报同步**不依赖**它。

### 2) 恢复 SSH 私钥（固定路径）
- 路径：`C:\Users\Administrator\.local\share\oel-honeypot\keys\id_ed25519_winscp.ppk`
- 来源：从你的密码管理器/离线备份恢复（**严禁放 G 盘**）。
- 无备份时：在服务器生成新密钥对 → 公钥追加到 `/root/.ssh/authorized_keys` → 用 PuTTYgen 转 `.ppk`。
- 主机指纹（脚本内置）：`ssh-ed25519 255 rgjEU1Z2Bd4TUbzlb3TwKwFO97PDS1usoyik12qOEcs=`

### 3) 恢复 WinSCP
- 已内置：`C:\Ops\server\scripts\WinSCP\`（WinSCP 6.7 便携版）。
- 丢失时：从 winscp.net 下载便携包，解压到该目录，确保 `WinSCP.com` 存在。

### 4) 恢复计划任务
```powershell
schtasks /Create /TN "HoneypotSync" /TR "C:\Ops\server\scripts\sync_daily.bat" /SC DAILY /ST 03:00 /RU SYSTEM /RL HIGHEST /F
```

### 5) 验证
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\server\scripts\sync_daily.ps1
schtasks /Query /TN "HoneypotSync" /V /FO LIST
```
预期：日志出现 `attempt OK: connected`，任务 `Last Result: 0`。

### 6) 路径速查
| 项目 | 固定路径 |
| :--- | :--- |
| 运行时 | `C:\Ops\server\` |
| 同步脚本 | `C:\Ops\server\scripts\sync_daily.ps1` / `.bat` |
| .env | `C:\Ops\server\scripts\.env`（模板 `.env.example`） |
| SSH 私钥 | `C:\Users\Administrator\.local\share\oel-honeypot\keys\id_ed25519_winscp.ppk` |
| WinSCP | `C:\Ops\server\scripts\WinSCP\WinSCP.com` |
| 日报归档 | `C:\Ops\server\攻击日报\` |
| 日志 | `C:\Ops\server\scripts\logs\sync_*.log` |
| 计划任务 | `HoneypotSync`（每日 03:00，SYSTEM 运行） |

### 7) 安全约定
- 所有运行/敏感数据只在 C 盘（本机）；**G 盘不保留任何 .env、私钥、攻击日志**。
- `.gitignore` 已包含 `*.env`、`logs/`、`*.ppk`、`*.pem`、`*.key` 等规则，防止误提交。

## 2026-12-07 服务器变更（摘要）

- **OpenEduLab 下线封存**：服务停止、开机自启禁用、Nginx 站点摘除；80 端口改为 `ip-blackhole`（所有 Host → 444）。
- **4 个共存应用撤出**：`3stool` / `siwu` / `datavoyager` / `stock-assistant` 已停止、禁用、删除目录（均有完整归档）。
- **新增蜜罐诱饵**：`decoy-web`（8090，假 Gitee 镜像 + 已吊销令牌/失效 key），命中经 opencanary webhook 告警；安全组已放行。
- **命令历史清理**：`/root/.bash_history` 与 `.python_history` 中的密钥行已清除（原件归档，600）。

完整记录（含归档 SHA256、恢复步骤、待办）：
`G:\05_Development\open-edu-lab-private-docs\SERVER-STATE-2026-12-07.md`
