# P4 蜜罐攻击日报 SFTP 拉取 — 部署说明

> 更新：2026-10-10　|　平台：Windows 10/11 x64　|　服务器：阿里云 ECS `121.43.129.84`（Ubuntu 22.04，OpenCanary 蜜罐）

> **2026-10-23 变更**：① 仓库不再分发 WinSCP 二进制（`scripts/WinSCP/` 已从仓库移除并加入 `.gitignore`），使用前请自行安装 WinSCP 6.5.x，或把 `WinSCP.com` 路径写进 `sync_daily.ps1`；② 归档连接目标改为 WireGuard 内网 `10.66.66.1`（公网 22 已关闭），`pull_reports.py` 同时启用主机密钥校验（`RejectPolicy`），首次使用前需 `ssh-keyscan` 写入 known_hosts。

## 1. 功能概述

每天 **01:30** 由 Windows 计划任务自动通过 **SFTP（WinSCP 命令行 + SSH 密钥认证）** 从服务器
`/opt/opencanary/logs/reports/` 拉取最近 7 天的攻击日报（`.docx` + `.json`），按日期归档到本地
`<local archive root>\攻击日报\YYYY-MM-DD\`。连接失败自动重试（每 5 分钟一次，最多 5 次重试）。

```
Windows 计划任务 (每日 01:30, S4U 免密)
        │
        ▼
sync_daily.bat  ── 重试循环（默认 6 次尝试，间隔 300s，可用环境变量覆盖）
        │  每次尝试调用：
        ▼
sync_daily.ps1  ── 生成当日 WinSCP 脚本（UTF-8 BOM）→ 调用 WinSCP.com
        │            解析 /xmllog 判定成功/失败 → 退出码 0 / 2
        ▼
WinSCP.com ──SFTP──▶ 121.43.129.84:22（仅密钥认证，主机密钥锁定）
```

## 2. 文件清单

| 路径 | 说明 |
|---|---|
| `<repo>\honeypot\scripts\sync_daily.bat` | 计划任务入口；重试循环（纯 ASCII） |
| `<repo>\honeypot\scripts\sync_daily.ps1` | 单次拉取逻辑（中文路径处理、结果判定） |
| `<repo>\honeypot\scripts\WinSCP\` | WinSCP 6.5.7 便携版（WinSCP.com / WinSCP.exe） |
| `<repo>\honeypot\scripts\logs\` | 运行日志 `sync_YYYYMMDD.log` + WinSCP XML 日志 |
| `<local WinSCP PPK path>` | WinSCP 专用 PuTTY 私钥（v2，无口令） |
| `D:\Temp\make_ppk.py` | PPK 生成脚本（从 `~/.ssh/id_ed25519` 转换，含 ACL 锁定） |
| `<local archive root>\攻击日报\YYYY-MM-DD\` | 日报归档目录 |
| `<repo>\honeypot\pull_reports.py` | **已废弃**（旧 paramiko 方案，被本方案取代，可删） |

## 3. 认证与安全

- **无明文密码**：SSH 密钥认证（Ed25519），服务器 `authorized_keys` 与原密钥相同，仅本地格式转成了 PuTTY PPK v2。
- **PPK 位置**：`<local WinSCP PPK path>`
  - **为什么不在 G 盘**：G 盘是 exFAT 移动硬盘，无 NTFS ACL，无法限制访问。
  - **为什么不在 `~/.ssh`**：该目录受系统保护不可写。
  - ACL 已锁定为仅 `SYSTEM:(F)` + `Administrator:(F)`，继承已禁用。
  - 若丢失/损坏，重跑 `D:\Temp\make_ppk.py` 即可再生成（需本机 `~/.ssh/id_ed25519`）。
- **主机密钥锁定**：脚本硬编码服务器指纹，防中间人：
  `ssh-ed25519 255 rgjEU1Z2Bd4TUbzlb3TwKwFO97PDS1usoyik12qOEcs=`
  （SHA256 形式：`SHA256:rgjEU1Z2Bd4TUbzlb3TwKwFO97PDS1usoyik12qOEcs=`）
- **最小权限**：SFTP 仅读取服务器 `/opt/opencanary/logs/reports/`；root 登录为既定运维方式（服务器仅密钥登录）。

## 4. 拉取窗口与重试机制

- **日期窗口**：`max(2026-10-07, 今天-7天) .. 今天`（含今天，便于手动补跑）。凌晨运行时"今天"的
  报告尚未生成属正常（服务器每日定时生成，故 01:30 实际拉到的是截至昨天的日报）。
- **成功判定**（`sync_daily.ps1`，以 WinSCP XML 日志为准，不依赖 WinSCP 退出码）：
  - 良性失败（可容忍）：远端文件不存在（`No such file` / `Can't get attributes of file`）→ 退出 0；
  - 恶性失败（需重试）：认证失败 / 主机密钥不匹配 / 网络错误等 → 退出 2；
  - XML 缺失或无法解析 → 按 2 处理（宁可重试不假成功）。
- **重试循环**（`sync_daily.bat`）：默认 6 次尝试（1 首发 + 5 重试），间隔 300 秒。
  任何非零 ps1 退出码（含意外崩溃）都触发重试。可用环境变量覆盖：

  ```bat
  set P4_ATTEMPTS=3& set P4_WAITSEC=2& <repo>\honeypot\scripts\sync_daily.bat
  ```

  延时用 `ping -n N 127.0.0.1`（`timeout` 命令在计划任务无交互环境下会立即失败）。

## 5. 日志

- `scripts\logs\sync_YYYYMMDD.log`：每次尝试的完整过程（连接、认证、下载、判定结论）。
- `scripts\logs\winscp_YYYYMMDD_HHMMSS.xml`：WinSCP 结构化日志（判定依据），可人工核查。
- 日志不自动轮转，可按需手工清理旧文件。

## 6. 手动执行 / 立即补跑

```powershell
# 立即拉取（幂等，已下载文件会覆盖更新）
& '<repo>\honeypot\scripts\sync_daily.bat'

# 或通过计划任务触发
Start-ScheduledTask -TaskName 'OEL_Honeypot_PullReports'
```

## 7. 计划任务管理

任务名：`OEL_Honeypot_PullReports`（每日 01:30，S4U 免密登录类型，错过则开机补跑 `-StartWhenAvailable`）

```powershell
Get-ScheduledTaskInfo -TaskName 'OEL_Honeypot_PullReports'   # 查看 LastRunTime / LastTaskResult（0=成功）
Start-ScheduledTask -TaskName 'OEL_Honeypot_PullReports'     # 手动触发
Disable-ScheduledTask / Enable-ScheduledTask -TaskName 'OEL_Honeypot_PullReports'
Unregister-ScheduledTask -TaskName 'OEL_Honeypot_PullReports' -Confirm:$false   # 删除
```

## 8. 故障排查

| 现象 | 排查 |
|---|---|
| 日志出现 `Authentication failed` 或 `Unable to use key file` | PPK 损坏/丢失：重跑 `D:\Temp\make_ppk.py` 重新生成并确认 ACL |
| 日志出现 `Host key fingerprint does not match` | 服务器重装/换主机密钥：在服务器执行 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` 核对新指纹，确认身份后同步修改 `sync_daily.ps1` 中 `$HostKey` |
| `Network error: Connection timed out` | 服务器宕机/安全组封 22 端口；脚本会自动重试 5 次，仍失败则次日再试 |
| `ERROR private key not found` | PPK 文件被移动/删除，按上两行处理 |
| 下载数量比预期少 | 属正常：窗口内未生成报告的日期会被跳过（良性缺失） |
| 想重看某天报告 | 服务器：`sudo -u canary /opt/opencanary/venv/bin/python /opt/opencanary/scripts/daily_stats.py --today`（或指定日期参数）后重新同步 |
| 修改过 ps1 后行为异常 | **`sync_daily.ps1` 必须保存为 UTF-8 带 BOM**（无 BOM 时 PowerShell 5.1 按 GBK 误读中文注释会导致解析错乱） |

## 9. 验收记录（2026-10-10）

- 端到端成功路径：连接 → 密钥认证 → 6/6 文件下载（10-07/08/09 各 docx+json）→ exit 0
- 计划任务触发运行：`LastTaskResult=0`
- 重试循环：3 次尝试 × 2s 间隔（环境变量覆盖）→ exit 2
- 判定逻辑单测：良性 XML→OK 6/6；主机密钥错误→RETRYABLE；空 XML→RETRYABLE
