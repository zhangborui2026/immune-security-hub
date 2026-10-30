# server_audit — 服务器端蜜罐核心逻辑审计

## 目的
服务器上的蜜罐分析/日报脚本位于 `/opt/opencanary/scripts/`，此前不在 Git 仓库中，无法审计。
本目录通过 `pull_server_scripts.ps1` 定期把服务器核心脚本与配置拉取到本地，便于纳入 Git 版本控制与安全审计。

## 使用
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\server\server_audit\pull_server_scripts.ps1
```

## 拉取内容
| 远程路径 | 本地位置 |
| :--- | :--- |
| `/opt/opencanary/scripts/*.py` | `scripts/` |
| `/opt/open-edu-lab/deploy/*.yml` | `deploy/` |
| `/opt/open-edu-lab/deploy/*.conf` | `deploy/` |

**不拉取**（敏感/运行时）：`.env`、`.env.bak`、`logs/`、`venv/`、`__pycache__/`、`pending_approval.json`、状态文件。

## 纳入 Git
1. 运行拉取脚本；
2. 把 `server_audit/`（或其中的 `scripts/`、`deploy/`）复制到 `open-edu-lab` 仓库的 `server_audit/` 目录；
3. `git add server_audit/ && git commit -m "audit: pull server-side honeypot scripts"`。

## 安全约定
- 拉取的文件是**源码/配置**，不含密钥与凭据；
- 运行时日志 `logs/` 与 `.env` 一律不拉取。
> **自动运行**：本任务由 `HoneypotAudit` 计划任务每周六 04:00 自动触发，无需手动运行。
