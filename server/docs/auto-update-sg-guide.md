# 阿里云安全组动态 IP 自动更新 — 部署与运维手册

> 项目：OEL 蜜罐 / 攻击日报系统
> 组件：`auto_update_sg.py`（本机动态公网 IP → 阿里云 ECS 安全组 22 端口白名单自动更新）
> 编写日期：2026-10-17

## 1. 背景与根因

本机通过公网 SSH/SFTP 访问阿里云 ECS 蜜罐服务器 `121.43.129.84`，安全组的 **22 端口采用 IP 白名单机制**（只放行本机公网 IP，不开放 `0.0.0.0/0`）。

家庭/校园宽带的公网 IP 会**动态变化**。一旦 IP 变化，安全组白名单里的旧 IP 失效，于是：

- `sync_daily` 日报拉取失败：`Network error: Connection to "121.43.129.84" timed out`
- SSH 无法登录，`攻击日报\` 下新日期只有空文件夹

**时间线（2026-10）：**

| 时间 | 事件 |
|---|---|
| 10.11 01:30 | 日报拉取最后一次成功 |
| 10.12 起 | 22 端口持续超时，`<local archive root>\攻击日报\` 自 10.11 起只有空文件夹 |
| 10.17 | 排查确认：服务器 80 端口正常（HTTP 200），仅 22 端口被丢弃 → 白名单 IP 与当前公网 IP 不匹配 |

## 2. 解决方案

新增 `auto_update_sg.py`，由 Windows 计划任务每 10 分钟执行一次：

1. 获取本机当前公网 IP（依次尝试 `ip.3322.net` / `ifconfig.me/ip` / `api.ipify.org`）
2. 与本地 `current_ip.txt` 对比，**未变化则直接退出**（不调用阿里云 API）
3. 若变化：查询安全组 22 端口入方向规则，**先新增「新 IP/32」、再撤销「旧 IP/32」**（避免白名单空窗），**绝不写 `0.0.0.0/0`**
4. 全程日志记录到 `logs\auto_sg.log`；获取 IP 与 API 调用失败各重试 3 次

## 3. 文件清单

| 文件 | 说明 |
|---|---|
| `<repo>\honeypot\scripts\archived\auto_update_sg.py` | 主脚本（Python 3） |
| `<repo>\honeypot\scripts\.env` | 配置（含 AccessKey，**勿外泄、勿提交**） |
| `<repo>\honeypot\scripts\.env.example` | 配置模板 |
| `<repo>\honeypot\scripts\requirements.txt` | Python 依赖 |
| `<repo>\honeypot\scripts\current_ip.txt` | 上次记录的公网 IP（脚本自动维护） |
| `<repo>\honeypot\scripts\logs\auto_sg.log` | 运行日志 |
| `<repo>\honeypot\scripts\env_backup.txt` | 环境变量清理前的备份 |

## 4. 环境配置

### Python 位置

- 实际位置：`G:\05_Development\Miniconda3\python.exe`（Python 3.13.11）
- 历史坑：曾误记/残留 `G:\05_Development\Python313`（**不存在**），以及 C 盘残留
  `<python 安装路径>`、`<conda 安装路径>`。
  这些 C 盘残留会导致 `pip` 报 `Fatal error in launcher`。已清理，用户 PATH 现置顶 `G:\05_Development\Miniconda3` 及 `Scripts`、`Library\bin`。

### 安装依赖

```bat
G:\05_Development\Miniconda3\python.exe -m pip install -r <repo>\honeypot\scripts\requirements.txt
```

### .env 配置项

| 变量 | 值 / 说明 |
|---|---|
| `ALIYUN_ACCESS_KEY_ID` | RAM AccessKey ID（最小权限：`ecs:DescribeSecurityGroupAttribute`、`ecs:AuthorizeSecurityGroup`、`ecs:RevokeSecurityGroup`） |
| `ALIYUN_ACCESS_KEY_SECRET` | AccessKey Secret |
| `ALIYUN_REGION_ID` | `cn-hangzhou` |
| `ALIYUN_SECURITY_GROUP_ID` | `sg-bp1imwohkqoc755dwk01` |
| `ALLOWED_PORT` | `22` |

## 5. 计划任务

| 项 | 值 |
|---|---|
| 任务名 | `OEL_AutoUpdateSG` |
| 触发 | 每 10 分钟 |
| 运行身份 | Administrator，**Interactive only（仅登录时运行）** |
| 权限 | 最高权限 |
| 命令 | `G:\05_Development\Miniconda3\python.exe <repo>\honeypot\scripts\archived\auto_update_sg.py` |

> 说明：刻意保持 Interactive only（不用 SYSTEM），避免 SYSTEM 视角下 G 盘映射 / 密钥读取上下文错乱。个人交互式使用场景下，登录状态每 10 分钟跑一次足够。

### 常用管理命令

```bat
:: 查看任务
schtasks /query /tn "OEL_AutoUpdateSG" /v /fo LIST

:: 手动触发一次
schtasks /run /tn "OEL_AutoUpdateSG"

:: 手动 dry-run（只查询、不改规则）
G:\05_Development\Miniconda3\python.exe <repo>\honeypot\scripts\archived\auto_update_sg.py --dry-run

:: 手动真实执行一次
G:\05_Development\Miniconda3\python.exe <repo>\honeypot\scripts\archived\auto_update_sg.py
```

## 6. 运维检查

### 确认任务在跑

```powershell
Get-Content <repo>\honeypot\scripts\logs\auto_sg.log -Tail 5 -Encoding UTF8
```

正常日志示例：

- 无变化：`公网 IP 未变化(x.x.x.x)，直接退出（不调用阿里云 API）`
- 有变化：`检测到公网 IP 变化：A -> B` → `更新完成：白名单已由 A 替换为 B/32（端口 22）`

### 确认当前 IP

```powershell
Get-Content <repo>\honeypot\scripts\current_ip.txt
```

## 7. 故障排查

| 现象 | 排查 |
|---|---|
| 日志报 `缺少必要配置` | 检查 `.env` 是否齐全，尤其 `ALIYUN_REGION_ID` 是否被误写进注释 |
| 日志报 `InvalidAccessKeyId` / 认证失败 | AccessKey 错误或已禁用，到 RAM 控制台重新生成 |
| 日志报 `InvalidSecurityGroupId.NotFound` | 地域或安全组 ID 错误，核对 `cn-hangzhou` 与 `sg-...` |
| 脚本报 `获取公网 IP 失败` | 检查本机外网，及三个 IP 服务可达性 |
| `pip` 报 `Fatal error in launcher` | PATH 又指向了 C 盘残留 Python，改用 `python -m pip` 或复查环境变量 |
| 22 端口又超时 | 先看 `current_ip.txt` 与安全组白名单是否一致，再手动 `--dry-run` |

## 8. 安全须知

- 22 端口**必须保持 IP 白名单**，绝不能改回 `0.0.0.0/0`。
- 蜜罐诱捕端口（`3306/8081/8021/2222` 等，规则描述为 "OpenCanary 蜜罐端口"）故意开放 `0.0.0.0/0` 是正常设计，与 22 端口的 SSH 管理入口要严格区分。
- AccessKey 只授予上述 3 个 ECS 安全组权限，切勿使用账号主 AccessKey。
- `.env` 与 `env_backup.txt` 含敏感信息，不要提交到公开仓库。