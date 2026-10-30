# WireGuard 自建 VPN 部署与运维手册

> 项目：OEL 蜜罐 / 攻击日报系统
> 目的：让本机 SSH/SFTP 通过 WireGuard 内网直连蜜罐服务器，彻底摆脱「动态公网 IP 变化 → 安全组白名单失效」问题
> 编写日期：2026-10-17

## 1. 背景与方案选型

本机（新疆，动态公网 IP）通过公网 SSH/SFTP 访问阿里云 ECS `121.43.129.84`，22 端口用 IP 白名单。公网 IP 一变，白名单失效，日报拉取中断。

| 方案 | 结论 |
|---|---|
| Tailscale | 不可用：`login.tailscale.com` 授权是国际站点，受限网络无法完成 OAuth |
| ZeroTier | 不可用：根节点 `earth.zerotier.net` 被 DNS 投毒（实测解析失败） |
| **WireGuard（自建）** | 选用：纯自建、零第三方控制平面、无需账号注册，最适合受限网络 |

## 2. 架构

```
Windows 本机 (10.66.66.2, wg0)  ──WireGuard 隧道──▶  阿里云 ECS (10.66.66.1, wg0)
   SSH/SFTP 走 10.66.66.1（内网），不再依赖公网 121.43.129.84:22
   握手：UDP 51820（阿里云安全组 + 服务器 UFW 双放行）
```

| 项 | 值 |
|---|---|
| 服务器 WG 内网 IP | `10.66.66.1/24` |
| Windows WG 内网 IP | `10.66.66.2/24` |
| 服务器公钥 | `eYEePmcLMVnqnpwnWSTjp7mixFgabPq127DBIg5/Kk8=` |
| 客户端公钥 | `P9IdRXQqj1TKq2ihos8yYOzGNokl9pDxfq2JspJIjjY=` |
| WireGuard 端口 | UDP `51820` |

## 3. 服务器端部署（已完成）

```bash
apt-get install -y wireguard iptables
wg genkey | tee /etc/wireguard/server_private.key | wg pubkey > /etc/wireguard/server_public.key
# wg0.conf: Address=10.66.66.1/24, ListenPort=51820, PostUp/PostDown MASQUERADE, Peer=客户端公钥/10.66.66.2/32
sysctl -w net.ipv4.ip_forward=1          # 并写入 /etc/sysctl.conf 持久化
systemctl enable --now wg-quick@wg0
```

⚠️ **两个必须放行的防火墙（漏一个就握手失败）：**
- 阿里云安全组：入方向 UDP `51820`（`0.0.0.0/0`）
- 服务器 UFW：`ufw allow 51820/udp`（**本次排查的实际根因：UFW 默认 deny incoming，漏放行导致握手包被丢、ping 不通**）

## 4. Windows 客户端部署（已完成）

1. 下载官方 MSI `wireguard-amd64-1.1.1.msi`（⚠️ `download.wireguard.com` 被 DNS 投毒，需用真实 IP 绕过）：
   ```bash
   curl --resolve download.wireguard.com:443:192.248.189.215 \
        https://download.wireguard.com/windows-client/wireguard-amd64-1.1.1.msi -o wg.msi
   ```
2. 校验 SHA256（与 winget 官方哈希一致）：
   `7bfed60ad61b785c914b38b61555a975488e1d3ec472dbfb2fcdf498fca75242`
3. 安装：`msiexec /i wireguard-amd64-1.1.1.msi /qn /norestart`
4. 导入配置并注册为开机自启隧道：
   `wireguard.exe /installtunnelservice wg0.conf`（生成 `WireGuardTunnel$wg0` 服务）

## 5. sync_daily 改造（已完成）

- 目标 IP 实际在 `sync_daily.ps1` 里（**不是** `.bat`，`.bat` 只是重试循环入口）
- 改动：`$SshHost = '121.43.129.84'` → `'10.66.66.1'`
- 备份：`<repo>\honeypot\scripts\sync_daily.ps1.bak`
- `$HostKey` 无需改动（主机密钥未变；注意 WinSCP 的 `-hostkey` 是 **SHA-256 指纹**，不是裸密钥）
- SSH 端口：默认 22，无需改（`10.66.66.1` 的 sshd 就是 22）

## 6. 验证结果

- `ping 10.66.66.1`：4/4 通（57ms，0% 丢包）
- `ssh root@10.66.66.1`：成功
- 手动执行 `sync_daily.bat`：exit 0，通过 `10.66.66.1` 认证并拉取日报 docx/json

## 7. 日常运维

```powershell
# 查看隧道状态（Windows 端）
& 'C:\Program Files\WireGuard\wg.exe' show
# 查看隧道状态（服务器端）
ssh root@10.66.66.1 "wg show"
# 重启隧道服务（Windows 端）
Restart-Service 'WireGuardTunnel$wg0'
# 手动跑一次日报同步（单次尝试）
$env:P4_ATTEMPTS='1'; <repo>\honeypot\scripts\sync_daily.bat
```

| 现象 | 排查 |
|---|---|
| ping 10.66.66.1 不通 | ① `wg show` 看是否 latest handshake；② 服务器 `ufw status` 确认 51820/udp；③ 阿里云安全组确认 UDP 51820 |
| 客户端 sent 但 received 0 | UDP 被拦（UFW 或安全组漏放行） |
| 下载安装包失败 | `download.wireguard.com` 被 DNS 投毒，用 `--resolve` 指向 `192.248.189.215` |

## 8. 安全须知

- WireGuard 稳定运行几天后，可考虑关闭公网 22 端口白名单（只留 WireGuard 一个入口）
- 客户端私钥：`D:\Temp\wg0.conf`、服务器 `/root/wg-client.conf`，妥善保管
- SSH 私钥：原 PPK 在 `<local WinSCP PPK path>`；OpenSSH 格式在 `<local OpenSSH key path>`