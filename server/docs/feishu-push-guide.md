# P5：离线场景下的飞书主动推送闭环

> 项目：OEL 蜜罐 / 攻击日报系统
> 阶段：P5（Push 架构）
> 编写日期：2026-10-17

## 1. 架构演进：为什么从 Windows Pull 改为 Server Push？

### 原架构（Pull，已降级为补充路径）
- Windows 本机通过 `sync_daily.bat`（计划任务）经 SFTP 拉取服务器日报。
- 痛点：**周一到周五 Windows 彻底关机离线**，计划任务不执行，日报全部漏拉、堆积。

### 现架构（Push，主路径）
- 服务器端 `daily_stats.py` 每天 01:05 生成日报后，**主动把摘要推送到飞书群**。
- 手机随时可看，**不受 Windows 开关机影响**。
- Windows 的 SFTP 拉取降级为「周末在线时的完整文件归档」，不再是日报送达的必要条件。

### 对比

| | Windows Pull | Server Push（现） |
|---|---|---|
| 依赖 | Windows 开机 + 计划任务 | 仅服务器在线 |
| 周一~周五 | 漏拉 | 照常推送 |
| 交付内容 | 完整 docx/json 文件 | 纯文本摘要（手机易读） |
| 完整文件 | 实时 | 周末 SFTP 补拉 |

## 2. 安全避坑：Webhook 不支持文件上传 → 混合方案

飞书**自定义机器人 Webhook 只支持文本/富文本/图片/卡片，不支持文件上传**。
文件上传 `im/v1/files` 需要飞书自建应用的 `tenant_access_token`（App ID + App Secret），Webhook 没有该权限。

因此采用**混合方案**：
- **每日**：`daily_stats.py` 生成 docx/json/md 后，把核心数据渲染成**纯文本摘要**，经 Webhook 推送到群（手机易读，无需下载）。
- **周末**：经 WireGuard 内网（`10.66.66.1`）SFTP 拉取完整 docx/json 归档（可选，供比赛/报案材料用）。

> 若日后需要「真·文件卡片」推送，需在飞书开放平台新建自建应用（App ID/Secret），走 `tenant_access_token` → `im/v1/files` → `im/v1/messages`，另立 P6。

## 3. 代码实现：render_push_text() 与 push_feishu()

位于服务器 `/opt/opencanary/scripts/daily_stats.py`。

- **`render_push_text(stats)`**：把统计结果渲染成移动端易读的**纯文本**（不用 Markdown 表格，因为飞书文本消息不渲染表格）。含事件总数、独立 IP、攻击源 TOP5、端口分布、事件类型 TOP5。
- **`push_feishu(text)`**：
  1. 读取 `/opt/opencanary/.env`，把 `WEBHOOK_URL` / `WEBHOOK_TYPE` / `WEBHOOK_SECRET` 注入 `os.environ`（用 `setdefault`，不覆盖已有值）。
  2. 复用 `weekly_audit._notify_text()`（飞书签名 + 文本推送，双兼容飞书/企微）。
  3. 返回布尔值（成功/失败）。
- **try/except 旁路隔离（关键）**：`main()` 里推送用 `try/except` 包裹，**推送失败只打印日志、绝不影响本地报告生成**——保证「报告必达本地」优先于「推送」，即使飞书挂了，docx/json 也已落盘。

## 4. 密钥排错：error code 19021 的教训

飞书返回 `19021 sign match fail or timestamp is not within one hour` 时，按顺序排查：

1. **先查时钟**：`timedatectl` 确认 NTP `synchronized: yes`。服务器时间偏差 >1 小时会直接触发此错误（`int(time.time())` 是 UTC epoch，与服务器时区无关）。
2. **再查密钥**：`WEBHOOK_SECRET` 是否与飞书机器人「安全设置 → 签名校验 → 签名密钥」**完全一致**。

**本次踩坑**：`.env` 里原 `WEBHOOK_SECRET`（22 字符）是错的——**把 Webhook URL 里的 token 与「签名密钥」混淆了**。二者是不同的值：
- Webhook URL 形如 `https://open.feishu.cn/open-apis/bot/v2/hook/<token>`，`<token>` 在 URL 里。
- 「签名密钥」在机器人安全设置里单独配置，用于签名校验。

修复：把正确的「签名密钥」写回 `.env` 后，重跑 `daily_stats.py --date <昨天>`，`exit=0` 且无 `[webhook] feishu error` 即成功。

> 若不想用签名校验，可在机器人安全设置里**关闭签名校验**并把 `WEBHOOK_SECRET` 置空；但保留签名更安全。

## 5. 攻击月报推送（Push-FeishuMonthly.py）

### 5.1 与日报推送的关系

- **日报**：服务器 `daily_stats.py` 每天 01:05 生成并推送「纯文本摘要」，链路见第 3 节；
- **攻击月报**：`tools/AttackMonthlyReport.py` 在 Windows 本机生成
  `attack-monthly-YYYY-MM.docx / .pdf / -server.json / -local.json`（C:\Logs\reports\monthly）；
  本工具 `tools/Push-FeishuMonthly.py` 读取两份 JSON，把**月度聚合摘要**推到同一个飞书群。
- 受 Webhook 能力限制（第 2 节），**只推文本/富文本摘要，不推文件**；docx/pdf 仍靠 SFTP/人工归档。

### 5.2 组装的摘要内容（字段 → 来源）

| 摘要项 | 数据来源 | 说明 |
| :--- | :--- | :--- |
| 月报标题 | 文件名 / `--month` | `攻击月报 · 2026-11`（post 的 title） |
| 服务器事件总数 | `-server.json` 的 `events_total` | 千分位显示（220,222 条） |
| 采集覆盖 | `days_with_data` / `days_in_month` / `missing_days` | 有数据 13/30 天这类**如实写**，并注明缺失日期区间 |
| 独立 IP（按天累加） | `unique_ips_per_day_sum` | 跨天未去重，带口径说明 |
| 攻击源 TOP5 | `top_ips` | 前 5 名，最多 5 行 |
| 端口 TOP5 | `ports` | `service/port`（如 `ssh/2222`） |
| 本机告警 | `-local.json` 的 `alerts.total` / `by_level.high` | 总数 + high/medium/low |
| 自动查杀次数 | `respond.total` / `by_result.terminated` / `contained-pending` | 如"6 次（终止 4 / 隔离待确认 2）" |
| 自身加固结论 | `hardening.verdict` / `pass` / `fail` / `time` | 如 `PASS（10/10 项通过）` |
| 月报文件路径 | 同目录 `attack-monthly-*.docx` / `.pdf`（存在才写） | 便于归档/人工取回 |
| 数据口径说明 | 固定文案 | 缺失日期未纳入统计；IP 未脱敏，外发前需脱敏 |

> 容错：server/local JSON 任一缺失、坏 JSON、字段不全都**不会崩**——摘要里如实写
> "未读取到（原因）"，不影响另一半数据与整体发送。

### 5.3 命令

```bash
# 默认 dry-run：只打印将要发送的 JSON，不联网、不需要 webhook
python tools/Push-FeishuMonthly.py                       # 自动选择报告目录里最新的月份
python tools/Push-FeishuMonthly.py --month 2026-11       # 指定月份
python tools/Push-FeishuMonthly.py --month 2026-11 --format text   # 纯文本（默认是 post 富文本）
python tools/Push-FeishuMonthly.py --month 2026-11 --dry-run > /tmp/monthly-payload.json

# 真正推送（需要先配好 webhook，见 5.4）
python tools/Push-FeishuMonthly.py --month 2026-11 --send
```

退出码：`0` 成功（dry-run 视为成功）；`1` 月报缺失/webhook 未配置/发送失败；`2` 参数错误。

### 5.4 webhook 配置读取方式（密钥不落代码/文档/日志）

读取顺序（前者优先）：

1. **环境变量（URL）**：`FEISHU_WEBHOOK_URL` / `FEISHU_WEBHOOK` /
   `HONEYPOT_FEISHU_WEBHOOK` / `WEBHOOK_URL`；
   **签名密钥**：`FEISHU_WEBHOOK_SECRET` / `HONEYPOT_FEISHU_SECRET` / `WEBHOOK_SECRET`。
2. `--config <file>` 指向的 `.env` 或 JSON。
3. 默认候选文件（存在且含 `WEBHOOK_URL` 时生效）：
   `<repo>/server/scripts/.env`、`/opt/opencanary/.env`、
   `<repo>/server/scripts/feishu.json`、`/opt/opencanary/feishu.json`。

现有服务器配置在 `/opt/opencanary/.env`（与 `daily_stats.py` / `weekly_audit.py` 共用
`WEBHOOK_URL` / `WEBHOOK_TYPE` / `WEBHOOK_SECRET`）——**本工具只会在本机读文件；
不会跨机器读取**。本机推送时用环境变量或 `--config` 指向一份本地 `.env` 即可。

`.env` 示例（**占位符，不要把真实值写进仓库**）：

```ini
WEBHOOK_URL=<FEISHU_WEBHOOK>
WEBHOOK_TYPE=feishu
WEBHOOK_SECRET=<FEISHU_SECRET>
```

JSON 示例：

```json
{ "webhook_url": "<FEISHU_WEBHOOK>", "secret": "<FEISHU_SECRET>" }
```

- `WEBHOOK_TYPE` 用于与日报链路兼容标识；本工具只实现飞书自定义机器人
  （`https://open.feishu.cn/open-apis/bot/v2/hook/<token>`），不实现企微格式。
- 日志只打印**脱敏地址**（`https://open.feishu.cn/…（token 已隐藏）`），不会打印 URL/secret。
- 配置了 `WEBHOOK_SECRET` 时，请求体会附带 `timestamp` / `sign`（见 5.6）。

### 5.5 计划任务 / cron 示例

Windows 计划任务（每月 1 日 09:05；本工具会自己选最新月份，无需动态月份参数）：

```powershell
$py = 'C:\Users\Administrator\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
$action  = New-ScheduledTaskAction -Execute $py `
  -Argument 'C:\Ops\tools\Push-FeishuMonthly.py --send' -WorkingDirectory 'C:\Ops'
$trigger = New-ScheduledTaskTrigger -Monthly -DaysOfMonth 1 -At '09:05'
Register-ScheduledTask -TaskName 'Aegis-攻击月报推送' -Action $action -Trigger $trigger `
  -Description '每月推送上一自然月攻击月报摘要到飞书' -Force
```

> 若月报要到每月 2 日才生成，把 `-DaysOfMonth 1` 改成 `2`；
> 首次建议先手动 `--dry-run` 确认 payload，再启用计划任务。

Linux cron（如果月报 JSON 同步到了服务器）：

```cron
5 9 1 * * cd /opt/aegis && python3 tools/Push-FeishuMonthly.py --send >> /var/log/aegis-monthly-push.log 2>&1
```

### 5.6 签名与失败排查

签名公式与日报链路一致（`weekly_audit._feishu_sign()`）：`timestamp + "\n" + secret`
→ HMAC-SHA256 → Base64，随请求体发送 `timestamp`/`sign`。

| 现象 | 排查 |
| :--- | :--- |
| dry-run 无输出/报"未找到月报" | 检查 `--report-dir`（默认 `C:\Logs\reports\monthly`）与 `--month` |
| `--send` 报"未配置飞书 webhook" | 按 5.4 设环境变量或 `--config`；先 `--dry-run` 验证消息内容 |
| HTTP 401/404 或飞书 `code=19001/19002` | Webhook token 失效/机器人被移出群；用 `test_webhook.py` 先测通道 |
| `code=19021 sign match fail` | 服务器时钟偏差 >1 小时，或 `WEBHOOK_SECRET` 配错（详见第 4 节） |
| 内容里出现"未读取到" | 对应 JSON 缺失/字段不全；月报生成脚本 `AttackMonthlyReport.py` 是否已跑过 |
| 返回非 0 但消息可能已送达 | 看退出码与 stderr 的 `[失败]`/`[响应]`；飞书侧以群消息为准 |

> 调试原则：**永远先用 `--dry-run`**（不联网、可 piped 到文件检查），
> 确认内容后再 `--send`；不要用真实群消息做格式调试。

### 5.7 安全注意

- 仓库里只允许出现占位符 `<FEISHU_WEBHOOK>` / `<FEISHU_SECRET>`，**不得提交真实 URL/密钥**；
- 本工具不把 payload 写日志文件、不把 webhook 打印到 stdout；stderr 的地址已脱敏；
- 月报摘要含真实攻击 IP（未脱敏），推送目标是项目内部群；对外分享前须走 `sanitize.py` 脱敏。
