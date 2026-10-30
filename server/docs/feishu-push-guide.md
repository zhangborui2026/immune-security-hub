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