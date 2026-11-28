# P1-B：AI-CAP 链头 OSS 对象锁外部锚定（配置清单）

> 目标：在 P1-A（本地 Windows 锚点）之外，增加一个**独立、不可变**的云端锚点。
> 只上传链头摘要，不上传明文日志；OSS 对象锁（WORM）保证保留期内不可删改。
> 本文是配置与验收清单；未配置 OSS 前不要声称 B 已完成。

## 1. 威胁模型

| 攻击者能力 | P1-A 本地锚 | P1-B OSS 对象锁 |
| :--- | :--- | :--- |
| 修改服务器日志/链文件 | 本地 anchor 比对发现 | 无法修改已锁对象 |
| 整链重算 | 本地 anchor 的旧链头对不上 | OSS 旧对象仍在，可对照 |
| 获取 Windows 主机写权限 | 可改本地 anchor（A 的短板） | OSS 对象仍不可改（B 的价值） |
| 获取阿里云主账号 | 不影响 A | **可能改 RAM/桶策略**；因此建议独立账号/独立 RAM |
| 断网 | 本地继续记录，恢复后补 | 恢复后补传，缺口标记 |

## 2. OSS Bucket

- 地域：与 ECS 同地域或就近（降低延迟）；
- **创建 Bucket 时开启「对象锁定 / Object Lock」**（合规保留模式，创建后不能关闭）；
- 建议保留期：**90 天**（可按需 30/180 天）；
- 版本控制：按 OSS 对象锁要求开启（控制台会提示）；
- 目录前缀：`aegis/anchor/`；
- 生命周期：**不要**配置删除/转低频规则覆盖 `aegis/anchor/`（会与 WORM 冲突）。

## 3. RAM 用户（最小权限）

创建独立 RAM 用户 `aegis-anchor-writer`，**只授权**：

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["oss:PutObject"],
      "Resource": ["acs:oss:*:*:<bucket>/aegis/anchor/*"]
    }
  ]
}
```

- 不授予 `oss:DeleteObject`、`oss:PutBucketPolicy`、`ram:*`；
- 生成 AccessKey，**不要写进仓库/聊天**；
- 更好的隔离：使用**独立阿里云账号**的 Bucket + RAM 用户（防主账号被攻破后改策略）。

## 4. 本机凭据保存

Windows 上用 **凭据管理器/DPAPI** 或受 ACL 保护的环境变量，变量名建议：

```
AEGIS_OSS_ENDPOINT=oss-cn-hangzhou.aliyuncs.com
AEGIS_OSS_BUCKET=<bucket>
AEGIS_OSS_ACCESS_KEY_ID=<AK>
AEGIS_OSS_ACCESS_KEY_SECRET=<SK>
```

- 脚本只读取环境变量，不落盘明文；
- AccessKey 建议 90 天轮换；
- 不要把 AK/SK 放进 Git、日志、Issue。

## 5. 上传内容

对象键：`aegis/anchor/YYYY/MM/DD/<seq>.json`

```json
{
  "schema": 1,
  "source": "ai-cap",
  "seq": 986706,
  "ts_source": "2026-11-28T15:56:27+00:00",
  "chain_head": "7825ebe5…",
  "anchor_ts": "2026-11-29T00:30:00+08:00",
  "prev_anchor_hmac": "…",
  "host": "PC-20220104SHNB",
  "local_hmac": "…"
}
```

OSS 请求头：

```
x-oss-object-lock-mode: COMPLIANCE
x-oss-object-lock-retain-until-date: <UTC ISO8601，90 天后>
```

> 用 OSS Python SDK `oss2` 的 `put_object(..., headers=...)`，或支持对象锁参数的 ossutil；以控制台/SDK 实际文档为准。

## 6. 失败与降级

- 上传失败：写 `C:\Logs\anchors\oss-sync.log` 的 `ANCHOR_OSS_FAIL`，**不删除/不改 P1-A 本地 anchor**；
- 下一小时重试；补传用同一 `<seq>.json`（幂等）；
- 断网期间本地 A 继续记录；恢复后按 seq 补传；
- 不允许静默跳过；必须有失败可观测。

## 7. 验收

- [ ] OSS 控制台能看到 `aegis/anchor/.../<seq>.json` 且对象锁保留期生效；
- [ ] 尝试删除/覆盖已锁对象 → 被 OSS 拒绝；
- [ ] 模拟服务器整链重算：OSS 旧 anchor 仍存在，P1-A 本地比对报警；
- [ ] 断网 1 小时后恢复，补传成功且无重复对象；
- [ ] 上传失败时本地 A 不受影响；日志有 `ANCHOR_OSS_FAIL`；
- [ ] 成本记录：对象数/存储/请求费用（预期每月 < ¥1–5）。

## 8. 成本估算

- 每小时 1 个对象：24 × 30 = 720 个/月；
- 单对象 < 1 KB，存储 < 1 MB；
- PUT 请求 720 次/月，请求费可忽略；
- 主要成本是 **对象锁保留期的存储**（90 天 2160 个对象，仍 < 3 MB）。

## 9. 实施顺序

1. 建 Bucket（对象锁 90 天）→ 2. 建 RAM 用户/策略 → 3. 本机配置凭据 → 4. 写 `Sync-AiCapAnchorOSS.ps1` → 5. 上传/回读校验 → 6. 验收/记录费用。

> 需要你提供/确认：Bucket 名称、地域、保留天数、是否用独立账号。不要把 AK/SK 发到聊天；配置到本机凭据即可。
