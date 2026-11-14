# v1.4.7 发布说明

> 状态：**准备发布**（2026-11-14）。基线 v1.4.6（tag `e723628`）。
> 本版以**工具链与报表修复**为主，不新增检测规则、不改平台矩阵；平台验证结果仍未收到（macOS/FreeBSD/Android 保持"未真机验证"，不伪造）。

## 1. 本版重点

| 类别 | 内容 |
| :--- | :--- |
| **发布自动化** | `tools\Release.ps1`：版本对齐 → 提交 → tag → CI → 打包 → 生成 Gitee Release 正文与 SHA；安全闸（脏树拒绝/tag 已存在拒绝/版本递增/必须有发布说明） |
| **电脑攻击日报** | `tools\DailyReport.py`：本机 24h 告警/自动查杀/自身加固/白名单 + 服务器蜜罐摘要；输出 Markdown/JSON/**PDF**；计划任务 `AegisDailyReport` 每天 08:00 |
| **攻击月报** | `tools\AttackMonthlyReport.py`：整月聚合（服务器+本机），一次生成 **4 份**（docx + pdf + local.json + server.json）；计划任务 `AegisMonthlyReport` 每月 1 日 09:00 |
| **飞书推送** | 攻击月报摘要推送到飞书（webhook 由环境变量提供；`--dry-run` 预演） |
| **自动查杀观察** | `tools\Report-AutoRespond.ps1`：按结果/规则/天统计 + 待确认/隔离区；计划任务每周日 20:00 |
| **Linux 日志留存** | `adapters/linux/retention.py` + `tools/linux/Set-AuditRetention.sh`：服务器由 40 MiB（≈14 分 42 秒）→ **640×4 = 2.5 GiB（≈15 小时 41 分）**；7 天需外发（如实标注） |
| **ENRICHED 兼容** | 真实 `log_format=ENRICHED` 的 audit.log 样例解析通过，补 3 项回归测试 |

## 2. 修复

| 问题 | 修复 |
| :--- | :--- |
| 服务器日报解析全 None | 键名对齐真实结构：`total_events` / `unique_ips` / `top_ips[{ip,count}]` / `by_port{port:{service,count}}` / `by_logtype` / `top_usernames` |
| 解析失败静默写 None | 缺失字段/坏 JSON 时打印 `[ERROR] 服务器蜜罐数据解析失败，缺失字段: ...`，日报标注**「服务器数据异常」**（与"未获取"区分） |
| 白名单读取 `available:false` | `immune-tolerance.json` 带 UTF-8 BOM；JSON 读取统一改为 `utf-8-sig`（本机 48 条进程条目正确显示） |
| 服务器日报拉取"断更" | `sync_daily.ps1` 在 WinSCP 缺失时**自动回退 scp**（缺失日期容忍），本机已补拉 11-01~11-13 |
| "最新一份"回退错乱 | 按**日期**选择最新日报（不再按文件修改时间），11-14 正确回退到 11-13 |
| BitLocker 让 Audit 变 FAIL | 无法判断/未启用 → **WARNING**（`[WARN]`，不计入 FAIL）；本机结论 PASS 10/0/1 |
| 攻击月报 PDF 生成失败 | Chrome headless 轮询等待 PDF 落盘，避免 GUI 进程先退出 |

## 3. 验证与证据

- 测试：**Pester 179 + Python 524 = 703 项**（含服务器解析/月报聚合 5 项、ENRICHED 3 项、日报 5 项）；
- 本地 CI：**6/6**（语法/自测/Pester/Python/SBOM/版本一致性）；
- 攻击月报实测（2026-11，覆盖 11-01~11-13，13/30 天）：服务器 **220,222 事件**；本机告警 643（high 420）；自动查杀 6 次；
- 服务器：auditd **active**，留存 640×4，`lost=0`；
- 平台矩阵：**Windows ✅ / Linux ✅；macOS / Android / FreeBSD 🟡 适配器就绪、未真机验证**（群与私信均未收到样本，保持如实标注）。

## 4. 已知限制

1. **攻击月报覆盖不完整**：11 月仅 11-01~11-13 有数据（11-14 报告由服务器在 11-15 01:05 生成；11-15 之后未到）；月报 JSON 内 `coverage/missing_days/error_days` 如实记录，不包装成整月；
2. **7 天日志留存单机不可达**：受 auditd 上限与磁盘预算限制，当前 ≈15h41m；需日志外发；
3. **BitLocker 未开启**：本机 TPM 已就绪（Present/Ready/Enabled/Activated=True），但 C: 为 FullyDecrypted；建议开启并离线保存恢复密钥；未开启时检查项保持 WARNING；
4. 平台真机验证仍未完成（macOS 朋友未回传样本）。

## 5. 升级方式

```powershell
git pull
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1 -Upgrade
```

> 已有安装的机器可只更新 `tools/` 与 `computer/` 脚本并重建计划任务；无数据迁移。
