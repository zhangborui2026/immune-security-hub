# Linux 采集压测（auditd soak）：24 小时长稳

> 数据来源：阿里云 ECS `root@10.66.66.1`（WireGuard 内网）· 主机 `iZbp1f6lvwq2ousunwqpmdZ`
> 采集时间：2026-11-08 01:21:55 +08:00（从服务器实时拉取）
> 采集脚本：`tools/Collect-Soak24h.ps1` → 证据目录 `docs/platforms/linux-soak-24h-evidence/`
>
> **判定：正常完成**

## 1. 结论摘要

- **运行窗口**：2026-11-07T01:20:04+08:00 → 2026-11-08T01:20:10+08:00，实际 1 天 0 小时 0 分（目标 86,400 s，覆盖率 100.0%）
- **事件**：2,862,111 条带 key 事件，平均 **33.13 事件/s**；30 s 区间峰值 2,319 条（≈77.3 事件/s）
- **丢事件**：`lost` 最大 **0**，`backlog` 峰值 **16**（上限 8,192）
- **日志**：增长 **3,917.02 MiB**（47,538 B/s），轮转 **490** 次
- **开销**：整机 CPU 均值 17.97%（峰值 54.00%），auditd 进程 CPU 均值 0.51%（峰值 1.20%），auditd RSS 峰值 2,316 kB
- **判定**：正常完成，无异常中断

## 2. 运行概况

| 项 | 值 |
| :--- | :--- |
| 启动（run_start） | 2026-11-07T01:20:04+08:00 |
| 结束（run_end） | 2026-11-08T01:20:10+08:00 |
| 目标时长 | 86,400 s（1,440 分钟） |
| 实际时长 | 1 天 0 小时 0 分（86,400 s） |
| 时长覆盖率 | 100.0% |
| 采样点 | 2,881 个（CSV 数据行 2,881 行）；期望 2,881 个 |
| 采样间隔 | 30 s |
| 审计规则 | `execve`（key = `aegis_soak`） |
| 驱动器轮次 | 701,563 轮（期望 execve 2,806,252） |
| 结束时 auditd 状态 | active |
| 清理后残留 key 规则 | 0 |
| 是否异常中断 | 否（正常跑满并正常退出） |

> 口径说明：`summary.txt` 是 `tools/soak_linux.sh` 的自动产物；其中固定文案「这是 N 分钟样本，不是 24h 长稳测试」是脚本为 10 分钟场景写的提示。本次以 `minutes_arg = 1,440`、`duration_target_s = 86,400` 为准判断样本时长。

## 3. 事件与队列

| 指标 | 值 |
| :--- | :--- |
| 带 key 事件总数（SYSCALL 计数，滚动已补偿） | 2,862,111 |
| 事件速率（总量 / 实际时长） | 33.13 事件/s |
| 区间均值速率 | 33.13 事件/s |
| 30 s 区间峰值 | 2,319 条（≈77.3 事件/s） |
| 驱动器期望 execve | 2,806,252 |
| 实测 / 期望偏差 | 1.99%（采样器与系统其它 execve 造成） |
| `lost` 最大值 | 0 |
| `lost > 0` 的采样点 | 0 / 2,881 |
| `backlog` 峰值 | 16 |
| `backlog_limit` | 8,192 |

## 4. 日志增长与轮转

| 指标 | 值 |
| :--- | :--- |
| 日志增长总量 | 4,107,294,106 B = 3,917.02 MiB |
| 平均写入速率 | 47,538 B/s（≈ 163.21 MiB/小时） |
| 每事件日志成本 | 1,435 B / 9.0 行 |
| 日志轮转次数 | 490 次（约每 2.9 分钟一次） |
| 轮转补偿 | 每次轮转用 `audit.log.1` 补齐缺口（详见 `run.log`） |
| auditd 保留窗口 | `max_log_file=8` × `num_logs=5` = 5 × 8 MiB = 40.00 MiB |
| 按本次速率可回看 | ≈ 14 分 42 秒（按本次 47,538 B/s 速率） |

> 说明：`log_bytes_total` 是规则生效后 audit.log 的净增长（滚动已补偿），不含历史日志；因此它反映 24h 的日志体量，而磁盘占用受 `num_logs × max_log_file` 限流。

## 4.1 日志留存：从 14 分 42 秒到 31 小时（v1.4.6 修复）

> 本节是 24h 压测暴露的**第 1 限制**及其产品化修复记录；2026-11-08 已在同一台服务器实际应用并验证。

### 问题数字

| 项 | 值 |
| :--- | :--- |
| 实测写入速率 | 47,538 B/s ≈ 163.21 MiB/小时 |
| 原配置 | `max_log_file=8` × `num_logs=5` = 40 MiB |
| 按速率可回看 | 40 MiB ÷ 47,538 B/s ≈ **14 分 42 秒** |
| 24h 实际写入 | 3,917.02 MiB（轮转 490 次） |
| 结论 | 出事复盘时，约 15 分钟前的历史已被轮转覆盖 |

### 目标与硬约束

- 目标：至少保留 7 天（168 小时）；
- 单文件 64–1024 MiB，`num_logs` 3–20，总占用 ≤ 可用磁盘的 10%；
- **诚实结论：本机 7 天目标单机不可达**。163.21 MiB/h × 168 h ≈ **26.8 GiB**，而：
  - auditd 配置上限只有 1024 MiB × 20 = **20 GiB**（≈125.5 小时）；
  - 根分区可用 26,315 MiB 的 10% 只有 **≈2.6 GiB**。
  → 7 天留存必须靠**降低审计量**（缩小规则范围/减少 watch）或**日志外发**（syslog/SIEM/对象存储），不能只调本机参数。

### 推荐配置与实际应用

工具：[`adapters/linux/retention.py`](../../adapters/linux/retention.py)（纯 Python、只读计算；配套 [`tests/test_linux_retention.py`](../../tests/test_linux_retention.py) 30 项测试）：

```bash
python -m adapters.linux.retention plan --write-mbps 163 --disk-free-mb 26315
python -m adapters.linux.retention verify --conf /etc/audit/auditd.conf
```

本机 `plan` 输出（严格按 10% 磁盘预算）：`max_log_file_mb=640`、`num_logs=4`（总 2,560 MiB，≈15.7 小时），并明确 `meets_min_hours=false`。

产品默认配置（本次按任务要求实际应用）：**512 MiB × 10 = 5,120 MiB ≈ 5 GiB，按实测速率可回看 ≈31 小时 22 分钟**。
（说明：5 GiB 占本机可用空间 26,315 MiB 的 ≈19.5%，高于 10% 策略预算；若严格按 10% 策略应使用 640×4。5 GiB 对 39.9 GiB 根分区仍是可控上限。）

| 项 | 改前 | 改后 |
| :--- | :--- | :--- |
| `max_log_file` | 8 | **512** |
| `num_logs` | 5 | **10** |
| 总留存上限 | 40 MiB | **5,120 MiB** |
| 可回看（47,538 B/s） | 14 分 42 秒 | **31 小时 22 分钟** |

实际应用命令（2026-11-08 14:14:50，服务器 `root@10.66.66.1`）：

```bash
# 1) 上传脚本并干跑预览（不写文件；实测 conf sha256 未变化）
scp tools/linux/Set-AuditRetention.sh root@10.66.66.1:/tmp/
ssh root@10.66.66.1 'bash /tmp/Set-AuditRetention.sh --dry-run --max-mb 512 --num-logs 10'

# 2) 真实应用（自动备份 → 只改 5 键 → 重启 auditd → 前后状态核对）
ssh root@10.66.66.1 'bash /tmp/Set-AuditRetention.sh --max-mb 512 --num-logs 10'
```

脚本只会改这 5 个键：`max_log_file` / `num_logs` / `max_log_file_action=ROTATE` / `space_left_action=SYSLOG` / `admin_space_left_action=SUSPEND`；**不会**执行 `auditctl -D`（不清规则），**不会**重启整机。

### 应用结果（实测）

- 备份：`/var/backups/aegis-auditd.conf.20261108141450`（另有 `auditctl-s-before/after`、`auditctl-l-before/after` 快照）
- 重启方式：`systemctl restart auditd` 成功；auditd **active / enabled**，PID 85344 → **3019054**（14:14:51 重新进入 active）
- `auditctl -s`：`enabled 1`、`lost 0`、`backlog 0`
- `auditctl -l`：改前/改后均为 `No rules`，规则未被清空
- 配置复核：`max_log_file = 512`、`num_logs = 10`，动作项保持 `ROTATE / SYSLOG / SUSPEND`
- 回滚路径已用 `--revert ... --dry-run` 校验（未真正回滚，保留新配置）

### 回滚

```bash
ssh root@10.66.66.1 'bash /tmp/Set-AuditRetention.sh --revert /var/backups/aegis-auditd.conf.20261108141450'
```

### 验证方法（改后自检）

```bash
grep -E 'max_log_file|num_logs' /etc/audit/auditd.conf
auditctl -s
auditctl -l
systemctl is-active auditd
python -m adapters.linux.retention verify --conf /etc/audit/auditd.conf
```

`verify` 应报告 `total_mb=5120`、`retention_hours≈31.37`、`meets_min_hours=false`（7 天不可达原因见上）。

### 已知风险 / 未验证

1. **尚未等 512 MiB 写满验证一次真实轮转**：配置项与 auditd 重启已核对；轮转本身是 auditd 既有行为（原配置下 24h 轮转 490 次已验证），但新阈值下的首次轮转未实测。
2. **7 天目标未达成**：单机上限与 10% 磁盘预算都不够，需要日志外发或降低审计量（不在本任务范围）。
3. **`log_format = ENRICHED`（已用真实 audit.log 样例回归：适配器可正确解析，3 项测试）**：本机 auditd.conf 实际为 ENRICHED（Ubuntu 默认）；[`adapters/linux/auditd.py`](../../adapters/linux/auditd.py) 的解析文档当前只承诺 RAW/`ausearch -i` 文本，采集链路切到本机前需先验证 ENRICHED 行，或改为 `log_format = RAW`。
4. **重启有秒级短暂采集中断**：本次 restart 在 14:14:51 完成，`auditctl -s` 的 `lost` 未增长；精确中断时长未单独测量。
5. 脚本为 root 操作；本项目不承诺对抗 root 级对手，留存配置也不能防止 root 主动清日志。

## 5. 资源开销

| 指标 | 值 |
| :--- | :--- |
| 整机 CPU 均值 / 峰值 | 17.97% / 54.00%（2880 / 2881 个有效区间） |
| auditd 进程 CPU 均值 / 峰值 | 0.51% / 1.20% |
| auditd RSS 峰值 | 2,316 kB |
| 可用内存最低 | 570,552 kB |
| load1 峰值 | 2.36 |
| 采集时根分区可用 | 26G |

> 整机 CPU 包含压测驱动器与采样器自身开销；auditd 的开销只看独立列，两者不要混用。

## 6. 是否异常中断（判定细节）

未发现异常中断。判定依据：
- `summary.txt` 完整，`duration_actual_s` = 86,400 s，达到目标 86,400 s；
- `run.log` 末尾出现 `SOAK_OK`，脚本正常退出；
- 结束时 auditd = active，`auditctl -l` 无 `aegis_soak` 残留规则（残留 = 0）；
- `lost` 最大 0，`backlog` 峰值 16 / 上限 8,192。

## 7. 环境与配置

| 项 | 值 |
| :--- | :--- |
| 服务器 / 主机 | `root@10.66.66.1` · `iZbp1f6lvwq2ousunwqpmdZ` |
| OS / 内核 | Ubuntu 22.04.5 LTS / `5.15.0-164-generic`（x86_64） |
| CPU / 内存 | 2 vCPU（Intel(R) Xeon(R) Platinum）/ MemTotal 1,647,532 kB ≈ 1.57 GiB |
| auditd | auditctl version 3.0.7；采集时状态 active；运行前 enabled=1 |
| 产物目录 | `/tmp/soak24`（运行日志 `/tmp/soak24-run.log`） |
| 采样参数 | 间隔 30 s；驱动 sleep 0.1 s；每轮 4 次 execve |

`/etc/audit/auditd.conf` 关键项（来自 `env.txt` 快照）：

| 配置项 | 值 |
| :--- | :--- |
| `max_log_file` | 8 MiB |
| `num_logs` | 5 |
| `max_log_file_action` | ROTATE |
| `flush` | INCREMENTAL_ASYNC |
| `freq` | 50 |
| `q_depth` | 1200 |
| `overflow_action` | SYSLOG |

> 本次压测未修改 `/etc` 下任何配置、未安装软件；审计规则由脚本 trap 在结束时清理，auditd 保持运行。

## 8. 与 10 分钟样本对比

| 指标 | 10 分钟样本 | 24h 样本 |
| :--- | :--- | :--- |
| 样本时长 | 10 分钟 | 1,440 分钟 |
| 采样点 | 21 | 2,881 |
| 带 key 事件总数 | 19,913 | 2,862,111 |
| 事件速率（事件/s） | 33.19 | 33.13 |
| lost 最大 | 0 | 0 |
| backlog 峰值 / 上限 | 0 / 8,192 | 16 / 8,192 |
| 日志增长（MiB） | 27.00 | 3,917.02 |
| 日志轮转次数 | 4 | 490 |
| 每事件日志字节 | 1,422 | 1,435 |
| auditd CPU 均值（%） | 0.50 | 0.51 |
| auditd RSS 峰值（kB） | 1,576 | 2,316 |
| 整机 CPU 均值（%） | 17.86 | 17.97 |

> 仅作量级对照：10 分钟样本见 `docs/platforms/linux-soak.md`。24h 数字受采样点数量、日志轮转次数与系统其它活动影响，不要求两者严格一致。

## 9. 复现命令

服务器侧（bash；在仓库根目录 Windows 侧先 scp 上传脚本）：

```bash
# 1) 上传脚本
scp tools/soak_linux.sh root@10.66.66.1:/tmp/

# 2) 后台启动 24h（nohup + setsid，断开 SSH 不影响；脚本自己负责加/清规则）
ssh root@10.66.66.1 'nohup setsid bash /tmp/soak_linux.sh --minutes 1440 --out /tmp/soak24 > /tmp/soak24-run.log 2>&1 &'

# 3) 确认在跑（进程 / 采样 / 规则 / auditd）
ssh root@10.66.66.1 'ps -eo pid,etime,args | grep soak_linux; ls -la /tmp/soak24; tail -3 /tmp/soak24-run.log; auditctl -l; systemctl is-active auditd'
```

Windows 侧（24h 之后收数，仓库根目录）：

```powershell
# 收数 + 生成/更新本文
powershell -ExecutionPolicy Bypass -File tools\Collect-Soak24h.ps1

# 只看服务器进度（不拉文件、不改文档）
powershell -ExecutionPolicy Bypass -File tools\Collect-Soak24h.ps1 -Status
```

## 10. 证据文件（`docs/platforms/linux-soak-24h-evidence/`）

| 文件 | 大小 | 内容 |
| :--- | :--- | :--- |
| `auditctl-after.txt` | 0.4 KiB | 结束后规则状态（证明已清理） |
| `auditctl-before.txt` | 0.0 KiB | 运行前 auditctl -l（证明无历史残留规则） |
| `env.txt` | 2.2 KiB | 运行环境快照（OS/内核/CPU/内存/auditd.conf/运行前规则） |
| `rules-added.txt` | 0.2 KiB | 临时审计规则添加/清理记录 |
| `run.log` | 524.4 KiB | 运行过程日志（每个采样点、每次轮转补偿、SOAK_OK） |
| `sample-events.txt` | 8.2 KiB | 带 aegis_soak key 的事件片段（≤60 行，未导出整份 audit.log） |
| `soak.csv` | 471.7 KiB | 每 30 s 原始采样（本文推导数字的来源） |
| `summary.txt` | 2.1 KiB | 脚本生成的汇总指标（本文数字主要来源） |

## 11. 已知限制（不要过度解读）

1. **24h 是单场景压测**：只压了 `execve` 一个 syscall，驱动是 echo/ls/回环 curl 的固定节奏；没有真实业务负载、网络/文件密集 I/O、多进程并发，也不代表生产环境不同内核/`auditd.conf` 下的表现。
2. **`lost`/`backlog` 是 30 s 瞬时采样**：可能漏掉短时尖峰；`lost` 是内核侧累计计数，我们只读采样时刻的值。
3. **整机 CPU 不能当作 auditd 开销**：17.97% 里包含压测驱动器与采样器自身；auditd 单独只占 0.51%，两个数字要分开看。
4. **采样本身也产生事件**：实测事件数比驱动器期望多 1.99%，其中一部分是 `ausearch`/`wc`/`date`/`sleep` 等采样命令自己的 `execve`。
5. **轮转补偿的边界**：实现假设一个采样间隔内最多发生一次轮转；本次约每 2.9 分钟一次，远大于 30 s 采样间隔，成立。
6. **`summary.txt` 的固定文案**：脚本原本为 10 分钟场景编写，其中「不是 24h 长稳测试」一行只是固定提示；本次样本时长以 `minutes_arg`/`duration_target_s` 为准。
7. **未验证**：日志外发（syslog/SIEM）链路、journald 回退、多规则叠加（execve+connect+文件 watch）的长时间表现。
8. **环境局限**：单机 2 vCPU / 1.5 GiB / ext4 / auditd 3.0.7 / kernel 5.15；且 `/tmp` 若遇服务器重启会被清空，24h 结果依赖服务器不重启。
9. **root 权限**：全程 root 操作；本项目不承诺对抗 root 级对手，压测只说明采集链路的稳定性与代价。
