# Linux 采集压测（auditd soak，10 分钟样本）

> 2026-11-07 在阿里云 ECS（Ubuntu 22.04.5 LTS / kernel 5.15.0-164 / auditd 3.0.7 / 2 vCPU / 1.5 GiB 内存）上完成。
> 目的：`linux-verification.md` 只证明了"采集 → 解析 → 规则命中"这条链路，**没有**回答"持续跑下去会不会丢事件、日志长多快、CPU/内存代价多少"。本文用可复现的脚本补上这一块。
>
> **明确口径：这是 10 分钟样本，不是 24h 长稳测试。** 下文所有数字都来自本次 10 分钟实测，不要外推成"24 小时已验证"。

## 1. 方法（可复现）

脚本：[`tools/soak_linux.sh`](../../tools/soak_linux.sh)（bash，仅用 auditd 自带工具 + 只读 `/proc`，不装软件、不改 `/etc`）。

```bash
sudo bash soak_linux.sh --minutes 10 --out /tmp/soak-out
# 可选：--rules connect|both（默认 execve）、--interval 30、--drive-sleep 0.1、--key aegis_soak
```

流程：

1. **前置检查**：root、`auditd` active、`auditctl -s` 的 `enabled` 不为 0（关闭）或 2（immutable）；取不到就拒绝跑，不擅自启动/重启 auditd。
2. **环境快照**（`env.txt`）：OS/内核/CPU/内存/`auditd.conf` 关键项/磁盘/运行前规则。
3. **加临时规则**（保留运行前已有规则）：
   `auditctl -a always,exit -F arch=b64 -S execve -k aegis_soak`
4. **预热自检**：先触发一次并确认 2 秒内确有带 key 事件落盘，否则直接报错退出（避免"采样全是 0 却看起来跑成功"）。
5. **压测 + 采样**：驱动器持续执行安全无害的本地命令，采样器每 30 秒写一行 CSV。
6. **清理核对**：运行前没有其他规则时用 `auditctl -D` 恢复空规则集（**保留 auditd**）；有规则时只 `-d` 删本次加的；最后核对 `auditctl -l` 无 `aegis_soak`。

### 触发负载（驱动器）

每轮 4 次 `execve`，轮间 `sleep 0.1`：

```bash
/bin/echo aegis-soak-tick                     # 1 次 execve
/bin/ls -1 /tmp                               # 1 次 execve
curl -s -o /dev/null --max-time 1 http://127.0.0.1/x.sh   # 1 次 execve（回环，1 秒超时，不会卡）
sleep 0.1                                     # 1 次 execve
```

### 采样指标（CSV 列）

| 列 | 来源 |
| :--- | :--- |
| `timestamp` / `elapsed_s` | `date -Is`，相对基准秒数 |
| `auditd_state` | `systemctl is-active auditd` |
| `log_lines` / `log_bytes` | `wc -lc < /var/log/audit/audit.log` |
| `lost` / `backlog` / `backlog_limit` | `auditctl -s` |
| `key_lines` / `key_events` | `ausearch -if /var/log/audit/audit.log -k aegis_soak`，再数 `type=SYSCALL`（= 事件数） |
| `sys_cpu_pct` | `/proc/stat` 相邻采样差值：`(Δtotal-Δidle)/Δtotal`（整机，含驱动与采样器） |
| `auditd_cpu_pct` | `/proc/<auditd pid>/stat` 的 `utime+stime` 差值 / 整机 jiffies 差值 |
| `auditd_rss_kb` | `/proc/<auditd pid>/stat` 的 `rss` 页数 × 4 |
| `mem_avail_kb` / `mem_total_kb` | `/proc/meminfo` 的 `MemAvailable` / `MemTotal` |
| `load1` / `drive_iters` | `/proc/loadavg`、驱动器轮次计数 |

### 三个实现上的坑（都已处理）

| 坑 | 现象 | 处理 |
| :--- | :--- | :--- |
| `ausearch` 读 stdin | 非交互式 shell 里 `ausearch -k aegis_soak` 返回 0 行 | 强制带 `-if /var/log/audit/audit.log`（沿用 `linux-verification.md` 的结论） |
| 日志自动轮转 | 该机 `max_log_file=8` + `max_log_file_action=ROTATE`，8 MiB 就滚动一次，`log_bytes`/`key_events` 会"归零" | 检测到 `log_bytes` 或 `key_events` 下降即判定轮转，用 `audit.log.1` 的计数补齐"上次采样→轮转"之间的缺口 |
| 采样自身也被审计 | `ausearch`/`wc`/`date`/`sleep` 同样是 `execve`，会被规则记录 | 显式记录并作为误差说明；用"驱动器期望事件数"做交叉校验 |

## 2. 环境

| 项 | 值 |
| :--- | :--- |
| 主机 | 阿里云 ECS，hostname `iZbp1f6lvwq2ousunwqpmdZ`，WireGuard `10.66.66.1` |
| OS / 内核 | Ubuntu 22.04.5 LTS / `5.15.0-164-generic` x86_64 |
| auditd | 3.0.7（`auditctl`/`ausearch`/`auditd`），root 免密 |
| CPU / 内存 | 2 vCPU（Xeon Platinum @2.5 GHz）/ MemTotal 1,647,532 kB（≈1.57 GiB），无 swap |
| 审计关键配置 | `max_log_file=8`、`num_logs=5`、`max_log_file_action=ROTATE`、`flush=INCREMENTAL_ASYNC`、`freq=50`、`q_depth=1200`、`overflow_action=SYSLOG` |
| 内核侧状态 | `enabled 1`、`rate_limit 0`、`backlog_limit 8192`、运行前 `lost 0`、`auditctl -l` 为空 |
| 运行前日志 | `/var/log/audit/audit.log` 已有历史 ≈7.35 MB / ≈36.4k 行（env 快照 7,346,716 B；压测基准 7,362,206 B）；本次只统计规则生效后的增量 |

## 3. 实测结果（2026-11-07 00:50:13 → 01:00:18 +08:00，600 s，21 个采样点）

| 指标 | 实测值 |
| :--- | :--- |
| 驱动轮次 | 4,863 轮（每轮 4 次 execve） |
| 驱动器期望事件数 | 19,452 |
| **实测带 key 事件数** | **19,913**（比期望多 2.37%，差值是采样器自身 + 系统其它 execve） |
| **事件速率** | **33.19 事件/s**（30 s 区间 31.4–35.5，区间均值 33.16） |
| **日志增长** | **28,313,515 B = 27.00 MiB**（≈1.35 MiB / 30 s） |
| 每事件成本 | 1,422 B / 9.0 行日志 |
| 日志轮转 | **4 次**（约每 180 s 触发一次 8 MiB ROTATE） |
| **lost** | **0**（21/21 采样均为 0，从未增长） |
| backlog | 峰值 **0** / 上限 8,192（内核队列全程空闲） |
| 整机 CPU | 均值 **17.86%**，峰值 22.90%（2 vCPU；20 个有效区间，首区间窗口 <1 s 标为 n/a） |
| **auditd 进程 CPU** | 均值 **0.50%**，峰值 0.50%（各区间四舍五入后一致） |
| auditd RSS | 1,560–1,576 kB（全程基本不变） |
| 可用内存最低 | 631,532 kB（≈617 MiB），无下降趋势 |
| load1 峰值 | 0.76 |
| 清理 | `auditctl -l` = `No rules`，无 `aegis_soak` 残留；auditd 仍 active，PID 85344 未变 |

### 3.1 事件速率稳定性

21 个采样点的事件累计从 15 平滑增长到 19,913，中间 4 次日志轮转没有造成跳变（轮转补偿生效）：
轮转点分别出现在 t=30/210/390/570 s，补偿缺口 704/590/647/498 条，加上新文件的计数后每 30 s 区间稳定在 942–1,065 条。

### 3.2 这对运维意味着什么（本次数据能支持的结论）

- **采集链路没丢**：33 事件/s、`backlog_limit=8192` 下 `lost` 始终为 0，`backlog` 也始终为 0 → 该负载远未到 auditd 的内核队列瓶颈。
- **auditd 本身很便宜**：进程 CPU ≈0.5%、RSS 稳定在 1.5 MB 量级，不是系统瓶颈。
- **真正的问题在日志体量与留存窗口**：按 47 KB/s 外推约 **162 MiB/小时、3.8 GiB/天**；但当前配置只保留 `5 × 8 MiB = 40 MiB`，按此速率只够存 **≈889 秒（约 15 分钟）** 的历史。事件一多，"能回看多久"会立刻成为短板——这需要靠调大 `max_log_file`/`num_logs`，或把日志外发到 SIEM/对象存储来解决，而不是靠加 CPU。

### 3.3 日志留存短板与产品化修复（v1.4.6）

3.2 节提到"当前 40 MiB 配置只够 ≈15 分钟"——这是本次 10 分钟样本就已经能看出的**第 1 限制**，
24h 压测进一步确认（轮转 490 次）。v1.4.6 已把它做成配置与工具，并在同一台服务器实际应用：

- 问题数字：47,538 B/s 下，`max_log_file=8 × num_logs=5` = 40 MiB → 只能回看 **14 分 42 秒**；
- 推荐/自检工具：`python -m adapters.linux.retention plan --write-mbps 163 --disk-free-mb 26315`
  与 `verify --conf /etc/audit/auditd.conf`（`adapters/linux/retention.py`，纯只读计算，30 项单测）；
- 应用脚本：[`tools/linux/Set-AuditRetention.sh`](../../tools/linux/Set-AuditRetention.sh)
  （默认 `512 MiB × 10 ≈ 5 GiB`，可回看 **31 小时 22 分钟**；支持 `--dry-run` 预览与 `--revert <备份>` 回滚）；
- 实际应用记录（改前/改后配置、备份路径、auditd 状态、回滚与验证命令）见
  [`linux-soak-24h.md`](linux-soak-24h.md) 第 4.1 节；
- **7 天仍不可达**：163.21 MiB/h × 168 h ≈ 26.8 GiB，超过 auditd 单机上限 20 GiB，
  也超过本机 10% 磁盘预算（≈2.6 GiB）；7 天留存需日志外发或降低审计量。

## 4. 已知限制（不要过度解读）

1. **10 分钟 ≠ 24 小时**：没覆盖内存泄漏长尾、日志轮转的长期累积、磁盘写满（`admin_space_left_action=SUSPEND`）、auditd 重启/OOM、跨天负载波动。本文只能说明"10 分钟量级稳定"。
2. **回环流量不代表真实负载**：主跑只压了 `execve` 一个 syscall；触发命令是 echo/ls/回环 curl，没有真实网络连接、没有文件密集 I/O、没有并发多进程。`--rules connect|both` 只做了 1 分钟的功能验证（规则能加、能清），**没有** 10 分钟 connect 数据，不能据此推断 socket 采集的表现。
3. **整机 CPU 数字不能当作 auditd 的开销**：17.86% 主要来自压测驱动自身（每轮 4 次进程创建 + curl 启动）与采样器；auditd 单独只占 ≈0.5%。两个数字要分开看。
4. **`lost`/`backlog` 是 30 s 瞬时采样**：可能漏掉短时尖峰；`lost` 是内核侧累计计数，我们只读采样时刻的值（本次全程为 0）。要抓尖峰得缩短间隔或改用 auditd 自身报表。
5. **采样本身也产生事件**：实测比驱动器期望多 2.37%，其中一部分就是 `ausearch`/`wc`/`date`/`sleep` 等采样命令自己的 `execve`；这部分开销无法完全消除，已量化。
6. **轮转补偿的边界**：实现假设"一个采样间隔内最多发生一次轮转"。本次约 180 s/次、间隔 30 s，安全；若把 `--drive-sleep` 调到极小（事件速率高到 30 s 内轮转两次），补偿会低估。
7. **环境局限**：单机 2 vCPU / 1.5 GiB / ext4，auditd 3.0.7 + kernel 5.15；不同内核版本、不同 `auditd.conf`、容器内 execve、开启 `log_format=raw` 等都可能得到不同数字。
8. **auditd 可被 root 停用/清日志**：本次验证全程就是 root 操作；本项目不承诺对抗 root 级对手，压测也不能证明"审计日志不可篡改"。
9. **未验证**：日志外发（syslog/SIEM）链路、journalctl 回退在长时间下的表现、多规则（execve+connect+文件 watch）叠加时的开销。

## 5. 复现命令

```bash
# 1) 上传脚本（在仓库根目录执行）
scp tools/soak_linux.sh root@10.66.66.1:/tmp/

# 2) 跑 10 分钟（timeout 兜底；脚本自己也会清理规则）
ssh root@10.66.66.1 'timeout 900 bash /tmp/soak_linux.sh --minutes 10 --out /tmp/soak-out'

# 3) 取回产物（只取文本证据，不要拷整份 audit.log）
scp root@10.66.66.1:/tmp/soak-out/{soak.csv,summary.txt,env.txt,rules-added.txt,auditctl-before.txt,auditctl-after.txt,sample-events.txt} ./

# 4) 核对服务器已复原
ssh root@10.66.66.1 'auditctl -l; systemctl is-active auditd'
# 期望：No rules / active
```

Windows PowerShell 注意：**内联复杂 shell 命令会被引号破坏**（实测 `grep -E "a|b"` 会被拆成管道命令）。请始终把远程脚本写成 `.sh` 文件再 `scp` 上去 `bash /tmp/xxx.sh`；简单单行命令可以直接跑。

## 6. 证据文件（`docs/platforms/linux-soak-evidence/`，共 ≈22 KB）

| 文件 | 内容 |
| :--- | :--- |
| `soak.csv` | 21 行原始采样（本文所有数字都由它推导） |
| `summary.txt` | 脚本生成的汇总指标 + 口径说明 |
| `env.txt` | 运行环境快照（含 `auditd.conf` 全量有效配置） |
| `run.log` | 运行过程日志（含每次轮转的补偿事件数） |
| `rules-added.txt` | 加了哪条规则、`auditctl -l` 的实际形态、清理结果 |
| `auditctl-before.txt` / `auditctl-after.txt` | 运行前/后的规则状态（证明已复原） |
| `post-run-check.txt` | 压测后独立核对：无残留规则、auditd 仍 active、PID 未变、`/etc/audit` mtime 未变 |
| `sample-events.txt` | 带 `aegis_soak` key 的事件片段（≤60 行；**不**导出整份 audit.log） |

> 与 `linux-verification.md` 的分工：那边验证"能解析真实 auditd 日志并命中规则"，本文只补"持续运行时的丢事件/体量/开销"这一项。
