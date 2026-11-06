# Linux 采集压测（auditd soak）：24 小时长稳 —— 进行中

> **状态：正在运行中，24h 结果尚未产生。**
> 本文是 **2026-11-07 01:20 启动时写入的「当前状态版」**。24h 跑满后执行 `powershell -File tools\Collect-Soak24h.ps1`，
> 脚本会拉取证据、生成结果版并**覆盖本文件**（运行起止、时长、事件数/速率、lost、backlog 峰值、日志增长与轮转、CPU/内存、是否异常中断、复现命令全部自动填入）。
>
> 参考：10 分钟样本见 [`linux-soak.md`](linux-soak.md)（结论口径「10 分钟 ≠ 24 小时」同样适用于本文）。

## 1. 本次压测（启动记录）

| 项 | 值 |
| :--- | :--- |
| 服务器 | 阿里云 ECS `root@10.66.66.1`（WireGuard 内网），Ubuntu 22.04.5 LTS / kernel `5.15.0-164-generic` / auditd 3.0.7 |
| 启动时间（服务器本地 +08:00） | **2026-11-07 01:20:04**（压测基准/首个采样点 01:20:07） |
| 目标时长 | 1440 分钟 = 86,400 秒 = 24 小时 |
| 预计结束（服务器本地） | **2026-11-08 01:20 前后（±1 分钟）**；summary 的 `run_end` 预计 01:20:1x |
| 进程 PID | **123808**（`bash /tmp/soak_linux.sh --minutes 1440 --out /tmp/soak24`；驱动器/采样器为其 bash 子 shell） |
| 触发规则 | `always,exit -F arch=b64 -S execve -F key=aegis_soak` |
| 产物目录 | `/tmp/soak24/`；运行日志 `/tmp/soak24-run.log` |
| 采样间隔 | 30 秒 → 预计约 2,881 个采样点 |
| 脚本版本 | 仓库 `tools/soak_linux.sh` 原样上传（未改内容），服务器端 sha256 `4d3e51bfec46b1e9757647c8116b57dfc707ba04f88b06d746e223f05c70e031` |

启动命令（本次实际执行，服务器侧）：

```bash
scp tools/soak_linux.sh root@10.66.66.1:/tmp/
ssh root@10.66.66.1 'nohup setsid bash /tmp/soak_linux.sh --minutes 1440 --out /tmp/soak24 > /tmp/soak24-run.log 2>&1 &'
```

> `setsid` 让压测进程彻底脱离 SSH 会话（断开客户端不影响）；普通 `nohup ... &` 亦等效。

## 2. 启动前后核对（已完成）

- **启动前**：无残留 soak 进程；`auditctl -l` = `No rules`；`auditd` active；`auditctl -s` 的 `enabled=1`、`lost=0`、`backlog=0`。
- **上传校验**：服务器 `/tmp/soak_linux.sh` 与仓库文件 sha256 一致（见上表），确认「未修改脚本」。
- **启动后约 100 秒核对（2026-11-07T01:21:44）**：
  - 进程存在：PID 123808（`ps -eo pid,etime,args`）；
  - `/tmp/soak24` 已生成 `env.txt`、`auditctl-before.txt`、`rules-added.txt`、`soak.csv`、`.drive_count`；`soak.csv` 5 行（表头 + 4 个采样点）；
  - `run.log` 有采样行（t=0/30/60/90 s），且已记录 1 次日志轮转补偿（`audit.log.1=8388818B，补偿事件 216 条`）；
  - `auditctl -l` 出现 `-a always,exit -F arch=b64 -S execve -F key=aegis_soak`；
  - `auditd` 仍 active，`lost=0`、`backlog=0`。
- **采集中快照（2026-11-07T01:31:07）**：t=660 s，累计带 key 事件 27,948 条、日志净增长 40.37 MB（已补偿轮转 5 次）、`lost=0`、`backlog=0`、auditd active，根分区剩余 26G。

## 3. 明天收数（唯一需要执行的命令）

```powershell
cd C:\Ops
powershell -ExecutionPolicy Bypass -File tools\Collect-Soak24h.ps1
```

脚本行为：

1. `ssh` 预检服务器可达（WireGuard + root 免密）并读取运行态；
2. **结果未就绪**（`/tmp/soak24/summary.txt` 不存在）时：只打印进度（进程 / 采样点 / 预计结束），**不覆盖本文、不创建证据目录**，退出码 0；
3. **结果就绪**时：把 `/tmp/soak24/{summary.txt, soak.csv, env.txt}` 与 `/tmp/soak24-run.log` 拉到
   `docs/platforms/linux-soak-24h-evidence/`（若存在，额外拉 `rules-added.txt`、`auditctl-before.txt`、`auditctl-after.txt`、`sample-events.txt`），
   解析 summary + CSV，判定是否异常中断，并生成/更新 `docs/platforms/linux-soak-24h.md`；
4. 只想看进度：`powershell -ExecutionPolicy Bypass -File tools\Collect-Soak24h.ps1 -Status`（只读，不改任何文件）。

异常判定规则（脚本自动执行）：实际时长 ≥ 目标 98%、结束时 `auditd=active`、清理后无 `aegis_soak` 残留、`lost` 为 0、采样点数量 ≥ 期望 98%、
`run.log` 出现 `SOAK_OK`、`run.log` 无 `ERROR:` 行、有日志增长但轮转数为 0（补偿异常）等。任一不满足会在结果版第 6 节列出，并给出排查命令。

## 4. 结果判读口径（预置，避免误读）

- **`summary.txt` 的固定文案**：脚本原本为 10 分钟场景编写，其中「这是 N 分钟样本，不是 24h 长稳测试」是固定提示；
  本次以 `minutes_arg=1440`、`duration_target_s=86400` 为准，Collect 脚本也会在结果版中注明。
- **事件数 = 带 key 的 SYSCALL 数**（execve 规则下每条事件 1 条 SYSCALL），已按日志滚动补偿；
  实测会比「驱动器期望 execve」多，多出部分来自采样器自身、SSH 登录（PAM motd 会执行大量小命令）以及系统其它进程。
- **整机 CPU 包含驱动/采样器/其它服务**，auditd 的开销只看独立列，两者不可混用。
- **`lost`/`backlog` 是 30 s 瞬时采样**；`lost` 是内核累计值，只能说明采样时刻的状态。
- **日志体量 ≠ 磁盘占用**：`log_bytes_total` 是 24h 写入总量；`/var/log/audit` 受 `num_logs × max_log_file = 5 × 8 MiB = 40 MiB` 限流，磁盘不会随运行时长线性增长。

## 5. 预期量级（用于明天判断结果是否「离谱」，不是结论）

| 指标 | 预期 |
| :--- | :--- |
| 带 key 事件数 | 约 250 万 – 450 万（按 30–50 事件/s 外推；启动初期因频繁 SSH 检查偏高，24h 平均值会回落） |
| 日志写入总量 | 约 4 – 6 GB（按 47–70 KB/s 外推）；磁盘仅保留 40 MiB 滚动窗口 |
| 日志轮转 | 数百次（本机 8 MiB ROTATE，约每 2–3 分钟一次） |
| auditd CPU / RSS | CPU 约 0.5%–1%，RSS 约 1.5 MB 量级；整机 CPU 15%–30%（含驱动、采样器、其它服务） |
| `lost` / `backlog` | 期望全程 0（10 分钟样本与当前快照均为 0） |
| 采样点 | 约 2,881 个 |

> 环境补充：服务器上还有既有的 OpenCanary 蜜罐（`/opt/opencanary`）与阿里云监控进程在运行，它们自身的活动也会被 execve 规则记录，属于「系统其它活动」的一部分。

## 6. 收数前注意事项（重要）

- **不要 kill PID 123808**：脚本的 EXIT trap 会清理审计规则且不写 `summary.txt`，会毁掉本次结果（届时只能从 CSV/run.log 分析到中断时刻）。
- **不要手动 `auditctl -D`**：会删掉 `aegis_soak` 规则，事件立即停采。
- **不要重启服务器**：`/tmp` 会被清空，24h 结果丢失；`/tmp` 在正常运行下 24h 内不会被 tmp 清理策略回收。
- **不要同时再跑一次 soak**：同一个 `key=aegis_soak` 会污染统计。
- 服务器 `/etc` 未做任何修改、未安装软件；规则由脚本结束时自行清理，auditd 保持 active。

## 7. 相关文件

| 路径 | 说明 |
| :--- | :--- |
| `tools/soak_linux.sh` | 压测脚本（已入库，本次**未修改**） |
| `tools/Collect-Soak24h.ps1` | 收数/生成文档脚本（本次新增；支持 `-Status` 只看进度、`-FromLocal` 离线重算文档） |
| `docs/platforms/linux-soak.md` | 10 分钟样本（对照用） |
| `docs/platforms/linux-soak-24h.md` | 本文件：当前状态版；收数后被结果版覆盖 |
| `docs/platforms/linux-soak-24h-evidence/` | 证据目录（收数时创建，存放 summary/soak.csv/env.txt/run.log 等） |

## 8. 复现命令（相同环境）

```bash
# 1) 上传脚本（仓库根目录，Windows 侧）
scp tools/soak_linux.sh root@10.66.66.1:/tmp/

# 2) 后台启动 24h（服务器侧；断开 SSH 不影响）
ssh root@10.66.66.1 'nohup setsid bash /tmp/soak_linux.sh --minutes 1440 --out /tmp/soak24 > /tmp/soak24-run.log 2>&1 &'

# 3) 确认在跑
ssh root@10.66.66.1 'ps -eo pid,etime,args | grep soak_linux; ls -la /tmp/soak24; tail -3 /tmp/soak24-run.log; auditctl -l; systemctl is-active auditd'
```

```powershell
# 4) 24h 后收数（Windows 仓库根目录）
powershell -ExecutionPolicy Bypass -File tools\Collect-Soak24h.ps1
```

> Windows 侧注意：PowerShell 内联复杂 ssh 命令的引号会被破坏，请把多行操作写成 `.sh` 文件 `scp` 上去再 `bash /tmp/x.sh`（`Collect-Soak24h.ps1` 内部只发单行只读命令，已按此规避）。
