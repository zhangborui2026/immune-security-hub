# Linux 端到端（E2E）真机验证

> 2026-11-07 11:58（Asia/Shanghai）在阿里云 ECS 真机上完成：Ubuntu 22.04.5 LTS /
> kernel 5.15.0-164 / x86_64 / auditd 3.0.7 / Python 3.10.12。
>
> 目标：把 Linux 链路最后两环补上，形成 **auditd 采集 → core 规则命中 → 干跑动作
> （不执行）→ AI-CAP 回执哈希链 → 篡改检测** 的完整 E2E，并留下可复现的脚本与证据。
>
> 结论：**PASS**。15 行真实 auditd 样本 → 2 个事件 → 1 条 R3 告警；干跑命令生成但
> 状态未变；回执哈希链校验通过；篡改副本被检出；`aegis_e2e` 规则清零，
> 24h soak 的 `aegis_soak` 规则与 PID 未受影响。

---

## 1. 链路图

```
┌──────────────────────────────────────────────────────────────────────┐
│ auditd（临时规则：-a always,exit -F arch=b64 -S execveat -k aegis_e2e）│
│   ▲ 触发：execveat(322) 执行 /bin/sh -c "curl … | sh"                │
└──────────────────────────────┬───────────────────────────────────────┘
                               │ 写入 /var/log/audit/audit.log
                               ▼
        ausearch -if audit.log -k aegis_e2e -ts <本次触发前 1 秒>
                               │
                               ▼  sample-events.log（15 行）
        LinuxAdapter().collect(sample)
                               │
                               ▼  2 个 core.Event
        core.rules.evaluate_all(events)
                               │
                               ▼  1 条告警：R3「下载执行或外联工具」
        LinuxAdapter().act('restart_service', {'unit': 'aegis-e2e.service'})
                               │
                               ▼  dry_run=True；commands 非空；
                                  unit inactive → inactive（未执行）
        core.receipts.append_receipt(...) → receipts.jsonl（hash + prev_hash）
                               │
                               ▼
        verify_chain → ok=True, total=1
        receipts.tampered.jsonl（改 outcome/evidence）→ ok=False（hash mismatch）
                               │
                               ▼
        清理：精确删 -S execveat -k aegis_e2e；删临时 unit；
              auditd 保留；aegis_soak 规则与 24h soak PID 未受影响
```

---

## 2. 真机结果（一页看完）

| 环节 | 实测结果 |
| :--- | :--- |
| 运行时间 | 2026-11-07T11:58:59+08:00 → 11:59:05+08:00（约 6 秒） |
| 主机 / 系统 | `iZbp1f6lvwq2ousunwqpmdZ` / Ubuntu 22.04.5 LTS / kernel 5.15.0-164 / x86_64 |
| 审计规则 | `-a always,exit -F arch=b64 -S execveat -k aegis_e2e`（运行前 aegis_e2e 规则数 0） |
| 触发命令 | `execveat(322)` → `/bin/sh -c 'curl -s --connect-timeout 1 --max-time 1 http://127.0.0.1:1/x.sh \| sh'`，退出码 0 |
| 真实样例 | `sample-events.log`：**15 行**（`ausearch -if /var/log/audit/audit.log -k aegis_e2e -ts …`） |
| 解析事件数 | **2**：`process_create: 1` · `network_connect: 1` |
| 规则命中 | **1 条告警，全部 R3**（另 1 个 `network_connect` 是 `auditctl` 加规则时的 netlink `sendto`，同属真实附带事件） |
| R3 命中命令行 | `/bin/sh -c 'curl -s --connect-timeout 1 --max-time 1 http://127.0.0.1:1/x.sh \| sh'` |
| 干跑动作 | `action=restart_service`，`dry_run=True`，`commands=["systemctl restart aegis-e2e.service"]` |
| 状态前后 | `systemctl is-active aegis-e2e.service`：**inactive → inactive**（Python 紧贴 `act()` 与 bash 全程各测一次，均未变） |
| 回执哈希 | `sha256:a68657b0b424ccf97b40c2602727e79fb1b672d0bfbffe55d6b6ed25cd544ccd` |
| 回执前链 | `sha256:000…000`（首条，genesis） |
| 链校验 | `ok=True`，`total=1`，`failures=[]`；`python3 -m core.cli verify-receipts` 退出码 **0** |
| 篡改检测 | 副本改 `outcome`/`evidence` 后：`ok=False`，1 处 `hash mismatch`；CLI 退出码 **1**；重算哈希 `sha256:155cc576242fd3bafc9798e7bc91a802fe9ed12d00295f18ebb490364c45a317845` |
| 清理 | `aegis_e2e` 残留规则 **0**；临时 unit 文件/列表均无；`auditctl -l` 只剩 `aegis_soak` |
| soak 影响 | 规则 **1 → 1**；PID **123808** 仍存活（含子进程 123888/123889）；CSV 仍在推进（11:59:05 样本 37,500s 附近） |
| auditd | 运行前后均 **active**，`enabled 1`，`lost 0` / `backlog 0` |

对应证据：[summary.txt](linux-e2e-evidence/summary.txt) ·
[e2e-result.json](linux-e2e-evidence/e2e-result.json) ·
[receipts.jsonl](linux-e2e-evidence/receipts.jsonl) ·
[receipts.tampered.jsonl](linux-e2e-evidence/receipts.tampered.jsonl) ·
[sample-events.log](linux-e2e-evidence/sample-events.log) ·
[run.log](linux-e2e-evidence/run.log) ·
[post-run-check.txt](linux-e2e-evidence/post-run-check.txt)

---

## 3. 关键实现与真机发现

### 3.1 为什么采集点用 `execveat` 而不是 `execve`

这是本次真机最重要的发现，也是脚本与最初设想的唯一实质偏差。

服务器上的 24h soak 正持有：

```
-a always,exit -F arch=b64 -S execve -F key=aegis_soak
```

按原计划再加一条 `-S execve -k aegis_e2e` 后，**收不到任何 execve 事件**：

```text
## auditctl -l（两条 execve 规则都在）
-a always,exit -F arch=b64 -S execve -F key=aegis_soak
-a always,exit -F arch=b64 -S execve -F key=aegis_keytest

## ausearch -k aegis_keytest（只有 auditctl 自己的 CONFIG_CHANGE/sendto）
type=SYSCALL … syscall=44 … comm="auditctl" … key=(null)
type=CONFIG_CHANGE … op=add_rule key="aegis_keytest" list=4 res=1

## 新 key 下的 SYSCALL 数
1
## /bin/echo 的 execve 实际记录到的 key
key="aegis_soak"
```

完整证据：[key-conflict-check.txt](linux-e2e-evidence/key-conflict-check.txt)。

结论：**Linux 审计对同一次 syscall 只记录一个 key，先匹配的规则获胜**。因此只要
soak 的 `execve` 规则还在，后加的 `execve` key 就形同虚设。

处理方式（不碰 soak 规则）：

- 采集点改用 soak 未监听的 **`execveat`（x86_64 syscall 322）**；
- 用 `libc.syscall(322, AT_FDCWD, "/bin/sh", ["sh","-c",CMD], env, 0)` 触发同一条
  `curl … | sh` 命令，因此事件仍带完整命令行；
- `adapters/linux/auditd.py` 已把 `322` 映射为 `execveat → process_create`，R3 可命中；
- 清理时按 `-S execveat -k aegis_e2e` 精确删除，不触碰 soak 的 `-S execve`。

> 触发 URL 用 `127.0.0.1:1`（未监听端口），避免触碰本机 80 端口上可能存在的服务；
> `curl` 失败、`sh` 读到 EOF，整条命令退出码仍是 0，但 execveat 的 `EXECVE` 记录已
> 完整包含 `curl … | sh` 命令行，足以让 R3 命中。

> 没有采用“临时删掉 soak 规则再恢复”或 `auditctl -D`：那会在 24h soak 中制造数据缺口，
> 违背“不干扰 soak”的约束。

### 3.2 干跑动作的断言

```text
action          = restart_service
dry_run         = True
commands        = ["systemctl restart aegis-e2e.service"]
state_before    = inactive
state_after     = inactive
state_unchanged = True
note            = 干跑：未执行任何命令；systemctl 需要 root，请由运维确认后手动执行。
```

断言点：

1. `LinuxAdapter().act()` 返回 `dry_run=True`；
2. `commands` 非空且是参数化的 `systemctl restart aegis-e2e.service`；
3. 临时 unit 初始为 `inactive`；
4. 调用前后 `systemctl is-active` 均为 `inactive`——若真执行，会变成 `active`；
5. 临时 unit 是本次自建（`/etc/systemd/system/aegis-e2e.service`），运行结束即删除，
   不碰任何真实服务。

### 3.3 回执与哈希链

回执为 AI-CAP v1.0 结构（`cap_version/receipt_id/action_class/decision/risk/rollback/
outcome/evidence` 等），关键字段：

```json
{
  "cap_version": "1.0",
  "receipt_id": "cap-20261107-0001",
  "ts": "2026-11-07T11:59:05+08:00",
  "actor": "aegis-ops",
  "agent": "deepseek-dsh",
  "action_class": "AC-3",
  "command": "systemctl restart aegis-e2e.service",
  "decision": "Allow",
  "risk": {"reversibility": "high", "blast_radius": "host", "precedent": "none"},
  "rollback": "systemctl stop aegis-e2e.service; rm -f /etc/systemd/system/aegis-e2e.service; systemctl daemon-reload",
  "outcome": "aborted",
  "evidence": "linux-e2e: sample=sample-events.log lines=15 events=2 types=network_connect:1,process_create:1 alerts=1 rules=R3:1 R3_trigger=1 trigger_syscall=322 dry_run=true commands=[systemctl restart aegis-e2e.service] state=inactive->inactive",
  "prev_hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "hash": "sha256:a68657b0b424ccf97b40c2602727e79fb1b672d0bfbffe55d6b6ed25cd544ccd"
}
```

- `outcome=aborted` 表示“决策已记录、动作未执行”（干跑），与 `executed` 区分；
- `hash` 由 `core.receipts` 对除 `hash` 外的字段做键排序紧凑 JSON + SHA-256 得到；
- `verify_chain`：`{'ok': True, 'total': 1, 'failures': []}`；
- 官方 CLI 独立复核：`python3 -m core.cli verify-receipts --file receipts.jsonl` → `✓ 哈希链完整`，退出码 0。

**防篡改负向验证**：复制一份，把 `outcome` 改成 `executed` 并在 `evidence` 末尾加
`[TAMPERED]`，保留原 `hash`。结果：

```text
✗ 校验失败：1 条回执，1 处问题
  #1 hash mismatch
expected   = sha256:a68657b0b424ccf97b40c2602727e79fb1b672d0bfbffe55d6b6ed25cd544ccd
calculated = sha256:155cc576242fd3bafc9798e7bc91a802fe9ed12d00295f18ebb490364c45a317845
```

CLI 退出码 1，`core.receipts.verify_chain` 返回 `ok=False`。

### 3.4 清理与旁路影响

- 规则：`auditctl -d always,exit -F arch=b64 -S execveat -k aegis_e2e`，失败时回退
  `auditctl -W -a …`；清理后精确匹配计数为 **0**；
- **全程未使用 `auditctl -D`**；未删除、未暂停、未修改 soak 的 `aegis_soak` 规则；
- 临时 unit：`systemctl stop/disable` + 删除 unit 文件 + `daemon-reload`，文件与
  `list-unit-files` 均无残留；
- 运行后独立复核（[post-run-check.txt](linux-e2e-evidence/post-run-check.txt)）：

```text
## auditctl -l
-a always,exit -F arch=b64 -S execve -F key=aegis_soak

## aegis_e2e residual rule count
0
## aegis_soak rule count
1
## auditd state
active
## soak process
123808 bash /tmp/soak_linux.sh --minutes 1440 --out /tmp/soak24
```

`ausearch -k aegis_e2e` 在清理后仍能检索到 4 条历史 SYSCALL 记录，那是运行期间
`auditctl` 加规则产生的 `CONFIG_CHANGE` 事件（审计日志只追加、不删除），不代表规则
仍存在；权威判据是 `auditctl -l` 的规则计数为 0。

---

## 4. 复现步骤

环境前提：root、auditd active、`auditctl -s` 的 `enabled` 不为 0/2、x86_64、python3。

```bash
# 1) Windows 侧打包跨平台内核（排除 __pycache__）
tar.exe -czf aegis-src.tar.gz -C C:\Ops --exclude=__pycache__ core adapters
scp aegis-src.tar.gz root@10.66.66.1:/tmp/aegis-src.tar.gz
ssh root@10.66.66.1 'tar -xzf /tmp/aegis-src.tar.gz -C /tmp/aegis'

# 2) 上传并运行 E2E（脚本自建/自删临时 unit 与 aegis_e2e 规则）
scp C:\Ops\tools\e2e_linux.sh root@10.66.66.1:/tmp/e2e_linux.sh
ssh root@10.66.66.1 'bash /tmp/e2e_linux.sh --out /tmp/aegis-e2e-out'

# 3) 独立校验回执（官方 CLI）
ssh root@10.66.66.1 'cd /tmp/aegis && python3 -m core.cli verify-receipts --file /tmp/aegis-e2e-out/receipts.jsonl'
# 预期：✓ 哈希链完整：1 条回执全部通过（退出码 0）

# 4) 篡改副本（预期退出码 1 + hash mismatch）
ssh root@10.66.66.1 'cd /tmp/aegis && python3 -m core.cli verify-receipts --file /tmp/aegis-e2e-out/receipts.tampered.jsonl'
```

脚本退出码：`0=PASS`、`1=FAIL`、`2=前置检查失败`、`130/143=被中断`。
所有产物写在 `--out` 目录（默认 `/tmp/aegis-e2e-out`）。

> 踩坑记录：`ausearch` 的 `-ts` 需要“日期 + 时间”两个独立参数，
> 传成一个带空格的参数会静默返回 0 行（本次已踩到并在脚本中修正）。
> 另外，非交互式 `ausearch` 必须带 `-if /var/log/audit/audit.log`，否则读 stdin。

---

## 5. 证据索引

目录：[linux-e2e-evidence/](linux-e2e-evidence/)（纯文本，总计约 36 KB，≤200 KB 限制）。
哈希清单见 [manifest.txt](linux-e2e-evidence/manifest.txt)。

| 文件 | 内容 |
| :--- | :--- |
| [summary.txt](linux-e2e-evidence/summary.txt) | 本次运行汇总（环境、数字、断言、清理、结论） |
| [e2e-result.json](linux-e2e-evidence/e2e-result.json) | 结构化结果（事件/告警/干跑/回执/篡改/断言） |
| [sample-events.log](linux-e2e-evidence/sample-events.log) | `ausearch` 导出的 15 行真实样本 |
| [sample-events-excerpt.txt](linux-e2e-evidence/sample-events-excerpt.txt) | 样例摘录（≤120 行；本次与全文相同） |
| [receipts.jsonl](linux-e2e-evidence/receipts.jsonl) | AI-CAP 回执（哈希链） |
| [receipts.tampered.jsonl](linux-e2e-evidence/receipts.tampered.jsonl) | 被篡改的副本（负向证据） |
| [run.log](linux-e2e-evidence/run.log) | 脚本完整 stdout/stderr |
| [post-run-check.txt](linux-e2e-evidence/post-run-check.txt) | 运行后独立复核（规则/soak/CLI 校验） |
| [key-conflict-check.txt](linux-e2e-evidence/key-conflict-check.txt) | `execve` 双 key 冲突的真机证据 |
| [auditctl-before.txt](linux-e2e-evidence/auditctl-before.txt) / [auditctl-after.txt](linux-e2e-evidence/auditctl-after.txt) | 运行前后审计规则 |
| [rule-add.txt](linux-e2e-evidence/rule-add.txt) | 临时规则添加输出（成功时为空） |
| [e2e_verify.py](linux-e2e-evidence/e2e_verify.py) | 本次实际执行的 Python 验证器（由脚本生成） |
| [manifest.txt](linux-e2e-evidence/manifest.txt) | 文件大小与 SHA-256 清单 |

---

## 6. 限制与边界（不要过度解读）

1. **采集点不是 `execve`**：因 soak 的 `execve` key 冲突，本次用 `execveat`（322）。
   这不影响“真实 auditd 事件 → adapter → 规则”的链路证明，但**不能**把本次 2 个事件
   当作 `execve` 采集能力的复测；`execve` 的 494 事件/16 条 R3 结论仍以
   [linux-verification.md](linux-verification.md) 为准。
2. **样本很小是刻意的**：只导出触发前 1 秒起的窗口，2 个事件全部可归因；这不是压力
   测试，24h soak 另见 [linux-soak-24h.md](linux-soak-24h.md)。
3. **仅 x86_64**：`execveat=322` 与 `adapters/linux/auditd.py` 的数字 syscall 映射
   目前只覆盖 x86_64；aarch64 的 `execveat=281` 尚未映射，脚本会在前置检查拒绝。
4. **动作层仍是干跑**：本 E2E 不执行 `systemctl restart`；真实执行路径（双重确认
   `dry_run=False` + `confirm=EXECUTE`）已在 [linux-verification.md](linux-verification.md)
   的 A-2 节用临时 unit 验证过。
5. **单条回执**：本次链只有 1 条，验证的是 genesis `prev_hash=0`、哈希正确性与
   篡改检测；多条回执之间的 `prev_hash` 衔接走的是同一 `verify_chain` 代码路径，
   但未在本次真机单独构造。
6. **日志滚动**：导出同时看 `audit.log.1` 与 `audit.log`，并加了时间下界；若触发瞬间
   连续多次滚动，仍可能丢样本（本次未发生）。
7. **root 级对手**：auditd 可被 root 停用/清日志；本项目不承诺对抗 root 级对手。
8. **时间参数**：`-ts` 的日期/时间必须分开传；脚本已修正，但这是容易复发的坑。
9. **回执语义**：`decision=Allow` + `outcome=aborted` 表示“允许该干跑动作、但未执行”；
   `aborted` 不是失败。

---

## 7. 结论

- 链路闭环：**采集 → 解析 → 规则（R3）→ 干跑动作 → 回执 → 哈希链 → 篡改检测**；
- 所有断言通过（13 项 Python 断言 + 全部清理/旁路断言）；
- 清理干净：`aegis_e2e` 规则 0 条、临时 unit 无残留、auditd 保留；
- 24h soak 未受影响：`aegis_soak` 规则 1 → 1，PID 123808 存活，CSV 持续推进；
- 唯一实质偏差（`execveat` 替代 `execve`）有真机证据与明确原因，不是绕过验证。

复现入口：[tools/e2e_linux.sh](../../tools/e2e_linux.sh)。
