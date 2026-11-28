# 任务卡 S10 · 告警链路补全（耐受压制 + 速率限制）

## 背景：当前链路是断的（已实测确认）

`service/engine.py` 只 `from core import rules_win`，**从不 import `core.policy`**。
后果：服务模式下**免疫耐受白名单完全不生效** —— 每一条被规则命中的事件都会写进 `alerts.jsonl`，
v1 里"白名单压制"与"速率限制降噪"这两个能力在 v2 服务里**整个丢失**。

`core/policy.py` 其实已经写好了（`load_tolerance` / `is_tolerated` / `is_forbidden` / `require_healthy`），
只是**没有人调用它**。这是 S3（服务）与既有内核之间的接缝，两边各自验收都过，合起来不通。

---

## 环境事实

| 项 | 值 |
|---|---|
| 工作副本 | `C:\Ops-wt\S10`（分支 `v2-S10-pipeline`，基线为 S8 合入后的 `integration`） |
| Python | `C:\Tools\Miniconda3\python.exe` — **禁止裸调 `python`** |
| git | `C:\Tools\Git\cmd\git.exe` |
| 权限 | 已是 Administrator（但有停服务需求时先看红线） |
| 参考实现 | `C:\Ops\computer\Sysmon-Collector.ps1`（**只读**；worktree 里的同名 .ps1 会被 AMSI 拦截执行） |

## 🔴 安全红线
1. 不要动 `C:\Ops`；不要执行 `sysmon64 -u`；不要停 Sysmon。
2. 不要创建注册表 `Run` 自启动项、不要触发 R16/R19（本机 auto-respond 会真杀进程）。
3. 不要 stop/delete `AegisEngine` / `AegisWatchdog`（正在运行）。你的验收用**单测 + 假后端**，不要动真机服务。
4. **不得改变任何检测规则的判定条件**（C1）。本卡只补"命中之后"的压制/限速链路。

---

## 必须逐字对齐的两段 v1 语义（行号已核实）

### A. 耐受压制 —— `Invoke-RuleEngine`（PS 第 483–501 行）

```
r2Strong = false
if (Immune) {
    leaf = 去掉扩展名的 Event.Image（小写）
    scriptHosts = @('powershell','pwsh','cmd','mshta','wscript','cscript')
    if (leaf in scriptHosts) { r2Strong = Test-R2Signature -Event $Event -StrongOnly }
}
if (Immune and -not r2Strong and Test-ImmuneSuppressed -Event $Event -Immune $Immune) {
    suppressed++ ;  return @()        # 整条事件不产生任何命中
}
```

要点（**逐条照抄，别自己发挥**）：
1. **白名单只在"有 Immunity 对象"时生效**；`null`/未加载 → 不压制。
2. **高置信 R2 优先于白名单**：仅当 `Image` 的叶子名（去扩展名、小写）属于
   `powershell / pwsh / cmd / mshta / wscript / cscript` 之一时，才用 **strong-only** 签名判定；
   强指示命中 → **即使进程在白名单也不压制**。
3. 压制是**事件级**的：返回空命中列表，**不是**过滤掉某一条规则。
4. Python 侧已有现成积木，**直接复用，不要重写**：
   - `core/rules_win.py` 第 193 行 `R2_STRONG_PATTERN`
   - `core/rules_win.py` 第 362 行 `test_r2_signature(event, strong_only=False)` → 传 `strong_only=True`

### B. 速率限制 —— `Test-RateLimited`（PS 第 585–632 行）+ `Write-Alert`（第 633–641 行）

常量：`RateWindowMinutes = 5`，`RateThreshold = 10`（PS 第 214–215 行）

```
if (-not Alert) return false
if (Alert.level -eq 'low') return false            # 低危不参与限速

key = 若 Alert.parent → rule+'|parent:'+parent
      否则若 Alert.target → rule+'|dir:'+<target 的目录名>（取不到目录则 rule+'|target:'+target）
      否则 → rule+'|image:'+image

bucket = RateState[key]（不存在则新建）
剔除 bucket 中 (now - t) > 5 分钟的项
bucket.Add(now)

if (bucket.Count > 10) {            # 注意是「>10」，即第 11 次起
    rateLimited++
    if (key 尚未 mute) {
        mark mute[key] = true
        summary = 该 Alert 副本：
            level    = 'low'
            ruleName = ruleName + '（已进入静默模式）'
            detail   = '同一维度 5 分钟内命中超过 10 次，判定为正常开发行为，转入静默'
        return { mute=false, summary=summary }     # 输出这一条摘要
    }
    return { mute=true, summary=null }             # 之后全部抑制
}
return { mute=false, summary=null }
```

要点（**逐条照抄**）：
1. `low` 级别告警**不参与**限速（自身就不刷屏）。
2. 维度优先级严格是 **parent → target 的目录 → image**。
3. 阈值是 `> 10`（**第 11 次才触发**），窗口 **5 分钟**，滑窗剔除。
4. 首次越阈**输出一条摘要**（level 降为 `low`、`ruleName` 追加 `（已进入静默模式）`、`detail` 用上面的固定文案），
   之后**同 key 永久静默**（v1 的 `RateMuted` 从不重置——这是既有行为，**照抄，不要"修好"**）。
5. 顺序：限速在**写盘之前**执行（PS 是 `Write-Alert` 一进门先 `Test-RateLimited`）。

---

## 任务

1. 在 `service/engine.py` 的主链路（`_handle` → `_emit`，约第 275 / 300 行）接入：
   - **耐受压制**：进 `_evaluator` 之前，按 A 段语义决定是否整条事件直接丢弃并累加 `suppressed` 计数。
   - **速率限制**：写 sink 之前，按 B 段语义决定 mute / 输出摘要。
   - 白名单**每 ~60 秒刷新一次**（PS 第 761 行 `if ($poll % 30 -eq 0) { $immune = Get-ImmuneTolerance }`，轮询 2s → 60s），
     刷新失败要**保留上一份**并记日志，不许静默变成空白名单。
   - 白名单加载用 `core.policy.load_tolerance`；**`status != 'ok'` 时必须记 warning 日志并保持"不压制"或"保守压制"中与 v1 一致的那种**。
     （v1 `Get-ImmunityTolerance` 的降级行为请自己去读 PS 第 69–100 行，**以源码为准**。）
2. **计数器要能看见**：`AlertCounters`（`service/alerts.py` 第 144 行）补 `suppressed` / `rate_limited`，
   并进心跳 JSON，便于运维判断"到底压了多少"。字段名自己定，但要有。
3. **加一条防回归断言**：测试里断言「engine 处理事件时必须经过 policy」——
   例如用假的 policy 注入并断言它被调用、或用 `unittest.mock` 监视 `core.policy.is_tolerated` 的调用。
   目的是**以后再有人把这条链路摘掉，测试立刻变红**。
4. 补单测（`-Immune $null` 不压制、强 R2 不压制、普通白名单压制、11 次触发限速、第 12 次静默、low 不参与、5 分钟滑窗过期）。

## 允许修改
`service/engine.py`、`service/alerts.py`、`service/tests/`（新增测试）、`tests/`（新增测试）

## 禁止修改
检测规则（`core/rules_win.py` 的判定条件/正则/名单/端口）、`core/policy.py` 的既有语义、
`collector/`、`web/`、`installer/` 业务逻辑、`desktop/`、任何 `.ps1`、`docs/v2/baseline/`

## 验收（必须贴命令 + 输出原文）

```powershell
# 1) 全量回归必须保持绿（基线：unittest 643；pytest L1+L3 987 / L2 7，skipped=0）
& 'C:\Tools\Miniconda3\python.exe' -m unittest discover -s tests -p "test_*.py"
& 'C:\Tools\Miniconda3\python.exe' -m pytest -m "not requires_admin" -q --strict-markers
& 'C:\Tools\Miniconda3\python.exe' -m pytest -m "requires_admin" -q --strict-markers

# 2) 回放等价性不得回退（注意：回放刻意传 $null 免疫，所以速率限制也不应改变回放结果）
& 'C:\Tools\Miniconda3\python.exe' tools/replay.py --xml tests/fixtures/sysmon-evasion-cases.xml --out docs/v2/replay-v2.json
& 'C:\Tools\Miniconda3\python.exe' tools/diff-replay.py docs/v2/baseline/replay.json docs/v2/replay-v2.json

# 3) 新增链路测试
& 'C:\Tools\Miniconda3\python.exe' -m pytest tests service/tests -q -k "policy or tolerance or rate"
```

## 完成定义
1. 上面三条全绿（**skipped = 0**），回放 `RESULT: PASS`、`by_rule` 与基线逐字一致。
2. 有效的白名单能让命中被压制，且 **strong R2 不被压制**（各有用例证明）。
3. 同维度第 11 次触发摘要、第 12 次起静默，**摘要文案与 v1 逐字一致**。
4. 「engine 必须经过 policy」的断言存在，且**故意摘掉 policy 调用时它会变红**（把这个反向验证也贴出来）。
5. 计数器进心跳 JSON。

## ⚠️ 关于回放基准的一个重要提醒
回放（`-ReplayXml`）刻意传 `$null` 免疫，**只比纯规则命中**。所以：
**你加的耐受压制与速率限制不得改变回放结果**。若发现回放结果变了，说明你把逻辑插错了位置（插到了规则判定里），立刻停下检查。

## 卡住时
输出 `BLOCKED` + 阻塞点 + 3 个备选方案。
需要改检测语义才能实现 → 停下报告，**不要自己选**。
