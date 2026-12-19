# v2 实施期发现（lead 记录，逐条带证据）

> **历史记录（2026-11-28）**：F4 等未闭环项已在 2026-12-19 的阻断项修复中处理；当前状态见
> [`docs/PRODUCTION-BLOCKERS-FIX-2026-12-19.md`](../PRODUCTION-BLOCKERS-FIX-2026-12-19.md)。本页保留原始发现过程，不回写历史。

> 本文件记录的是**任务书未预见、但在本机实施时实测到的**事实。
> 每条都附复现命令与输出，供 S8/S9 报告引用。**不要删除，这是审计线索。**

---

## F1 · 本机工具链与任务书假设不一致（不阻塞，已绕过）

| 事实 | 证据 | 处置 |
|---|---|---|
| `pwsh`（PowerShell 7）**未安装**，只有 Windows PowerShell 5.1 | `(Get-Command pwsh)` → not found；`$PSVersionTable.PSVersion` = 5.1.26100.9818 | 任务书所有 `pwsh` 命令改用 `powershell` |
| `git` 不在 PATH | `Get-Command git` → not found；实际在 `C:\Tools\Git\cmd\git.exe` | 全流程用绝对路径 |
| `python` 不在 PATH（PATH 上是 Microsoft Store 空壳，**静默不执行**） | `python --version` 无输出；真实解释器 `C:\Tools\Miniconda3\python.exe`（3.13.11） | 全流程用绝对路径 |
| HEAD 与任务书不符 | 任务书写 `71d41b1`，实测 `af95335`（`71d41b1` 的下一提交，仅改文档；代码基线仍 `95606f2`） | 无影响，已记录 |

---

## F2 · 阶段分支不能叫 `v2/Sx-*`（git ref 命名空间冲突）

任务书 §5 要求分支名 `v2/S1-collector`，同时要求合并目标是 `v2` 分支。**二者互斥**：

```
$ git checkout -b v2/S0-baseline v2
fatal: cannot lock ref 'refs/heads/v2/S0-baseline': 'refs/heads/v2' exists;
       cannot create 'refs/heads/v2/S0-baseline'
```

**处置**：阶段分支改名为 `v2-Sx-<slug>`（连字符），PR 目标仍为 `v2`。

---

## F3 · 杀软按**路径**白名单，worktree 里的 `.ps1` 被执行会被 AMSI 拦截

从 `C:\Ops-wt\*` 执行 `computer\Sysmon-Collector.ps1`：

```
At ...\Sysmon-Collector.ps1:1 char:1
+ #Requires -Version 5.1
This script contains malicious content and has been blocked by your antivirus software.
    + FullyQualifiedErrorId : ScriptContainedMaliciousContent
```

同一脚本从 `C:\Ops` 执行：`EXIT=0`，正常输出 JSON。

**处置**：
- v1 侧（PS 基准实现）一律从 `C:\Ops` **只读执行**。
- 子智能体在自己的 worktree 里**只读源码**，不执行 `.ps1`。
- **不**把 `C:\Ops-wt` 加进免疫耐受白名单（那是改产品数据，越界）。

---

## F4 · 🔴 部署用 Sysmon 配置让 R7 / R17 / R19 在真机上**永久不可达**

这是**任务书没有列出的第五个结构性缺陷**，性质与任务书 §2.3 描述的 `-Once` 漏订同源
（PR #2 只修了「采集器订阅」一侧，**没修「Sysmon 配置」一侧**）。

### 证据 A：运行中 Sysmon 的配置

```
$ C:\WINDOWS\Sysmon64.exe -c
 - Config file:  C:\Ops\tools\sysmon\aegis-sysmon.xml
 - Image loading:  disabled
Rule configuration (version 4.90):
 - CreateRemoteThread   onmatch: include   combine rules using 'And'
 - ProcessAccess        onmatch: include   combine rules using 'And'
        TargetImage filter: is  value: 'C:\Windows\system32\lsass.exe'
 - FileCreate           onmatch: include   combine rules using 'And'
        TargetFilename filter: contains  value: '\Temp\'
```

### 证据 B：仓库里的配置源文件

`C:\Ops\tools\sysmon\aegis-sysmon.xml`：

```xml
<CreateRemoteThread onmatch="include" />          <!-- 无任何过滤规则 -->
<ProcessTampering  onmatch="include" />           <!-- 无任何过滤规则 -->
（整个文件里没有 <ImageLoad> 元素）
```

Sysmon 语义：`onmatch="include"` 且**过滤规则集为空** → **不产出任何事件**。
`Image loading: disabled` + 无 `<ImageLoad>` 元素 → **事件 7 从不产出**。

### 证据 C：实测通道根本收不到这三类事件

`python -m collector --probe`（读整段通道）：

```json
{"required_event_ids":[1,3,7,8,10,11,13,25],
 "counts":{"1":36379,"3":19995,"7":0,"8":0,"10":1047,"11":18241,"13":1,"25":0}}
```

### 结论：规则可达性

| 规则 | 依赖事件 | 真机可达性 |
|---|---|---|
| R7（Temp/Downloads 加载 DLL） | 7 | ❌ 永不触发（ImageLoad 关闭） |
| R17（远程线程注入） | 8 | ❌ 永不触发（CreateRemoteThread 空 include） |
| R18（lsass 内存访问） | 10 | ✅ 正常（已配置 lsass 过滤） |
| R19（进程篡改） | 25 | ❌ 永不触发（ProcessTampering 空 include） |

即：**v1 在真机上 R7 / R17 / R19 从未生效过**。这与任务书 §2.3
「少一个，对应规则永久不可达」的判断一致，但根因在 **Sysmon 配置**，不在采集器。

### 可选处置（**需人工决策，agent 不得自行选择**）

| 方案 | 做法 | 代价 |
|---|---|---|
| **A** | 改 `aegis-sysmon.xml`：补 `<ImageLoad>` include 规则；给 `CreateRemoteThread` / `ProcessTampering` 加具体过滤规则，然后 `sysmon64 -c` 重载 | ImageLoad 事件量极大（磁盘/CPU 压力需评估）；且会让 R7/R17/R19 从「从不触发」变成「能触发」，**改变告警基线**，S7 双跑对比需重设基准 |
| **B** | 不动本机生产配置，在隔离 VM/测试机上启用 7/8/25 后取证 | 需要一台可用 VM（本机无干净 Windows 实例） |
| **C** | 把「已实现且能解析 7/8/25」的证据限定为**回放 + 查询覆盖 + 契约测试**，实时可达性记为已知未完成项 | 最省事，但 R7/R17/R19 的真机有效性**仍未被证明** |

> 当前状态：**三者均未执行**。S1 已完成「能读 8 类事件」的证明（离线回放 41/41，8 类全覆盖，逐字段零差异），
> 但「真机能产出 8 类事件」取决于上面这个配置决策。

---

## F5 · 本机不具备的验收前提（需在报告中降级申明）

| 任务书要求 | 本机现实 | 影响阶段 |
|---|---|---|
| 在**一台干净 Windows** 上从零装机验收 | 本机已装 v1（`C:\Ops`）、Sysmon、若干 `Aegis*` 计划任务；无可用干净 Windows 实例（WSL 是 Linux，不能替代） | S6 验收 1–4 项 |
| 在**未装 Python** 的机器上跑 `AegisEngine.exe --version` | 本机装了 Python（`C:\Tools\Miniconda3`） | S8.4 |
| Gitee Go CI 进分支保护必需检查 | 需仓库网页管理员操作，agent 无此权限 | S8.5 |

---

## F6 · 本机 auto-respond 已启用（**造事件时必须避开 R16/R19**）

`C:\Ops\computer\auto-respond.local.json`：`enabled=true`，`killRules=["R16","R19"]`。

→ 任何子智能体**不得**在真机上制造 R16（注册表自启动写入）或 R19（进程篡改）事件，
否则会触发 v1 的自动查杀，**真的杀进程**。造事件一律用 R2，或用合成事件走单测。

> **2026-12-20 更新：** 已核对没有计划任务或常驻进程引用 `Auto-Respond.ps1`，并将本地覆盖改为
> `enabled=false`（仓库内 base 本来就是 false）。在独立误报基线和恢复演练完成前仍保持关闭。

---

## F7 · 🔴 打包后的产品**没有可用的数据通路**（引擎无 HTTP 接口）

任务书 §3.2 要求 `AegisEngine.exe` 内部包含「HTTP 服务端（仅 127.0.0.1 + Token）」。
实际落地情况：

| 组件 | 实际状态 |
|---|---|
| `AegisEngine` 服务 | ✅ 采集合规、19 条规则、心跳、自愈、配置回滚都跑通了 |
| 引擎内置 HTTP 接口 | ❌ **没有实现**。`service/` 不监听任何端口 |
| `web/console.py` | ✅ 独立 Python HTTP 控制台，S4 已加固——但它是**另一个进程**，不是引擎的一部分 |
| `desktop/`（Electron） | ✅ 壳、托盘、安全基线 35/35 通过，但数据靠 `http://127.0.0.1:8808` |
| S6 安装包 | ❌ **没有打包 `web/console.py`**，所以装完看板显示「控制台不可用」 |

**结论**：安装后的产品「引擎在跑、界面能开、但界面看不到引擎的数据」。
这是 S3（服务）与 S4（接口）之间**没有被任何一个阶段覆盖的接缝**，
两边各自验收都通过，合起来不通。

### 影响

- S6 验收第 1 项「双击打开看板」只验证到**窗口能渲染**，未验证**数据可见**。
- 任务书 §3.2 的进程模型图里 `AegisEngine` 内含 HTTP 服务端这一格，当前是空的。

### 建议处置（**需人工决策**）

| 方案 | 做法 | 代价 |
|---|---|---|
| **A** | 引擎内置 HTTP 服务端（把 `web/console.py` 的接口层移进 `service/`，或 `service/` 起一个 127.0.0.1+Token 的 HTTP 端点） | 改动 S3 与 S4 的交界，需重跑 S3/S4/S6 验收；最符合任务书原意 |
| **B** | 把 `web/console.py` 作为**独立 Windows 服务**（`AegisConsole`）打进包，与引擎分进程 | 改动小、不动 S3/S4 业务逻辑；多一支服务，需补卸载清理 |
| **C** | 认账：作为「已知未完成项」写进 S9 报告，v2 交付**看板不可用**的版本 | 最省事，但产品核心卖点（看板）不可用，等于 S6 验收第 1 项名不副实 |

> 当前状态：**三者均未执行**。

---

## F8 · S6 打包的两处越界发现（未修，仅记录）

1. **`installer/tasks.py` 调用 `powershell.exe`** 枚举/删除计划任务 —— 违反任务书 **C2「运行路径零 PowerShell」**。
   S6 的打包/卸载路径已**绕开**它（改用 `schtasks.exe`），但 `python -m installer uninstall` 仍会走 PowerShell 分支。
   发现者按「禁止修改他人路径」的纪律**没有修**，升级为 lead 决策项。
2. **安装包体积 333.2 MiB**（任务书预期「200 MB 量级」）。主因是 Electron 45.5.0 的**单体 exe 就 238.8 MiB**，
   与打包配置无关；已裁 locales（55→2 个，省 47.7 MiB）。要压到 200 MB 量级只能降 Electron 大版本，属 S5 选型决策。

---

## F9 · S6 安装包是**中间产物**，不是最终发布包（人工决定）

`dist/Aegis-Immune-Setup-2.0.0.exe`（116.7 MiB）**仅用于验证打包链路可通**，不作为最终发布包。

原因：S10（告警链路补全：耐受压制 + 速率限制）合并后 `service/engine.py` 会变，
届时必须**重打一次**。**现在不返工。**

另见 F7：安装包当前没有可用的数据通路（引擎无 HTTP 接口、未打包 `web/console.py`），
最终发布包必须在 F7 与 S10 都收敛后重打。

---

## F10 · 四项待决策已拍板（人工，2026-11-28）

| 编号 | 决策 | 含义 |
|---|---|---|
| **D1 / F4** | **C · 认账** | 不改 `aegis-sysmon.xml`。R7/R17/R19 的真机可达性记为**已知未完成项与残余风险**，修复排 v3。理由：改配置会改变告警基线且需动本机生产检测配置。 |
| **D2 / F7** | **B · `web/console.py` 独立成 `AegisConsole` 服务打进包** | 不改引擎，多一支服务；验收要证明装完后**看板能读到真实数据**。 |
| **D3** | **A · 新开一卡做 lint/type 清理** | `ruff` 安全规则自动修 + 手修 `mypy` 12 处；改完必须重跑全量测试 + 回放证明**语义零变化**。 |
| **D4 / S10** | **A · 加 policy 适配器** | 逐行复刻 v1 `Test-ImmuneSuppressed`（含 powershell/pwsh 分支），不碰 `core/policy.py`。 |

对应新卡：`S11-console-service.md`（D2）、`S12-lint.md`（D3）、`S13-policy-adapter.md`（D4）。
执行顺序：S11 + S13 并行 → 合并 → **S12 最后跑**（因为它动所有 Python 文件）→ S9 报告 + 重打最终安装包。
