# Windows 平台适配器（Tier 1）

> 位置：`adapters/windows/`　状态：P0 抽核收尾（只读采集 + 动作干跑）
> 对应方案：[`docs/跨平台改造方案.md`](../跨平台改造方案.md) §3；移植对照见 [`parity.md`](parity.md)。

## 0. 一句话结论

Windows 侧**不重写检测器**：`core/` 负责规则、白名单、回执链；`adapters/windows/` 只做两件
Windows 独有的事——**把 Sysmon 事件翻译成 `core.models.Event`**、**把处置动作翻译成 Windows 命令**。
P0 阶段只读采集、动作**只干跑不执行**，因此不会对系统产生任何写操作。

---

## 1. 数据源（只读）

| 数据源 | 采集方式 | 代码入口 | 说明 |
| :--- | :--- | :--- | :--- |
| Sysmon 事件通道（实时） | `wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml /c:N /rd:true`（只读） | `WindowsAdapter.collect()`（未配置 `events_file` 时） | 需要管理员的只读权限；不安装 Sysmon 时取不到事件 |
| Sysmon 事件 XML（离线） | 单事件 `<Event>` 或多个 `<Event>` 拼接文本 | `sysmon.parse_xml()` / `sysmon.parse_xml_events()` | 与 `Get-WinEvent ... $_.ToXml()` 输出兼容 |
| Sysmon 事件 JSONL（离线） | 每行一个事件对象 | `sysmon.iter_jsonl()` / `sysmon.event_from_json_line()` | 支持 4 种 JSON 形态（见 §3） |

**不直接解析 `.evtx` 二进制文件**——交给 Windows 自带的 `wevtutil`，避免引入第三方
EVTX 库（本项目零第三方依赖）。也没有依赖本机真实日志的测试：所有测试用内置样例。

---

## 2. EventID → 标准事件类型

| Sysmon EventID | 含义 | `core.models` 事件类型 | `target` 关键字段 |
| ---: | :--- | :--- | :--- |
| 1 | Process Create | `process_create` | （空） |
| 3 | Network Connect | `network_connect` | `host`、`port`、`protocol`、`source_ip` |
| 8 | Create Remote Thread | `remote_thread` | `image`（TargetImage）、`start_address`、`start_module` |
| 10 | Process Access | `process_access` | `image`（TargetImage）、`granted_access`、`call_trace`、`source_image` |
| 11 | File Create | `file_create` | `path`（TargetFilename） |
| 13 | Registry Set Value | `registry_write` | `path`（TargetObject）、`details` |
| 22 | DNS Query | `network_connect`（**见下**） | `query`（QueryName）、`protocol` |
| 其他 | 其余 Sysmon 事件 | `other` | （空） |

> **22 为什么映射成 `network_connect`**：`core.models` 的事件类型里没有独立的 `dns`。
> 为了不伪造类型，DNS 事件折叠为网络事件，用 `target["query"]` 区分：
> 有 `port` 的是连接（3），只有 `query` 的是 DNS（22）。因此 R6（非常规端口外联）
> **不会**对 DNS 事件误报（端口缺失按 0 处理）。`docs/platforms/parity.md` 的规则表未变。
>
> **未收录 EventID 一律归入 `other`**：保留原始事件，不假装识别、也不丢弃。

---

## 3. 字段映射表（Sysmon → Event）

| Sysmon 字段（XML/JSON） | `core.models.Event` 字段 | 说明 |
| :--- | :--- | :--- |
| `Image`（8/10 为 `SourceImage`） | `process.path` | 发起动作的进程完整路径 |
| 由路径推导 | `process.name` | 取文件名，同时兼容 `\` 与 `/` |
| `ProcessId` | `process.pid` | 非法/缺失 → `None` |
| `ParentProcessId` | `process.ppid` | 非法/缺失 → `None` |
| `CommandLine` | `process.command_line` | 原样保存，不截断（截断策略留给调用方） |
| `ParentImage` | `parent.path` / `parent.name` | 父进程 |
| `ParentCommandLine` | `parent.command_line` | 父进程命令行 |
| `UtcTime`（优先）或 System/`TimeCreated@SystemTime` | `ts` | 统一为带时区的 ISO 8601；无法解析 → 当前时间 |
| `Computer` | `host` | 主机名 |
| （固定） | `os` | 固定 `'windows'` |
| `EventRecordID` | `raw_id` | 事件记录 ID（字符串） |
| （固定） | `raw_source` | 固定 `'sysmon'` |
| `TargetFilename` | `target["path"]` | 仅 EventID 11 |
| `TargetObject` / `Details` | `target["path"]` / `target["details"]` | 仅 EventID 13 |
| `DestinationIp` / `DestinationPort` / `Protocol` | `target["host"]` / `target["port"]`（int）/ `target["protocol"]` | 仅 EventID 3 |
| `QueryName` | `target["query"]` | 仅 EventID 22 |
| `TargetImage` / `GrantedAccess` / `CallTrace` | `target["image"]` / `target["granted_access"]` / `target["call_trace"]` | 仅 EventID 10 |
| `TargetImage` / `StartAddress` / `StartModule` | `target["image"]` / `target["start_address"]` / `target["start_module"]` | 仅 EventID 8 |

### 支持的 JSON 形态

```text
① 摊平：  {"EventID": 1, "Image": "...", "CommandLine": "..."}
② 字典：  {"EventID": 1, "EventData": {"Image": "..."}}
③ 名值对：{"EventID": 1, "EventData": [{"Name": "Image", "Value": "..."}]}
④ 嵌套：  {"Event": {"System": {"EventID": {"#text": 1}, ...}, "EventData": {"Data": [...]}}}
```

### 容错规则（均有测试覆盖）

| 情况 | 行为 |
| :--- | :--- |
| 空行 / 坏 JSON / 非对象 JSON（数组、数字、字符串） | 跳过，不影响同批其他事件 |
| 没有 `EventID` / `EventID` 非数字 | 返回 `None`（视为畸形事件） |
| 缺少 `Image`、`CommandLine` 等字段 | 用默认值继续，不抛异常 |
| `ProcessId` 为 `N/A` 等非法值 | `pid/ppid = None` |
| 未知 EventID | 归入 `other`（保留） |
| XML 解析失败 | 单事件返回 `None`；批量返回空列表 |
| 时间无法解析 | 退化为当前时间（不丢事件） |

---

## 4. `WindowsAdapter` 接口

```python
from adapters.windows import WindowsAdapter

adapter = WindowsAdapter()                     # 实时：wevtutil 只读采集
adapter = WindowsAdapter(events_file=r'C:\Logs\sysmon-export.jsonl')  # 离线：JSONL

adapter.name          # 'windows'
adapter.tier          # 1
adapter.available()   # Windows + 文件存在 / wevtutil 可用
adapter.collect(since=None, limit=2000)      # list[core.models.Event]（时间升序，只读）
adapter.act('kill_process', {'pid': 4321})   # 干跑，返回命令清单
adapter.verify()                             # 只读自检，返回结构化检查项
```

`collect()` 失败语义：文件不存在 → 空列表；`wevtutil` 返回非 0 → `RuntimeError`（不静默吞错）。
`since` 支持 `datetime`（naive 按 UTC 解释），时间无法解析的事件保守保留。

### `act()` 动作 → 命令映射（**全部只返回、不执行**）

| `action` | 必填参数 | 生成的命令（干跑） | 需管理员 |
| :--- | :--- | :--- | :---: |
| `kill_process` | `pid` | `taskkill /PID <pid> /T /F` | 是 |
| `quarantine_file` | `path`（可选 `quarantine_dir`） | `powershell -NoProfile -Command "Move-Item -LiteralPath '<path>' -Destination '<dir>' -Force"` | 是 |
| `add_tolerance` | `name`（可选 `category`，默认 `devTools`） | `powershell -NoProfile -File "C:\Ops\computer\Add-ImmuneTolerance.ps1" -Name '<name>' -Category '<category>'` | 是 |

返回结构：

```python
{'action': 'kill_process', 'dry_run': True,
 'commands': ['taskkill /PID 4321 /T /F'],
 'requires_admin': True,
 'note': '终止进程及其子进程（干跑：未执行任何命令）'}
```

**安全边界**：
- `act()` 默认 `dry_run=True`，**永远不调用 runner、不执行任何命令**（测试用“被调用即抛异常”的假 runner 证明）；
- 显式传 `dry_run=False` 会抛 `NotImplementedError`——P0 不实现真实处置；
- 未知动作 / 缺参数抛 `ValueError`，不做“尽量猜”的模糊执行。

---

## 5. Tier 1 能力与限制（不吹）

**能做到（已验证）**：

- 把 7 类 Sysmon 事件（1/3/8/10/11/13/22）标准化为 `core.models.Event`，字段与 `docs/platforms/parity.md` 对齐；
- 与 `core.rules`（R1/R2/R3/R6/R16）联动：同一份事件可产出与 Windows 侧同语义的告警；
- 离线 JSONL 回放，不需要本机装 Sysmon（测试即用内置样例）；
- 动作只生成命令清单，供人工复核后执行。

**明确不承诺（P0 限制）**：

| 限制 | 原因 / 影响 |
| :--- | :--- |
| 不执行真实处置 | `act()` 只干跑；真实动作需 Tier 1 动作层 + 人工确认 + AI-CAP 回执 |
| 不覆盖全部 19 条 Windows 规则 | 仅 5 条可移植规则进 `core/rules.py`；R4/R5/R7–R15/R17–R19 依赖 Sysmon 专属字段，未移植 |
| 不替代现有 `computer/Sysmon-Collector.ps1` | 现有 PowerShell 检测器继续运行；本适配器先影子双跑（见 §6） |
| 未安装 Sysmon 时无实时数据 | `collect()` 返回空或报错，不伪造事件 |
| 未做速率限制 / R5 上下文白名单 | 这些仍在 PowerShell 侧；Python 侧用 `core.policy` 白名单，语义一致但降噪策略未搬 |
| 非管理员只读受限 | `wevtutil` 读 Sysmon 通道通常需要管理员 |
| 不做内核级监控 | 与 Windows 侧一致，Tier 1 不承诺内核级 |

---

## 6. 双跑对比（下一步接入现有 PowerShell 检测器的做法）

目标：**同一批 Sysmon 事件**，PowerShell 检测器与 `core` + Windows 适配器产出的
**可移植规则命中条数一致**；差异必须能解释，不能“看起来差不多”。

1. **导出一份固定事件**（只读）：
   ```powershell
   wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml /c:2000 /rd:true > C:\Logs\sysmon-export.xml
   ```
   或用 `events_file` 指向一份 JSONL 回放样本，保证两边吃同一批数据。
2. **PowerShell 侧**：`computer\Sysmon-Collector.ps1 -Once -Minutes 30 -Quiet`，
   记录 `采集 N 条 / 告警 M 条`，并保留 `C:\Logs\Sysmon-Alerts.jsonl`。
3. **Python 侧**：
   ```powershell
   python -m unittest discover -s tests -p "test_*.py"
   python -c "from adapters.windows import WindowsAdapter; from core import rules; a=WindowsAdapter(events_file=r'C:\Logs\export.jsonl'); evs=a.collect(); alerts=[x for e in evs for x in rules.evaluate(e)]; print(len(evs), [x.rule for x in alerts])"
   ```
4. **对比口径**：
   | 对比项 | 期望 |
   | :--- | :--- |
   | 事件总数 | PowerShell `collected` == Python `len(evs)`（同一时间窗/同一导出） |
   | 可移植规则命中 | R1/R2/R3/R6/R16 逐条计数一致 |
   | 仅 Windows 规则 | R4/R5/R7–R15/R17–R19 只在 PowerShell 侧出现，**属于预期差异** |
   | 白名单压制数 | PowerShell 有 R5/速率限制/免疫耐受；Python 侧目前只有 `core.policy`，差异需解释 |
   | 告警顺序/ts | `ts` 统一为 ISO 8601；时区/毫秒截断可能导致的排序差异不算失败 |
5. **收敛标准**：可移植规则命中差异为 **0**；否则按“规则 → 字段 → 适配器映射”逐层定位，
   修适配器或补规则，**不改 PowerShell 现有行为**。

> 现有 `tests/Run-Tests.ps1`（118 项 Pester）与 Python 测试**并行双轨**，P0 期间两边都必须全绿。

---

## 7. 测试

| 文件 | 内容 | 数量 |
| :--- | :--- | ---: |
| `tests/test_adapter_windows.py` | 映射 / 三种输入 / 容错 / adapter 干跑 / 与 core 规则联动 | 50 |

运行（仓库根目录）：

```powershell
python -m unittest discover -s tests -p "test_*.py"
```

测试特征：**全部使用内置样例**，不读取本机真实 Sysmon 日志、不调用 `wevtutil`、不执行任何动作；
`act()` 用“被调用即失败”的假 runner 证明干跑不执行。

---

## 8. 下一步（P0 之后）

1. 接入 `aegis detect --adapter windows` CLI（`core/cli.py`），先影子运行再切换；
2. 动作层真正执行时：必须经人工确认 + 写 AI-CAP 回执（`core/receipts.py`），并保留回滚命令；
3. 把 R5 上下文白名单 / 速率限制下沉到 `core/policy.py`，减少两侧差异；
4. 更多 Sysmon 事件（如 7 映像加载、25 进程篡改）等字段模型就绪后再补映射。
