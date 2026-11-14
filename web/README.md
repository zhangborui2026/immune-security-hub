# Aegis-Immune · 控制与调度中心（Web 控制台 v2）

> **纯 Python 标准库实现**，零第三方依赖（换台机器不用 pip）。
> **可携带**：代码可放 G 盘，自动探测本机防御系统；**实用优先**，不是演示壳子。

## 一、启动

**方式 A：本机（防御系统在 C:\Ops）**

```bat
双击 C:\Ops\web\启动控制台.bat
```

**方式 B：从 G 盘携带运行（现场演示 / 换机器）**

```bat
双击 G:\05_Development\deliverables\aegis-console\启动控制台.bat
```

或命令行：

```bat
python console.py --port 8808
python console.py --port 8808 --ops-root D:\Ops        :: 防御系统在别处
python console.py --port 8808 --no-open                :: 不自动开浏览器
python console.py --host 0.0.0.0 --token abc123        :: 允许局域网访问（须带 token）
```

浏览器自动打开 <http://127.0.0.1:8808/>；关闭窗口即停止。控制台**按需启动**，不常驻、不注册计划任务。

## 二、可移植性（重点）

| 能力 | 说明 |
| :--- | :--- |
| 代码与运行分离 | 代码可放 G 盘；`--ops-root` 指定防御系统位置，默认 `C:\Ops` |
| 未连接不报错 | 目标机没装 Aegis-Immune 时，页面正常打开并**顶部红条提示"未连接"**，控制动作被拒绝，只读面板仍可用 |
| 资源自带 | 控制台目录内 `assets/` 备份了 logo 与 favicon，防御系统不在时仍能正常显示 |
| 数据落盘 | 报告等写入 `<ops-root>\web\data`；未连接时回退到控制台目录 `data/` |

> 现场流程：只带 G 盘 → 插到任何 Windows → 双击启动 → 页面能开；插回自己的机器则自动连上 C:\Ops 完整可用。

## 三、功能（实用向）

### 1. 实时资源
CPU、内存、C 盘占用与进度条，3 秒采样一次；底部折线显示**近 40 次历史趋势**（铜色 CPU / 墨色内存）。

### 2. 进程管理
按内存排序前 60 个进程，支持**按名称搜索**（搜索走全量进程，不只前 60）；显示 PID、内存、完整路径；可一键结束进程。
`system / lsass / csrss / winlogon / services / svchost` 等 11 个系统关键进程**服务端直接拒绝**。

### 3. 事件流
自动聚合 5 份日志中的关键行（Guardian 强杀、Watchdog 自愈、FIM 篡改、Guerrilla 动作、Cleaner 执行），按时间倒序展示最近 14 条。现场出问题时**一眼定位**。

### 4. 计划任务
8 项任务（Guardian / PopupBlocker / Monitor / Cleaner / RotateCanaries / MonthlyDeepClean / HoneypotSync / HoneypotAudit）的 State、上次/下次运行、LastResult；逐项运行或停止。

### 5. 服务与守护进程
WatchdogSvc 服务启停重启；Guardian / PopupBlocker / Monitor 显示在线状态与 PID，可一键重启（杀旧进程 + 重新拉起 + 回读结果）。

### 6. 免疫耐受（白名单）
分类与条目统计；输入进程名即可**加白（写 JSON + git commit + 热生效）**、**预览**、**回滚**。

### 7. 日志
6 份日志可选，支持**关键字过滤**，取尾部 300 行。

### 8. 状态报告导出
一键生成 Markdown 巡检报告到 `data/reports/status_时间戳.md`，含资源、白名单统计、进程/任务/服务状态、最近事件——可作为运维留痕或提交材料。

### 9. 演示动作
完整性校验（FIM）、清理预览、认知欺骗诱饵、现场快照。

## 四、API

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| GET | `/` | 控制台页面 |
| GET | `/api/status` | 全量状态（指标 + 任务 + 服务 + 进程 + 事件 + 白名单） |
| GET | `/api/metrics` | 轻量指标（3s 轮询用） |
| GET | `/api/processes?q=` | 进程列表/搜索 |
| GET | `/api/tolerance` | 免疫耐受 JSON 原文 |
| GET | `/api/logs?name=&lines=&kw=` | 日志尾部与过滤 |
| POST | `/api/action` | `{action, ...}`，见下 |

动作白名单：`task_run` `task_end` `daemon_restart` `svc_start` `svc_stop` `svc_restart` `immune` `fim` `deepclean_preview` `guerrilla` `proc_kill` `report`。

## 五、安全边界

- 默认仅绑定 `127.0.0.1`；
- 开放到局域网必须显式 `--host 0.0.0.0 --token <随机串>`，所有请求校验 token；
- 所有动作走**服务端白名单**，不接受任意命令拼接；
- 结束进程受系统关键进程保护；
- 无任何外网依赖（不引用 CDN），断网可完整运行。

## 六、文件结构

```
web/  (C:\Ops\web)                      G:\05_Development\deliverables\aegis-console\
├─ console.py        服务端 + 页面       ← 同步副本，可携带
├─ Get-Status.ps1     状态采集（UTF-8 BOM，含中文匹配）
├─ 启动控制台.bat     一键启动
├─ README.md          本文件
├─ assets/            logo + favicon（离线回退）
├─ data/              状态缓存与报告（自动生成，不入库）
└─ console.log        运行日志（不入库）
```

## 七、日常运维用法

| 场景 | 操作 |
| :--- | :--- |
| 每日巡检 | 打开页面看 8 张卡片 → 点「导出状态报告」留档 |
| 某进程被误杀 | 进程列表搜到它 → 复制路径 → 白名单处「预览」→「加白」→ 守护进程自动重启 |
| 守护进程挂了 | 事件流看到告警 → 守护进程行点「重启」 |
| 怀疑白名单被改 | 点「完整性校验」→ 看 FIM 输出与事件流 |
| 现场演示演示 | 只带 G 盘，双击启动，走"指标 → 加白 → FIM → 诱饵 → 日志"五步 |

## 八、已知限制

- 依赖本机 PowerShell 5.1（Windows 自带），不支持纯 Linux 主机；
- 进程路径对部分系统进程可能为空（权限原因），显示 `-`；
- 趋势图数据仅保存在浏览器内存，刷新页面后重新累积；
- 报告导出为 Markdown，未做 PDF 渲染（如需可后续接 LibreOffice）。

## 九、CIV 免疫诊断（只读 + 手动「抚」）

页面新增「CIV 免疫诊断」卡片，接的是 `core/civ.py`（不直接拉起 `computer/Invoke-CIVResponse.ps1`，避免 AMSI 误报）：

| 接口 | 方法 | 说明 |
| :--- | :--- | :--- |
| `/api/civ` | GET | **只读**：`core.civ.diagnose()` + `adapters.windows.civ.collect_posture()` 只读探针，返回 `stage / index / assets / actions(计划)`；结果缓存 90s，`?refresh=1` 强制重算 |
| `/api/civ/pacify` | POST | 手动执行「抚」：仅 127.0.0.1、请求体必须 `{"confirm":"pacify"}`；只执行计划里的抚动作，**绝不执行剿**；动作写 AI-CAP 回执 `C:\Logs\civ\CIV-console-receipts.jsonl`，轮次写 `C:\Logs\CIV-state.json` |

- 页面上只有「执行抚（无损修复）」按钮，**没有「剿」按钮**；剿只能人工在 PowerShell 执行
  `Invoke-CIVResponse.ps1 -Stage Eradicate -Apply -Confirm 剿`。
- 失败返回 JSON（HTTP 400/403/500）并在「CIV 诊断」输出区显示；`GET` 不执行任何命令。
- 安全测试：`python -m unittest tests.test_console_civ`（18 项，含非回环拒绝、confirm 缺失、只抚不剿、命令禁用词、AI-CAP 回执链校验）。
