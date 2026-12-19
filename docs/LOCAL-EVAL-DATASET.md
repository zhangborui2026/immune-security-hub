# 本机真实遥测评估数据集（v1）

日期：2026-12-20（Asia/Shanghai）  
状态：**受控单机实验集，不是生产基准，也不是独立第三方标注集。**

## 目的

用本机真实 Sysmon 遥测替代只有合成样本的 smoke set，先回答两个问题：

1. 当前规则在真实良性开发/浏览/系统背景下会产生多少误报？
2. 已知的 PowerShell、下载、持久化、隐藏属性等变体是否真的漏报？

数据只采集本机、只由本机所有者使用；不采集其他真实用户，不执行真实恶意载荷。真实遥测集保存在仓库外：

`G:\05_Development\datasets\aegis-lab-20261219\`

## 采集方法

- 工具：`tools/capture_sysmon_dataset.py`
  - `start` 记录当前 Sysmon 最大 `EventRecordID`。
  - `stop` 按记录号增量读取事件，转换为 `tools/eval_rules.py` 可读的 JSONL。
  - 恶意模拟样本用唯一 marker 过滤，并按事件 ID / 字段进一步限定，避免把窗口内无关事件或采集器自身进程标成攻击。
  - 默认移除 `User` 字段，并对常见凭据形态做脱敏。
- 场景：`tools/Invoke-SafeDatasetScenarios.ps1`
  - 只运行无害的红队等效行为模拟，不运行真实恶意软件。
  - 会自动清理临时文件、HKCU Run 项和计划任务。
  - 未模拟 R8（关闭防护）、R9（清日志）、R10（删卷影）、R12（凭据转储）、R18（lsass 访问），这些需要隔离 VM 和单独授权。

### 本次构成

| 类别 | 事件数 | 内容 |
| --- | ---: | --- |
| 真实良性背景 | 797 | 本机开发命令、C# 编译、Python 编译、Chrome 临时配置访问本机 HTTP 服务、Notepad、mstsc 启动尝试，以及同期系统后台事件 |
| 无害 TTP 模拟 | 16 | 15 个场景，覆盖 R1/R2/R3/R4/R5/R6/R7/R11/R13/R15/R16/R17；含 `-e` 别名、Invoke-RestMethod、`reg.exe` Run、winrs 等变体 |
| 合计 | 813 | 另有合成 smoke 集单独保留，不计入本表 |

缺口：本机未安装 Microsoft Office，因此没有真实 Word/Excel 遥测；没有建立真实 RDP 会话；没有真实用户数据；没有真实恶意样本。

## 结果（规则修复前/后，同一离线回放）

数据文件：`G:\05_Development\datasets\aegis-lab-20261219\aegis-lab-dataset.jsonl`  
结果文件：`G:\05_Development\deliverables\aegis-eval-real-lab.json` 与 `.md`

| 指标 | 修复前 | 修复后 |
| --- | ---: | ---: |
| TP / FP / TN / FN | 11 / 26 / 771 / 5 | 16 / 0 / 797 / 0 |
| Precision | 29.73% | 100% |
| Recall | 68.75% | 100% |
| Specificity | 96.74% | 100% |
| FPR | 3.26% | 0% |
| F1 | 41.51% | 100% |
| Accuracy | 96.19% | 100% |

**注意：** 修复后的 100% 是在同一 813 条数据上得到的，规则也针对这些发现做了调参，不能当作泛化性能。独立留出验证见下文；生产决策仍应依赖多机、多时段和独立人工复核。

### 26 条误报复核

逐条复核记录：`docs/FP-REVIEW-2026-12-20.md`。结论是 **26/26 均为良性**：

- R3 13 条：自动化/监控脚本合法调用 `curl` 访问 GitHub API，输出到 `NUL` 或只做查询。
- R19 11 条：Doubao 沙箱运行时导致 `pwsh`/`curl` 出现 `Image is replaced`。
- R2 2 条：DeepSeek Harness 的 PowerShell 包装命令，`-Command` 负载里出现 `-WindowStyle Hidden` 文本，不是顶层隐藏参数。

### 本轮已修复的 5 个漏报及对应误报

- **R2**：补 `-e`/`-ec` 编码别名；隐藏窗口参数只在顶层参数区判断，不再扫描 `-Command` 负载文本。
- **R3**：补 `Invoke-RestMethod -OutFile`；`curl` 仅在写入非 `NUL` 文件、`-O` 远程名或管道执行时告警，裸 GET/HEAD 不再命中。
- **R4**：`reg(?:\.exe)?"? add … \\Run` 与 `sc(?:\.exe)?"? create`，支持带引号的可执行路径；同时修掉 fixture 中同类 `sc.exe` 绕过。
- **R5**：不再排除盘根 `X:\Temp` 的 `.exe`；但盘根 Temp 的 `.dll`/`.ps1` 仍作为构建/Agent 产物过滤，`AppData\Local\Temp`、`Windows\Temp`、`Downloads` 仍按原设计排除。
- **R13**：支持带引号的 `winrs.exe`/`wmic.exe`/`sc.exe`。

### 独立留出验证

- **诊断窗口（443 条，2026-12-20）**：规则初次修复后出现 6 条 R5 误报——DeepSeek Harness 写入 `D:\Temp\dsh-native-command-*\associations.ps1`，以及 PowerShell/csc 在 `D:\Temp` 生成临时 `.dll`。因此增加了“盘根 Temp 的 `.dll`/`.ps1` 不按 R5 报”的边界。该窗口已被用于调参，**不计入独立留出**。
- **最终留出窗口（267 条，2026-12-20）**：在最终规则确定后重新采集，仅含本机开发/系统背景，标签全为良性；评估 **FP=0 / TN=267**。报告：`G:\05_Development\deliverables\aegis-eval-benign-holdout2.json` 与 `.md`。

### 暂不做的决定

- **扩展 R7 到 ProgramData/Public：暂缓。** 本次只验证了 R7 在 Temp/Downloads 的行为；扩展前需要单独评估事件量、误报和签名过滤。
- **启用自动查杀：暂不启用。** 当前 v2 `engine-config.json` 没有自动处置/查杀键。v1 的本地覆盖 `computer/auto-respond.local.json` 原来为 `enabled=true`，但未发现引用它的计划任务或常驻进程；2026-12-20 已将该本地覆盖改为 `enabled=false`（仓库内 base 本来就是 false）。单机小样本、尚无独立人工签字、R5 仍有 Temp 边界，自动查杀会放大误杀风险。
- **v1 PowerShell 旧规则源未改。** 本轮只修改 v2 的 Python 规则引擎（`core/rules_win.py`）；`computer/Sysmon-Collector.ps1` 属 v1 历史套件，不在本次 v2 回归范围内。

### 仍存在的覆盖边界

- R5 仍排除 `AppData\Local\Temp`、`Windows\Temp`、`Downloads`；盘根 Temp 的 `.dll`/`.ps1` 仍不报 R5（分别依赖 R7/后续 AMSI/行为链）。
- R3 裸 `curl` GET/HEAD 不再告警；R19 对 System32 与已知沙箱运行时的 `Image is replaced` 降噪，锁定/herpaderping/hollowing 仍告警。
- 无真实 Office/RDP/恶意载荷；R8/R9/R10/R12/R18 仍只有合成样本。

## 隐私与安全发现

- 真实背景采集中发现自动化命令在命令行明文携带 GitHub token（`Authorization: Bearer ...`）；数据集已脱敏为 `<REDACTED>`，评测输出不含原始 token。
- 该 token 仍可能留存于本机 Sysmon 事件日志、自动化配置或 shell 历史。**建议立即轮换/撤销该 GitHub 凭据**，并把自动化改为使用环境变量或凭据管理器，避免在进程命令行中传递令牌。
- 真实遥测集保存在仓库外，不应提交到公开仓库；仓库只保留采集脚本、合成 smoke 集和本说明。

## 复现

```powershell
# 1) 采集一段真实背景（先清空个人活动，再用临时浏览器配置）
python tools\capture_sysmon_dataset.py start --state <dataset>\capture.json
# ... 运行受控工作负载 ...
python tools\capture_sysmon_dataset.py stop --state <dataset>\capture.json `
  --out <dataset>\benign.jsonl --label benign --scenario my-benign --include-all

# 2) 运行无害变体模拟并生成带 marker 的恶意类样本
powershell -NoProfile -ExecutionPolicy Bypass -File tools\Invoke-SafeDatasetScenarios.ps1 `
  -DatasetDir <dataset>

# 3) 合并后评估
python tools\eval_rules.py --dataset <dataset>\aegis-lab-dataset.jsonl `
  --out <deliverables>\aegis-eval-real-lab.json --markdown <deliverables>\aegis-eval-real-lab.md
```

## 使用限制

- 单机、单日、小样本；标签是受控场景标签，不是独立人工审阅的大规模基准。
- 无真实 Office/RDP/恶意载荷；R8/R9/R10/R12/R18 仍只有合成样本。
- 不能把这些数字外推为生产环境的误报率或检出率；下一步需要多机、24h/7d 采集和独立人工复核。
