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

## 当前结果（同一规则引擎，离线回放）

数据文件：`G:\05_Development\datasets\aegis-lab-20261219\aegis-lab-dataset.jsonl`  
结果文件：`G:\05_Development\deliverables\aegis-eval-real-lab.json` 与 `.md`

| 指标 | 数值 |
| --- | ---: |
| TP / FP / TN / FN | 11 / 26 / 771 / 5 |
| Precision | 29.73% |
| Recall | 68.75% |
| Specificity | 96.74% |
| FPR | 3.26% |
| F1 | 41.51% |
| Accuracy | 96.19% |

### 真实良性背景中的误报（26）

| 规则 | 数量 | 实际来源 |
| --- | ---: | --- |
| R3 | 13 | 本机自动化/监控脚本合法调用 `curl` 访问 GitHub API |
| R19 | 11 | Doubao 沙箱向 `pwsh`/`curl` 注入/替换映像，Sysmon 报告 “Image is replaced” |
| R2 | 2 | DeepSeek Harness 的 PowerShell 包装命令，脚本文本中出现 `-WindowStyle Hidden` 等字符串 |

### 漏报（5）

| 场景 | 期望规则 | 结果 |
| --- | --- | --- |
| PowerShell 使用 `-e` 别名 | R2 | 未命中（已知变体盲区） |
| `Invoke-RestMethod -OutFile` | R3 | 未命中（只覆盖 `Invoke-WebRequest`/`curl` 等） |
| `reg.exe add` 写 Run 键 | R4 | 未命中（规则要求 `reg\s+add.*\\Run`，带 `.exe`/空格形态漏掉） |
| 向 `D:\Temp` 写入可执行文件 | R5 | 未命中（需要核对路径白名单/排除条件） |
| `winrs -r:` 远程执行命令行 | R13 | 未命中（只覆盖其他远程执行形态） |

已知变体、规则误报和采集边界都应由后续规则修改逐项验证，不能只看整体 recall。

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
