# CIV 测试样本模拟器 — 说明

> **一句话**：CIV（Computer Immunodeficiency Virus）测试样本模拟器是一个**良性、可清理、带多重护栏的“测试对手”**：只产生“像恶意软件”的 Sysmon 事件，用来验证 Aegis 的检测链路；**它不是恶意软件，也不具备任何真实恶意能力。**

- 代码位置：`tests/civ/CIV-Simulator.ps1`（运行体）、`tests/civ/New-CIVConfig.ps1`（生成沙箱材料）
- 测试：`tests/CIV-Simulator.Tests.ps1`（Pester 3.4，10 项）
- 适用：**已授权的隔离测试机 / 演练环境**，Windows 10/11 + PowerShell 5.1 + Sysmon。
- **禁止**在生产机、他人机器或未授权环境运行。

---

## 1. 它是什么 / 不是什么

### 1.1 是什么

CIV 是本项目红队验证用的 **test adversary（测试对手）**：它模拟攻击链的“行为外观”，让 Aegis 的 Sysmon 采集、规则引擎、告警输出得到一次可控的端到端验证。

允许的测试动作（全部无害、可回滚）：

| 动作 | 实现 | 目的 |
| :--- | :--- | :--- |
| HKCU 测试键 | `HKCU:\Software\AegisCIVTest\<stamp>`（**不是** Run 自启动） | 验证注册表事件采集/关联 |
| 测试文件 | `C:\Ops\tests\civ\artifacts\CIV-*.txt` | 验证文件事件与清理 |
| `T1218-regsvr32` | `regsvr32 /s /u /n /i:civ-test C:\Windows\System32\kernel32.dll` | 触发 R14（代理执行） |
| `T1053-schtasks` | 在 `\AegisCIVTest\` 下创建测试任务，**5 秒内删除** | 触发 R4（持久化注册行为） |
| `T1059-powershell` | `powershell -EncodedCommand <仅打印固定标记的 base64>` | 触发 R2（编码命令行） |

### 1.2 不是什么（硬边界）

脚本中**不存在**以下能力，也不允许在后续修改中加入：

- ❌ 持久化驻留（Run/RunOnce、服务安装、登录自启、长期计划任务）
- ❌ 任何网络通信（HTTP/HTTPS/DNS/Socket/下载/回连）
- ❌ 文件加密、勒索、删除用户文件
- ❌ 凭据窃取、LSASS 访问、键盘记录
- ❌ 提权、UAC 绕过、Defender/AMSI 绕过、EDR 规避
- ❌ 自我复制、传播、蠕虫、加壳、混淆、反调试
- ❌ 修改 Aegis 生产脚本或系统安全配置

> 设计原则：**任何一项做不到或超范围，就删掉该能力**。宁可少一个场景，也不引入真实危害。

---

## 2. 五分钟上手

### 2.1 生成沙箱材料（只创建者运行一次）

```powershell
# 在测试机上（普通用户即可；创建计划任务场景建议管理员）
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ\New-CIVConfig.ps1 -Force
```

生成物（均在 `C:\Ops\tests\civ\`，不要提交）：

| 文件 | 作用 | ACL |
| :--- | :--- | :--- |
| `sandbox.marker` | 内容必须严格为 `AUTHORIZED`，否则模拟器拒绝运行 | 当前用户可读写 |
| `civ-config.json` | 允许场景/固定路径/最大运行秒数 | 只读（当前用户/SYSTEM） |
| `civ-config.sig` | 对 config **原始字节**的 HMAC-SHA256（小写 hex） | 只读 |
| `civ-key.dpapi` | 32 字节 HMAC 密钥，Windows DPAPI（CurrentUser）保护 | 只读 |
| `artifacts\` | 测试文件目录 | 当前用户可写 |

`New-CIVConfig.ps1` 会同时收紧 `C:\Ops\tests\civ\` 的 ACL：去掉继承，仅当前用户可写；配置/签名/密钥仅当前用户与 SYSTEM 可读。

> **测试隔离（重要）**：Pester 测试使用 `-TestMode -TestRoot <临时目录>`，把 marker/config/HMAC 密钥/日志/artifacts
> 全部写在 `%TEMP%\AegisCIV-Tests-*` 下，测试结束自动删除；**不会在仓库目录生成任何密钥或动态产物**。
> `-TestMode` 仅用于测试：它要求目录位于系统临时目录且目录名以 `AegisCIV-` 开头，正常使用不要带此参数。

### 2.2 运行模拟器

```powershell
# 基础动作（HKCU 测试键 + 测试文件），不触发进程类规则
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ\CIV-Simulator.ps1

# 三个红队场景（逗号分隔，最多 3 个）
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ\CIV-Simulator.ps1 `
  -Scenario T1218-regsvr32,T1053-schtasks,T1059-powershell

# 用完清理（删除测试键/计划任务/测试文件；日志保留）
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ\CIV-Simulator.ps1 -Cleanup
```

### 2.3 验证检测（可选）

模拟器运行后，让 Aegis 采集最近几分钟事件即可看到命中：

```powershell
# 只读采集一次；-OutFile 指向测试目录，避免污染生产告警日志
computer\Sysmon-Collector.ps1 -Once -Minutes 5 -Quiet -OutFile C:\Ops\tests\civ\artifacts\CIV-demo-alerts.jsonl
Get-Content C:\Ops\tests\civ\artifacts\CIV-demo-alerts.jsonl |
  ForEach-Object { $_ | ConvertFrom-Json } |
  Where-Object { $_.rule -in @('R2','R4','R14') } |
  Select-Object ts,rule,image,parent,cmdline,detail
```

预期：

| 场景 | Sysmon 事件 | Aegis 规则 |
| :--- | :--- | :--- |
| `T1218-regsvr32` | EID 1：`regsvr32.exe` 命令行含 `/i:` | **R14** 代理执行（系统白名单程序） |
| `T1053-schtasks` | EID 1：`schtasks.exe /Create ...` | **R4** 持久化注册行为 |
| `T1059-powershell` | EID 1：`powershell.exe -EncodedCommand ...` | **R2** 编码或混淆命令行 |
| 基础动作（HKCU 非 Run 键） | EID 13（若 Sysmon 配置覆盖） | 不触发 R16（**刻意**：不允许持久化） |

> **实测提示（2026-11-14）**：`T1218-regsvr32` 与 `T1053-schtasks` 能稳定命中 **R14 / R4**；
> `T1059-powershell` 的 Sysmon 事件确实产生（父进程=模拟器、命令行含 `-EncodedCommand`），
> 但会被 Aegis 免疫耐受白名单中的 `processNames: powershell` 在规则引擎之前压制，
> 因此现场演示**通常看不到 R2 告警**。这是 `computer/immune-tolerance.json` 的现状
> （属于 Aegis 白名单设计问题），**不是模拟器失败**；本次未修改生产白名单。
> 若需验证 R2 规则本身，用 `computer\Sysmon-Collector.ps1 -SelfTest`（合成事件不经过白名单）。

> 注意：R2/R4/R14 的命中依赖 `Sysmon-Collector.ps1` 采集到对应 **进程创建事件** 的时间窗；若时间窗没覆盖到，调大 `-Minutes` 或重跑。

---

## 3. 安全护栏（实现细节）

### 3.1 护栏 1：沙箱标记（第一优先）

- 检查 `C:\Ops\tests\civ\sandbox.marker` 是否存在且内容**严格等于** `AUTHORIZED`（允许末尾空白）。
- 不满足 → 写 `C:\Logs\CIV-Simulator.log` 说明拒绝原因，**退出码 2，不做任何动作**。
- 该检查发生在读取配置、创建任何测试对象之前；这是“误运行”的第一道闸门。

### 3.2 护栏 2：配置 HMAC 签名

- `New-CIVConfig.ps1` 用随机 32 字节密钥对 `civ-config.json` 的**原始字节**计算 HMAC-SHA256，写 `civ-config.sig`（小写 hex）。
- 密钥用 Windows DPAPI（CurrentUser，附加固定 entropy）保护为 `civ-key.dpapi`。
- 模拟器启动时：DPAPI 解密密钥 → 对 config 原始字节重算 HMAC → 常数时间比较签名。
- 校验失败（配置被改、签名被改、密钥不属于当前用户、文件缺失）→ 写日志 → **清理自身可能留下的测试痕迹 → 退出码 3**。
- 校验通过后还会检查语义：版本=1、`test_root`、`allowed_hive=HKCU`、`system32_dir`、`max_seconds` 1..30、允许场景 ≤3 且必须是三个固定场景之一。

### 3.3 护栏 3：“设计性致命 BUG”（硬超时 + 目标白名单）

- `-MaxSeconds` 默认 30，**强制钳制在 1..30**（配置里的 `max_seconds` 还可以更严格地收紧它）。
- 启动即计算绝对截止时间；在基础动作、每个场景前后、停留结束时都检查：
  - 一旦到达截止时间 → 写“无条件自我终止（设计性致命 BUG）” → 清理测试痕迹 → **退出码 124**。
  - 子进程（`regsvr32`/`powershell`）最多等待 5 秒，超时只结束该测试子进程；`schtasks` 为同步快速命令。
- 所有写操作前用 `Assert-TestTarget` 校验目标：
  - 文件必须在 `C:\Ops\tests\civ\` 下；
  - 注册表必须 `HKCU:\Software\AegisCIVTest*` 且**不含 Run**；
  - 计划任务必须在 `\AegisCIVTest\` 下；
  - System32 目标仅允许 `.dll`。
- 任何非测试目标 → **退出码 2**（先清理再退出）。

### 3.4 护栏 4：配置 ACL（有限保护，诚实说明）

- `New-CIVConfig.ps1` 用 `icacls` 收紧：
  - `C:\Ops\tests\civ\`：`/inheritance:r`，仅当前用户 `(OI)(CI)F`，SYSTEM `(OI)(CI)R`；
  - `civ-config.json` / `civ-config.sig` / `civ-key.dpapi`：当前用户 `R`、SYSTEM `R`；
  - `sandbox.marker`：当前用户 `F`（测试要切换授权状态）。
- **做不到“绝对不可改”**：
  - 同一登录用户是文件所有者，可以改 ACL/所有权；
  - 管理员可以绕过；
  - DPAPI CurrentUser 无法防御同一用户；
  - 因此这是“防误操作/防非授权用户”的**深度防御**，不是防篡改硬件。

### 3.5 护栏 5：可清理

- 所有测试动作集中在 `Invoke-CIVCleanup` 可覆盖的范围内：
  - 删除 `HKCU:\Software\AegisCIVTest` 整棵子树（**只有**这一个注册表位置）；
  - 删除 `\AegisCIVTest\` 下以 `CIV-` 开头的计划任务；
  - 删除 `C:\Ops\tests\civ\artifacts\CIV-*` 测试文件。
- 正常退出、超时自毁、配置失败、目标越界、未预期错误都会先调用清理再退出。
- `-Cleanup` 模式：需要沙箱标记（防误删），但**允许配置签名失效**（否则配置损坏后无法清理）；此时只删除白名单内的测试痕迹，并写日志说明。

### 3.6 退出码

| 退出码 | 含义 |
| ---: | :--- |
| 0 | 正常结束（动作完成并已清理）或 `-Cleanup` 结束 |
| 2 | 安全护栏拒绝（无 marker / 非测试目标 / 未授权场景 / 场景超限） |
| 3 | 配置/签名校验失败（已中止并清理） |
| 4 | 未预期错误（已中止并清理） |
| 124 | 到达最大运行时间，无条件自我终止（已清理） |

---

## 4. 日志

- 路径：`C:\Logs\CIV-Simulator.log`（UTF-8，追加写）。
- 格式：`[yyyy-MM-ddTHH:mm:ss.fff] [LEVEL] message`，LEVEL 包括 `INFO/WARN/ERROR/SAFETY/SCENARIO/CLEANUP`。
- 每次运行包含：启动参数（PID/用户/场景/最大秒数）→ 护栏结果 → 每个动作/场景的开始与结束 → 清理明细 → 退出原因。
- `New-CIVConfig.ps1` 也会写 `[setup]` 行，记录 ACL 结果。
- 日志本身**不含密钥/密文**；不要提交日志（可能包含主机名/用户）。

---

## 5. 红队验证场景说明

### 5.1 `T1218-regsvr32`

- 命令：`regsvr32.exe /s /u /n /i:civ-test C:\Windows\System32\kernel32.dll`
- 为什么选 `kernel32.dll`：它没有 `DllInstall`/`DllRegisterServer` 导出，`regsvr32` 只会加载后失败退出（`/s` 静默），**不会真的注册/反注册任何系统组件**；同时进程创建事件足以触发 R14。
- `/u` 表示反注册方向，进一步降低副作用；无网络、无落盘。

### 5.2 `T1053-schtasks`

- 在 `\AegisCIVTest\` 下创建 `CIV-<时间戳>-<pid>` 任务，动作 `cmd.exe /c exit 0`，计划时间设在 1 小时后；创建成功后 **5 秒内删除**。
- 因计划时间在未来且任务已删除，**任务不会被执行**；`-Cleanup` 可兜底删除。
- 创建根任务文件夹通常需要管理员权限；非管理员运行时该场景会记录失败并继续（不会中断其他安全流程）。

### 5.3 `T1059-powershell`

- 生成 `powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand <base64>`；
- base64 解码后**只有**一句 `Write-Output "[CIV] T1059 marker: benign analytics test only"`，无下载、无反射加载、无文件/网络操作。
- 目的：触发 R2（编码命令行）并验证父子进程链。
- **实测限制**：Aegis 的 `immune-tolerance.json` 把 `powershell` 放进 `processNames`，采集器在规则前先做白名单压制，因此现场**不会看到 R2 告警**；这属于 Aegis 白名单现状（建议后续把 EDR 自身白名单从“进程名”收窄为“脚本路径模式”），本次未修改生产配置。R2 规则本身可通过 `Sysmon-Collector.ps1 -SelfTest` 验证。

---

## 6. 限制与已知风险（不美化）

1. **不是安全产品**：它只是测试样本；无法防止被检测/被拦截（本来就是要被检测）。
2. **DPAPI/ACL 的边界**：同一用户或管理员可以修改 marker/config；这是刻意的“可授权可恢复”，不是防篡改。
3. **需要管理员才能完整跑 T1053**：普通用户下创建 `\AegisCIVTest\` 根任务文件夹可能失败，日志会写 WARN，其余动作仍安全。
4. **Sysmon 配置覆盖面**：本模拟器依赖 Sysmon 采集进程创建事件；HKCU 非 Run 键与 `C:\Ops\tests\civ\` 文件可能不在当前 Sysmon `FileCreate/RegistryEvent` 过滤范围内（这是刻意的低噪声配置），因此不一定产生对应事件。
5. **告警时序**：Aegis 采集器按任务周期运行，模拟器动作完成后可能还没被采集；演示时用 `-Minutes 5` 或等待下一周期。
6. **不模拟完整攻击链**：只有 3 个单点场景；不覆盖提权、横向、C2、加密等（也不应该覆盖）。
7. **同一台机器上多次运行**：日志追加、测试键/任务有唯一时间戳；并发运行未做锁，建议一次只跑一个实例。
8. **生成物是运行时材料**：`sandbox.marker`、`civ-config.json`、`civ-config.sig`、`civ-key.dpapi`、`artifacts/` **不应提交**；建议在 `.gitignore` 或本地检查中排除（本任务未改仓库根 `.gitignore`）。
9. **R2 现场告警被白名单压制**：见 §2.3/§5.3；这是 Aegis 现有白名单的覆盖问题（`processNames` 含 `powershell`），不是模拟器没产生事件。演示 R2 时请如实说明或改用 `-SelfTest`。

---

## 7. 如何彻底移除

```powershell
# 1) 清理测试痕迹（需要 marker；只删白名单内的东西）
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ\CIV-Simulator.ps1 -Cleanup

# 2) 删除生成的沙箱材料（先解锁只读 ACL）
$root = 'C:\Ops\tests\civ'
$user = "$env:USERDOMAIN\$env:USERNAME"
foreach ($f in @('sandbox.marker','civ-config.json','civ-config.sig','civ-key.dpapi')) {
    $p = Join-Path $root $f
    if (Test-Path -LiteralPath $p) { icacls.exe $p /grant:r "${user}:F" | Out-Null; Remove-Item -LiteralPath $p -Force }
}
if (Test-Path (Join-Path $root 'artifacts')) { Remove-Item (Join-Path $root 'artifacts') -Recurse -Force }

# 3) 可选：删除日志（保留则作为审计记录）
Remove-Item C:\Logs\CIV-Simulator.log -Force -ErrorAction SilentlyContinue
```

若只想停止使用但保留脚本：删除 `sandbox.marker` 即可——模拟器在没有 marker 时会拒绝运行。

---

## 8. 测试

```powershell
# 仅本文件（Pester 3.4；不使用 -Show）
Invoke-Pester -Path C:\Ops\tests\CIV-Simulator.Tests.ps1
```

覆盖（10 项）：

1. 无 marker 拒绝运行，且不产生测试痕迹；
2. HMAC 签名被篡改 → 退出码 3 + 日志；
3. 到达最大运行时间 → 退出码 124 + 清理；
4. `-Cleanup` 清理测试注册表键/计划任务/测试文件；
5. 正常运行日志完整（启动/场景/清理/结束）；
6. 未授权场景名 → 退出码 2；
7. T1218 场景只调用 System32 无害 DLL（可被 R14 观测）；
8. T1053 场景创建后 5 秒内删除，不残留任务；
9. 静态断言：无网络/加密/持久化/自复制/凭据能力；删除动作全部落在白名单；关键护栏代码存在；
10. 清理完整性：测试结束不残留临时沙箱/测试键/任务，仓库 `tests\civ` 无动态产物。

> 测试使用临时目录，不写入仓库；运行测试需要当前用户可写 `%TEMP%`，创建计划任务场景需要管理员。
> 实测（2026-11-14，Windows PowerShell 5.1 + Pester 3.4）：**10/10 通过**。

---

## 9. 交付物清单（仅这些文件）

| 文件 | 说明 |
| :--- | :--- |
| `tests/civ/CIV-Simulator.ps1` | 良性测试对手（护栏 + 3 个场景 + 清理） |
| `tests/civ/New-CIVConfig.ps1` | 生成 config / HMAC 签名 / DPAPI 密钥 / marker + ACL（正常模式） |
| `tests/CIV-Simulator.Tests.ps1` | Pester 3.4 测试（10 项，临时目录隔离） |
| `docs/CIV-测试样本说明.md` | 本文档 |

**不交付、不入库**：`sandbox.marker`、`civ-config.json`、`civ-config.sig`、`civ-key.dpapi`、`artifacts/`、任何日志。
它们要么是运行时材料，要么包含当前用户 DPAPI 密钥。
