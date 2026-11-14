# VM 验证手册（Hyper-V + ART/EICAR）

> 状态：**套件已准备，未执行真实 VM 验证**（本次没有启用 Hyper-V、没有重启、没有下载 ISO、没有跑 `-Apply`）。
> 本机是 Windows 11 Pro（开发机，不是 VM），下面的"本机实测"只是**只读体检**结果。
>
> **安全红线**：只用 **EICAR 标准测试串**（无害）和 **ART 风格技术手法**（无害命令），
> **不使用、不下载、不执行任何真实恶意样本**；所有 `-Apply` 只允许在 **VM 快照内**做。

---

## 0. 一句话结论

`tools/VM-Validation/` 里三件套负责"VM 验证"的准备与执行：

| 脚本 | 作用 | 默认行为 | 会改系统吗 |
| :--- | :--- | :--- | :--- |
| [`Check-VMReadiness.ps1`](../tools/VM-Validation/Check-VMReadiness.ps1) | Hyper-V/CPU/磁盘/ISO/重启需求体检 | 只读检查 | **不会**（只调用查询命令） |
| [`Invoke-ARTValidation.ps1`](../tools/VM-Validation/Invoke-ARTValidation.ps1) | T1218.010 / T1053.005 / T1059.001 无害技术验证 + Sysmon→Aegis 告警 | **干跑** | 干跑不会；`-Apply` 会建临时任务并删除 |
| [`Invoke-EICARCheck.ps1`](../tools/VM-Validation/Invoke-EICARCheck.ps1) | EICAR 标准测试串验证 Defender + Sysmon/Aegis 可见性 | **干跑** | 干跑不会；`-Apply` 会写一个 EICAR 文件并删除 |

等待用户批准的事情只有两件：**在 BIOS 打开 VT-x/AMD-V**（见第 2 节）和
**启用 Hyper-V + 重启**（见第 3 节）。核心命令写在本手册里，但**本次没有执行**。

---

## 1. 本机只读体检结果（2026-11-14，开发机，非 VM）

命令（只读）：

```powershell
powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Check-VMReadiness.ps1
```

结果摘录（退出码 1 = 存在阻塞项）：

| 检查 | 结果 | 说明 |
| :--- | :--- | :--- |
| 管理员权限 | ✅ 通过 | 当前是管理员 |
| Windows 版次 | ✅ 通过 | Windows 11 Pro（EditionID=Professional），支持 Hyper-V |
| Windows 版本号 | ℹ️ 信息 | 10.0.26200 |
| **Hyper-V 功能** | ⏳ 待启用 | `Microsoft-Hyper-V-All` = **Disabled**（需批准后启用+重启） |
| Hyper-V 监控程序组件 | ⏳ 待启用 | `Microsoft-Hyper-V-Hypervisor` = Disabled |
| **CPU 固件虚拟化（VT-x/AMD-V）** | ❌ **阻塞** | `VirtualizationFirmwareEnabled=False`；`systeminfo` 也显示 "Virtualization Enabled In Firmware: No" |
| SLAT / VM Monitor Mode | ✅ 通过 | 支持（说明 CPU 本身具备虚拟化扩展） |
| 虚拟机监控程序运行状态 | ⏳ 待启用 | `HypervisorPresent=False`（未运行） |
| hypervisorlaunchtype | ℹ️ 信息 | 未显式设置（默认 auto） |
| 挂起重启 | ✅ 通过 | 当前无挂起重启 |
| 磁盘（默认 `C:\VMs`） | ❌ 阻塞 | C: 仅剩 46.7 GB < 60 GB 默认阈值 |
| 磁盘（`-VmPath G:\VMs`） | ✅ 通过 | G: 剩 861.8 GB（**建议 VM 放 G:**） |
| Windows 安装 ISO | ⚠️ 警告 | 未指定 `-IsoPath`（本套件不下载 ISO） |
| Hyper-V PowerShell 模块 | ⏳ 待启用 | 未安装（随功能启用后出现） |
| Sysmon 服务 | ✅ 通过 | Sysmon64 Running |
| Aegis 检测器 | ✅ 通过 | `computer\Sysmon-Collector.ps1` 存在 |

**两个阻塞项的含义**：

1. **固件虚拟化没开**（最关键）：i3-10105 支持 VT-x，但 BIOS/UEFI 里没启用。
   **仅重启不能解决**，必须进 BIOS 打开 Intel Virtualization Technology（VT-x）。
   在没打开之前，即使启用了 Hyper-V 功能，VM 也可能无法启动（会报 hypervisor 相关错误）。
2. **默认磁盘阈值不足**：C: 只剩 46.7 GB，不满足默认 60 GB 余量；把 VM 指到 G: 即可
   （`-VmPath G:\VMs`）。

> 这份结论只代表 **2026-11-14 这台开发机**；换机器请重跑 `Check-VMReadiness.ps1`。

---

## 2. 第 1 步：BIOS 打开 VT-x（需要用户物理操作 + 重启）

> ⚠️ 这一步必须由**用户本人**在开机自检时进 BIOS/UEFI 完成；任何脚本/远程操作都代替不了。

1. 关机 → 开机时按 Del/F2/F12（视主板而定）进 BIOS/UEFI；
2. 找到 `Advanced → CPU Configuration`（或 `Security → Virtualization`）：
   - Intel 平台：**Intel Virtualization Technology（VT-x）** → Enabled
   - 如有 **VT-d / Intel Virtualization Technology for Directed I/O** → 建议 Enabled
3. 保存退出（F10）；
4. 进入 Windows 后复核：

```powershell
systeminfo | Select-String 'Virtualization Enabled In Firmware'   # 应为 Yes
Get-CimInstance Win32_Processor | Select-Object VirtualizationFirmwareEnabled  # 应为 True
```

---

## 3. 第 2 步：启用 Hyper-V（**需要重启**，等用户批准后再执行）

> 下面命令**本次没有执行**。执行前请确认：用户已批准、已保存工作、可接受重启。

```powershell
# 管理员 PowerShell
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart
# 重启（或 Done 之后手动重启）
Restart-Computer
```

重启后复核：

```powershell
powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Check-VMReadiness.ps1 -VmPath G:\VMs
# 期望：Hyper-V 功能=PASS、HypervisorPresent=True、无阻塞
Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All   # State=Enabled
Get-Module -ListAvailable Hyper-V                                       # 模块出现
```

注意事项：

- 启用 Hyper-V 后宿主会运行 hypervisor，**VMware/VirtualBox 等第三方虚拟化会受影响**
  （如需并存要单独配置，不在本手册范围）；
- 启用/关闭 Hyper-V 都属于**系统级变更**，必须用户明确同意；
- 若启用后 `HypervisorPresent` 仍为 False：先回到第 2 节确认 VT-x，再检查
  `bcdedit /enum {current}` 的 `hypervisorlaunchtype`（应不是 off）。

---

## 4. 第 3 步：创建测试 VM（断网 + 快照）

> 前置：第 2/3 步完成，`Get-VM` 可用；ISO 已由用户从 **Microsoft 官方渠道**获取
> （本套件**不下载 ISO**），并用 `Check-VMReadiness.ps1 -IsoPath <路径>` 校验过。

```powershell
# 管理员 PowerShell；以下示例参数按需改
$vmName  = 'Aegis-VM-Win11'
$vmRoot  = 'G:\VMs'                    # 用空间大的盘（C: 默认不够）
$isoPath = 'G:\iso\Win11_24H2.iso'     # 用户自己准备

New-Item -ItemType Directory -Path (Join-Path $vmRoot $vmName) -Force | Out-Null

# 1) 建 VM（Generation 2；默认不创建网卡 = 断网）
New-VM -Name $vmName -Generation 2 -MemoryStartupBytes 4GB `
    -NewVHDPath (Join-Path $vmRoot "$vmName\disk.vhdx") -NewVHDSizeBytes 80GB
Set-VMProcessor -VMName $vmName -Count 2
Set-VMMemory -VMName $vmName -DynamicMemoryEnabled $true -MinimumBytes 2GB -MaximumBytes 8GB

# 2) 挂 ISO 并从光驱启动（Windows 11 需要 Secure Boot + vTPM）
Add-VMDvdDrive -VMName $vmName -Path $isoPath
Set-VMFirmware -VMName $vmName -FirstBootDevice (Get-VMDvdDrive -VMName $vmName) -EnableSecureBoot On
Set-VMKeyProtector -VMName $vmName -NewLocalKeyProtector
Enable-VMTPM -VMName $vmName

# 3) 确认断网（不添加网络适配器；如已添加则删除）
Get-VMNetworkAdapter -VMName $vmName -ErrorAction SilentlyContinue |
    Remove-VMNetworkAdapter

# 4) 启动/连接
Start-VM -Name $vmName
vmconnect.exe localhost $vmName
```

**网络策略（二选一）**：

- **推荐：断网** —— 不加任何网络适配器；VM 内无外网、无局域网（最干净）；
- **仅主机** —— 只在宿主与 VM 间通信：`New-VMSwitch -Name 'AegisHostOnly' -SwitchType Internal`，
  然后 `Add-VMNetworkAdapter -VMName $vmName -SwitchName 'AegisHostOnly'`。
  **不要**创建 External 交换机、不要做 NAT，确保 VM 不能上外网。

装好 Windows 后，在 VM 内安装 Aegis（或用安装包/共享介质拷入）：

```powershell
# VM 内，管理员 PowerShell（路径按实际拷入位置）
powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1
# 确认 VM 内：Sysmon64 Running、检测器存在、告警文件可写
Get-Service Sysmon64
Test-Path C:\Ops\computer\Sysmon-Collector.ps1
```

装好后**先打快照再做任何验证**：

```powershell
Checkpoint-VM -Name $vmName -SnapshotName ('pre-test-' + (Get-Date -Format 'yyyyMMdd-HHmm'))
Get-VMSnapshot -VMName $vmName | Format-Table Name,CreationTime
```

---

## 5. 套件命令速查

### 5.1 就绪检查（只读，随便跑）

```powershell
# 默认：C:\VMs 且要求 >= 60 GB
powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Check-VMReadiness.ps1

# 指定 ISO / VM 目录 / 阈值 / 机器可读 JSON（JSON 只写你给的路径）
powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Check-VMReadiness.ps1 `
    -IsoPath G:\iso\Win11_24H2.iso -VmPath G:\VMs -MinFreeGB 60 `
    -JsonPath C:\Logs\reports\vm-readiness.json
```

退出码：`0` = 无阻塞（仍可能"待启用+警告"）；`1` = 存在阻塞项（如固件虚拟化关闭）。

### 5.2 ART 技术验证（默认干跑）

```powershell
# 干跑（本机已实测）：只打印计划，不执行、不建任务、不建临时目录
powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Invoke-ARTValidation.ps1

# 真正执行（**只在 VM 快照内**）：建临时任务 → 触发 → 抓 Sysmon/Aegis → 清理
powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Invoke-ARTValidation.ps1 -Apply
```

参数：`-WorkRoot`（默认 `%TEMP%\aegis-art-<时间戳>`，`-Apply` 时必须位于 `%TEMP%` 下）、
`-ReportDir`（默认 `C:\Logs\reports`）、`-BenignDll`（T1218.010 自备无害 DLL）、
`-WaitSeconds`、`-CollectMinutes`、`-Marker`、`-KeepWorkDir`。

三个技术（全部无害、不联网、不落持久化）：

| 技术 | 动作 | 预期 Sysmon | 预期 Aegis 规则 |
| :--- | :--- | :--- | :--- |
| T1218.010 | `regsvr32 /i:` 指向无害 DLL（默认系统自带 `zipfldr.dll` 的无害 `/i:` 调用；可 `-BenignDll` 自备） | EID 1（regsvr32 进程创建） | **R14 代理执行（系统白名单程序）** |
| T1053.005 | `schtasks /create` 一个测试任务（`cmd /c echo 标记`），随后删除 | EID 1（schtasks 命令行） | **R4 持久化注册行为** |
| T1059.001 | `powershell -EncodedCommand`（只 `Write-Output` 标记） | EID 1（含 -EncodedCommand） | **R2 编码或混淆的命令行** |

输出：`C:\Logs\reports\art-validation-<时间戳>.md/json`，包含每步命令/输出、
窗口内 Aegis 告警、命中规则、相关 Sysmon 事件、清理结果。

### 5.3 EICAR 可见性检查（默认干跑）

```powershell
# 干跑：不写任何文件
powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Invoke-EICARCheck.ps1

# 执行（只在 VM/隔离环境）：写 EICAR 文件 → 观察 Defender 检出 + Sysmon FileCreate → 删除
powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Invoke-EICARCheck.ps1 -Apply
```

参数：`-WorkRoot`、`-ReportDir`、`-TimeoutSeconds`（默认 20）、`-CollectMinutes`、`-KeepFile`。

预期结果：

- **Defender 检出**：EICAR 文件被实时防护隔离/删除（`Get-MpThreatDetection` 有记录）；
- **Sysmon 可见**：EID 11（FileCreate）出现该文件路径；
- **Aegis 告警：通常为 0** —— EICAR 只是文件创建，不是恶意行为，**没有规则命中属预期**，
  不要把它当失败。

> EICAR 是反病毒行业标准无害测试串（68 字节，不含可执行代码）。本手册**不复述完整串**，
> 脚本内用分段拼装，避免文档本身被静态扫描误报。

---

## 6. 证据采集（验证后立刻做）

```powershell
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$ev = "C:\Logs\reports\vm-evidence-$stamp"
New-Item -ItemType Directory -Path $ev -Force | Out-Null

# 1) 套件报告（ART / EICAR / 就绪检查）
Copy-Item C:\Logs\reports\art-validation-*.md   $ev -ErrorAction SilentlyContinue
Copy-Item C:\Logs\reports\art-validation-*.json $ev -ErrorAction SilentlyContinue
Copy-Item C:\Logs\reports\eicar-check-*.md      $ev -ErrorAction SilentlyContinue
Copy-Item C:\Logs\reports\eicar-check-*.json    $ev -ErrorAction SilentlyContinue
Copy-Item C:\Logs\reports\vm-readiness.json     $ev -ErrorAction SilentlyContinue

# 2) Aegis 告警（VM 内 C:\Logs）
Copy-Item C:\Logs\Sysmon-Alerts.jsonl $ev -ErrorAction SilentlyContinue

# 3) Sysmon 事件导出（原始 evtx + 最近事件 CSV）
wevtutil epl Microsoft-Windows-Sysmon/Operational "$ev\Sysmon-Operational.evtx"
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 2000 -ErrorAction SilentlyContinue |
    Export-Csv "$ev\sysmon-recent.csv" -NoTypeInformation -Encoding UTF8

# 4) 环境与清理证据
systeminfo > "$ev\systeminfo.txt"
(Get-VM | Format-List * | Out-String) > "$ev\hyperv-vms.txt"
Get-VMSnapshot -VMName 'Aegis-VM-Win11' | Format-Table Name,CreationTime | Out-String > "$ev\snapshots.txt"
schtasks /query /fo LIST | Select-String 'AegisART' | Out-String > "$ev\schtasks-leftover.txt"

# 5) 哈希清单（防止证据被改）
Get-ChildItem $ev -File | Get-FileHash -Algorithm SHA256 |
    Select-Object Hash,Path | Export-Csv "$ev\_sha256.csv" -NoTypeInformation -Encoding UTF8
```

> 证据目录建议**只放 VM 内产物**；不要把 EICAR 文件拷出 VM；截图（vmconnect 窗口）
> 另存为 PNG 一并放入。

---

## 7. 清理与回滚

```powershell
# 1) 确认没有残留计划任务（ART 会自己删；这里兜底）
schtasks /query /tn "AegisART-T1053-*" 2>$null

# 2) 清理临时目录（干跑不会创建；-Apply 失败时兜底）
Remove-Item "$env:TEMP\aegis-art-*" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "$env:TEMP\aegis-eicar-*" -Recurse -Force -ErrorAction SilentlyContinue

# 3) 若保留了 EICAR 文件（-KeepFile），先删掉
Get-ChildItem C:\ -Recurse -Filter 'eicar-test.com' -ErrorAction SilentlyContinue |
    Remove-Item -Force

# 4) 回滚 VM 到测试前快照（推荐，最干净）
Restore-VMSnapshot -VMName 'Aegis-VM-Win11' -Name 'pre-test-<时间戳>' -Confirm:$false
Start-VM -Name 'Aegis-VM-Win11'

# 5) 不再需要 VM 时（不可逆，先确认证据已拷出）
# Stop-VM -Name 'Aegis-VM-Win11' -TurnOff
# Remove-VM -Name 'Aegis-VM-Win11' -Force
# Remove-Item 'G:\VMs\Aegis-VM-Win11' -Recurse -Force
# Remove-VMSwitch -Name 'AegisHostOnly' -Force   # 仅主机交换机按需删
```

注意：Defender 的**检测历史不要清**（那是系统安全状态，清了反而破坏证据）。

---

## 8. 验收清单（P2/真实样本 VM 验证）

| # | 项 | 通过标准 | 证据 |
| ---: | :--- | :--- | :--- |
| 1 | 环境就绪 | `Check-VMReadiness.ps1 -VmPath G:\VMs` 无阻塞 | JSON/截图 |
| 2 | Hyper-V 启用 | `Get-WindowsOptionalFeature` = Enabled、`HypervisorPresent=True` | 输出 |
| 3 | VM 断网 | 无 External 交换机、VM 内 `Test-NetConnection 8.8.8.8` 失败 | 截图 |
| 4 | VM 内有 Aegis | VM 内 `Get-Service Sysmon64` = Running、检测器存在 | 输出 |
| 5 | ART 干跑 | 报告 `art-validation-*.md` 显示 3 步 `dry-run`、未执行 | 报告 |
| 6 | ART 执行（VM） | 报告显示 3 步 `executed`，且窗口内命中 **至少 1 条**（R14/R4/R2） | 报告 + 告警 |
| 7 | Sysmon 可见 | 报告中 Sysmon 相关事件数 ≥ 1 | 报告 |
| 8 | EICAR | Defender 检出=True；Sysmon FileCreate 可见；Aegis 无规则告警（预期） | 报告 |
| 9 | 清理 | 无 `AegisART` 任务残留、无临时目录、EICAR 文件不存在 | 输出 |
| 10 | 回滚 | VM 已恢复到测试前快照 | 快照列表 |

---

## 9. 限制与诚实声明

| 项目 | 状态 | 说明 |
| :--- | :--- | :--- |
| **真实 VM 验证** | ❌ **未做** | 本次只准备套件并做本机只读体检/干跑；`-Apply` 未执行 |
| Hyper-V 启用 | ❌ 未做 | 需用户批准；且当前 **VT-x 未开启**，不先在 BIOS 打开则无法启动 VM |
| ISO | ❌ 未准备 | 需用户从官方渠道获取；本套件只检查、不下载 |
| ART 的"无害 DLL" | ⚠️ 近似实现 | ART 官方自编译无害 DLL；本套件默认用系统自带 `zipfldr.dll` 的 `/i:` 无害调用（与仓库既有 `tools/Test-AttackTechniques.ps1` 一致），也可 `-BenignDll` 指定自备 |
| EICAR 的 Aegis 告警 | ℹ️ 预期为 0 | EICAR 不是恶意行为；本检查验证的是"可见性"，不是"规则命中" |
| 第三方杀软 | ⚠️ 可能干扰 | 360 等接管时 Defender 可能不工作，检测结果以实际来源为准 |
| 检测覆盖 | ⚠️ 有限 | 只覆盖 3 个技术；Sysmon 配置/白名单/时间窗都会影响结果 |
| 真实恶意样本 | ❌ 明确不做 | 本套件只用 EICAR/ART；不承诺查杀真实木马 |
| 网络隔离 | ⚠️ 需人工确认 | 脚本查不出 VM 是否真断网；断网靠创建 VM 时的配置（第 4 节） |
| 回滚 | ✅ 快照 | 唯一可靠的清理方式；测试前必须打快照 |

---

## 10. 与 P2/平台文档的关系

- 本手册只负责 **Hyper-V + Windows VM 内的真实样本验证**；
- macOS/Linux 适配器的验证方式分别见
  [`docs/platforms/linux.md`](platforms/linux.md)、[`docs/platforms/macos.md`](platforms/macos.md)，
  本套件不涉及跨平台真机；
- 跨平台分级与 Tier 定义见 [`docs/跨平台改造方案.md`](跨平台改造方案.md)。
