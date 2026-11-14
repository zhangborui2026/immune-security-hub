#Requires -Version 5.1
<#
.SYNOPSIS
    Aegis VM 验证环境就绪检查（**只读**，不改任何配置、不重启、不下载）。

.DESCRIPTION
    为"真实样本 VM 验证"做前置体检：Hyper-V 功能状态/是否启用/是否需重启、
    CPU 固件虚拟化（VT-x/AMD-V）、ISO 路径（可参数）、磁盘空间、挂起重启、
    管理员权限、Windows 版次、Hyper-V 模块、现有虚拟机、Sysmon/Aegis 依赖。

    本脚本只调用**查询类**命令（Get-WindowsOptionalFeature / Get-CimInstance /
    bcdedit /enum / Get-Service / Get-Module / Get-VM），不执行
    Enable-/Disable-/Set-/New- 等任何修改命令。可以安全地随时运行。

    输出：彩色清单 + 结论；指定 -JsonPath 时额外写一份机器可读 JSON。
    退出码：0 = 无阻塞项（可以按手册继续，仍可能等待用户批准启用+重启）；
            1 = 存在阻塞项（例如固件虚拟化未开启、版次不支持、磁盘不足）。

.PARAMETER IsoPath
    Windows 安装 ISO 的路径（可选）。本套件**不下载** ISO，只检查给定路径是否可用。

.PARAMETER VmPath
    计划存放虚拟机文件的目录（默认 C:\VMs），用于检查所在磁盘的剩余空间。

.PARAMETER MinFreeGB
    VM 盘最小剩余空间（GB，默认 60；含 VHDX 增长与快照余量）。

.PARAMETER JsonPath
    可选：把检查结果写成 JSON 文件（只写你指定的路径）。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Check-VMReadiness.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Check-VMReadiness.ps1 `
        -IsoPath D:\iso\Win11_24H2.iso -VmPath D:\VMs -JsonPath C:\Logs\reports\vm-readiness.json
#>
[CmdletBinding()]
param(
    [string]$IsoPath = '',
    [string]$VmPath = 'C:\VMs',
    [int]$MinFreeGB = 60,
    [string]$JsonPath = ''
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$script:Checks = [System.Collections.Generic.List[object]]::new()
$script:BlockerCount = 0
$script:WarnCount = 0
$script:PendingCount = 0
$script:CheckedAt = (Get-Date)
$script:RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script:Collector = Join-Path $script:RepoRoot 'computer\Sysmon-Collector.ps1'

function Add-Check {
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Label,
        [Parameter(Mandatory)][ValidateSet('PASS', 'WARN', 'BLOCKER', 'PENDING', 'INFO')][string]$Status,
        [string]$Detail = '',
        [string]$Hint = ''
    )
    $script:Checks.Add([pscustomobject]@{
            id     = $Id
            label  = $Label
            status = $Status
            detail = $Detail
            hint   = $Hint
        }) | Out-Null

    $color = switch ($Status) {
        'PASS' { 'Green' }
        'WARN' { 'Yellow' }
        'BLOCKER' { 'Red' }
        'PENDING' { 'Cyan' }
        default { 'DarkGray' }
    }
    $tag = switch ($Status) {
        'PASS' { '[通过]' }
        'WARN' { '[警告]' }
        'BLOCKER' { '[阻塞]' }
        'PENDING' { '[待启用]' }
        default { '[信息]' }
    }
    Write-Host ('  {0} {1,-30} {2}' -f $tag, $Label, $Detail) -ForegroundColor $color
    if ($Hint) {
        Write-Host ('        -> {0}' -f $Hint) -ForegroundColor $color
    }
    switch ($Status) {
        'BLOCKER' { $script:BlockerCount++ }
        'WARN' { $script:WarnCount++ }
        'PENDING' { $script:PendingCount++ }
    }
}

function Get-FreeGB {
    param([Parameter(Mandatory)][string]$DriveLetter)
    try {
        $disk = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='{0}:'" -f $DriveLetter.ToUpper()) -ErrorAction Stop
        if ($disk -and $disk.Size -gt 0) {
            return [math]::Round($disk.FreeSpace / 1GB, 1)
        }
    } catch { }
    return -1
}

Write-Host ''
Write-Host '============================================================' -ForegroundColor Cyan
Write-Host '  Aegis VM 验证环境就绪检查（只读，不修改任何配置）' -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor Cyan
Write-Host ('  时间：{0}' -f $script:CheckedAt.ToString('yyyy-MM-dd HH:mm:ss'))
Write-Host ('  主机：{0}    用户：{1}' -f $env:COMPUTERNAME, $env:USERNAME)
Write-Host ('  仓库：{0}' -f $script:RepoRoot)
Write-Host ''

# ---------------------------------------------------------------- 1) 权限与系统
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
    Add-Check 'admin' '管理员权限' 'PASS' '当前进程是管理员（启用 Hyper-V 必需）'
} else {
    Add-Check 'admin' '管理员权限' 'BLOCKER' '当前不是管理员' '请以管理员身份重开 PowerShell；本检查的其余项也可能查不全'
}

$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$edition = ''
try {
    $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).EditionID
} catch { }
$productType = 1
if ($os) { $productType = [int]$os.ProductType }
$isServer = ($productType -ne 1)
$osCaption = ''
if ($os) { $osCaption = $os.Caption }
$build = [Environment]::OSVersion.Version
$supportedEdition = $isServer
if (-not $isServer -and $edition -match '^(Professional|Enterprise|Education|Pro)') {
    $supportedEdition = $true
}
if ($supportedEdition) {
    Add-Check 'os-edition' 'Windows 版次' 'PASS' ('{0}（EditionID={1}）支持 Hyper-V' -f $osCaption, $edition)
} else {
    Add-Check 'os-edition' 'Windows 版次' 'BLOCKER' ('{0}（EditionID={1}）不支持 Hyper-V' -f $osCaption, $edition) 'Hyper-V 需要 Pro / Enterprise / Education（或 Windows Server）'
}
Add-Check 'os-build' 'Windows 版本号' 'INFO' ('{0}.{1}.{2}' -f $build.Major, $build.Minor, $build.Build) ''

# ---------------------------------------------------------------- 2) Hyper-V 功能
$hvAll = $null
$hvFeatureError = ''
try {
    $hvAll = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -ErrorAction Stop
} catch {
    $hvFeatureError = $_.Exception.Message
}
if ($hvAll) {
    switch ([string]$hvAll.State) {
        'Enabled' {
            Add-Check 'hyperv-feature' 'Hyper-V 功能（Microsoft-Hyper-V-All）' 'PASS' '已启用'
        }
        'Disabled' {
            Add-Check 'hyperv-feature' 'Hyper-V 功能（Microsoft-Hyper-V-All）' 'PENDING' '未启用（等待用户批准后启用并重启）' '批准后：Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart，然后重启（本套件不代执行）'
        }
        'EnablePending' {
            Add-Check 'hyperv-feature' 'Hyper-V 功能（Microsoft-Hyper-V-All）' 'PENDING' '已请求启用，等重启完成' '重启后重新运行本检查，State 应为 Enabled'
        }
        'DisablePending' {
            Add-Check 'hyperv-feature' 'Hyper-V 功能（Microsoft-Hyper-V-All）' 'WARN' '已请求禁用，等重启完成' '若仍要继续 VM 验证，需要重新启用'
        }
        default {
            Add-Check 'hyperv-feature' 'Hyper-V 功能（Microsoft-Hyper-V-All）' 'INFO' ('State={0}' -f $hvAll.State) ''
        }
    }
} else {
    Add-Check 'hyperv-feature' 'Hyper-V 功能（Microsoft-Hyper-V-All）' 'WARN' '无法查询功能状态' $hvFeatureError
}

$hvHypervisor = $null
try {
    $hvHypervisor = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-Hypervisor -ErrorAction Stop
} catch { }
if ($hvHypervisor) {
    switch ([string]$hvHypervisor.State) {
        'Enabled' { Add-Check 'hyperv-hypervisor' 'Hyper-V 虚拟机监控程序组件' 'PASS' '已启用' }
        'Disabled' { Add-Check 'hyperv-hypervisor' 'Hyper-V 虚拟机监控程序组件' 'PENDING' '未启用（随 Hyper-V-All 一起启用）' '' }
        default { Add-Check 'hyperv-hypervisor' 'Hyper-V 虚拟机监控程序组件' 'INFO' ('State={0}' -f $hvHypervisor.State) '' }
    }
}

# ---------------------------------------------------------------- 3) CPU 虚拟化
$cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
if ($cpu) {
    $firmwareVirt = ($null -ne $cpu.VirtualizationFirmwareEnabled -and [bool]$cpu.VirtualizationFirmwareEnabled)
    if ($firmwareVirt) {
        Add-Check 'cpu-firmware-virt' 'CPU 固件虚拟化（VT-x / AMD-V）' 'PASS' ('{0}：BIOS/UEFI 已开启（VirtualizationFirmwareEnabled=True）' -f $cpu.Name)
    } else {
        Add-Check 'cpu-firmware-virt' 'CPU 固件虚拟化（VT-x / AMD-V）' 'BLOCKER' ('{0}：VirtualizationFirmwareEnabled=False' -f $cpu.Name) '需人工进 BIOS/UEFI 打开 Intel VT-x（或 AMD-V/SVM）；仅重启不能解决。可用 systeminfo 复核 "Virtualization Enabled In Firmware" 应为 Yes'
    }
    if ([bool]$cpu.SecondLevelAddressTranslationExtensions) {
        Add-Check 'cpu-slat' '二级地址转换（SLAT / EPT / NPT）' 'PASS' '支持'
    } else {
        Add-Check 'cpu-slat' '二级地址转换（SLAT / EPT / NPT）' 'BLOCKER' '不支持或未开启' 'Hyper-V 需要 SLAT；请检查 BIOS 与 CPU 型号'
    }
    if ([bool]$cpu.VMMonitorModeExtensions) {
        Add-Check 'cpu-vmm' 'VM Monitor Mode Extensions' 'PASS' '支持'
    } else {
        Add-Check 'cpu-vmm' 'VM Monitor Mode Extensions' 'BLOCKER' '不支持或未开启' 'CPU/固件未提供虚拟机监控扩展'
    }
    Add-Check 'cpu-cores' 'CPU 核心 / 逻辑处理器' 'INFO' ('{0} 核 / {1} 线程' -f $cpu.NumberOfCores, $cpu.NumberOfLogicalProcessors) ''
} else {
    Add-Check 'cpu-firmware-virt' 'CPU 信息' 'WARN' '无法读取 Win32_Processor' ''
}

# ---------------------------------------------------------------- 4) Hypervisor 运行状态 + 启动配置
$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
$hypervisorPresent = ($cs -and [bool]$cs.HypervisorPresent)
if ($hypervisorPresent) {
    Add-Check 'hypervisor-present' '虚拟机监控程序运行状态' 'PASS' 'HypervisorPresent=True（已有 hypervisor 在运行，可能是 Hyper-V/VBS/其它虚拟化）'
} else {
    Add-Check 'hypervisor-present' '虚拟机监控程序运行状态' 'PENDING' 'HypervisorPresent=False（当前未运行）' '启用 Hyper-V 并重启后应变为 True；若仍为 False，先解决上面的固件虚拟化/启动配置问题'
}
$bcdText = ''
try {
    $bcdText = (& bcdedit.exe /enum '{current}' 2>$null | Out-String)
} catch { }
if ($bcdText -match 'hypervisorlaunchtype\s+(\S+)') {
    $launchType = $Matches[1]
    if ($launchType -eq 'off') {
        Add-Check 'bcd-hypervisor' '启动配置 hypervisorlaunchtype' 'WARN' 'hypervisorlaunchtype=off（hypervisor 不会随系统启动）' '启用 Hyper-V 后如仍不运行，执行：bcdedit /set hypervisorlaunchtype auto（需管理员，属修改系统配置，须人工确认）'
    } else {
        Add-Check 'bcd-hypervisor' '启动配置 hypervisorlaunchtype' 'INFO' ('hypervisorlaunchtype={0}' -f $launchType) ''
    }
} else {
    Add-Check 'bcd-hypervisor' '启动配置 hypervisorlaunchtype' 'INFO' '未显式设置（默认 auto；启用 Hyper-V 后由系统处理）' ''
}

# ---------------------------------------------------------------- 5) 挂起重启
$rebootReasons = @()
$rebootKeys = @(
    @('CBS RebootPending', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'),
    @('CBS RebootInProgress', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress'),
    @('WindowsUpdate RebootRequired', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
)
foreach ($item in $rebootKeys) {
    if (Test-Path -LiteralPath $item[1]) { $rebootReasons += $item[0] }
}
try {
    $pfro = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction Stop).PendingFileRenameOperations
    if ($pfro) { $rebootReasons += 'PendingFileRenameOperations' }
} catch { }
if ($rebootReasons.Count -gt 0) {
    Add-Check 'pending-reboot' '挂起重启' 'WARN' ('存在：{0}' -f ($rebootReasons -join '、')) '与"启用 Hyper-V 后重启"合并到同一次重启即可；重启会中断当前工作，须用户批准'
} else {
    Add-Check 'pending-reboot' '挂起重启' 'PASS' '当前无挂起重启'
}

# ---------------------------------------------------------------- 6) 磁盘空间
$vmDrive = 'C'
if ($VmPath -match '^([A-Za-z]):') { $vmDrive = $Matches[1].ToUpper() }
$vmFree = Get-FreeGB -DriveLetter $vmDrive
if ($vmFree -lt 0) {
    Add-Check 'disk-vm' 'VM 所在磁盘剩余空间' 'WARN' ('无法读取 {0}: 的容量' -f $vmDrive) '确认 -VmPath 所在盘符存在'
} elseif ($vmFree -lt $MinFreeGB) {
    Add-Check 'disk-vm' 'VM 所在磁盘剩余空间' 'BLOCKER' ('{0}: 仅剩 {1} GB（要求 >= {2} GB）' -f $vmDrive, $vmFree, $MinFreeGB) '清理磁盘或把 -VmPath 指到空间更大的盘（如 G:\VMs）'
} else {
    Add-Check 'disk-vm' 'VM 所在磁盘剩余空间' 'PASS' ('{0}: 剩 {1} GB（要求 >= {2} GB）' -f $vmDrive, $vmFree, $MinFreeGB)
}
$cFree = Get-FreeGB -DriveLetter 'C'
if ($cFree -lt 0) {
    Add-Check 'disk-system' '系统盘 C: 剩余空间' 'WARN' '无法读取 C: 容量' ''
} elseif ($cFree -lt 20) {
    Add-Check 'disk-system' '系统盘 C: 剩余空间' 'WARN' ('C: 仅剩 {0} GB' -f $cFree) '建议至少留 20 GB 给系统更新与日志'
} else {
    Add-Check 'disk-system' '系统盘 C: 剩余空间' 'PASS' ('C: 剩 {0} GB' -f $cFree)
}

# ---------------------------------------------------------------- 7) ISO
if (-not $IsoPath) {
    Add-Check 'iso' 'Windows 安装 ISO' 'WARN' '未指定 -IsoPath' '从 Microsoft 官方渠道获取 ISO 后重跑：-IsoPath D:\iso\Win11.iso（本套件不下载 ISO）'
} else {
    $iso = $null
    try { $iso = Get-Item -LiteralPath $IsoPath -ErrorAction Stop } catch { }
    if (-not $iso) {
        Add-Check 'iso' 'Windows 安装 ISO' 'BLOCKER' ('找不到：{0}' -f $IsoPath) '确认路径正确、已从官方渠道下载'
    } else {
        $isoGB = [math]::Round($iso.Length / 1GB, 2)
        Add-Check 'iso' 'Windows 安装 ISO' 'PASS' ('{0}（{1} GB）' -f $iso.FullName, $isoGB)
        if ($iso.Extension -ne '.iso') {
            Add-Check 'iso-format' 'ISO 文件类型' 'WARN' ('扩展名是 {0}，不是 .iso' -f $iso.Extension) '确认是光盘镜像，否则 VM 无法从它启动'
        } elseif ($iso.Length -lt 3GB) {
            Add-Check 'iso-format' 'ISO 文件类型' 'WARN' ('只有 {0} GB，可能不是完整安装镜像' -f $isoGB) '完整 Windows 11 ISO 通常 5 GB 以上'
        } else {
            Add-Check 'iso-format' 'ISO 文件类型' 'PASS' '镜像大小合理'
        }
        $isoDrive = 'C'
        if ($iso.FullName -match '^([A-Za-z]):') { $isoDrive = $Matches[1].ToUpper() }
        $isoFree = Get-FreeGB -DriveLetter $isoDrive
        if ($isoFree -ge 0 -and $isoFree -lt 20) {
            Add-Check 'disk-iso' 'ISO 所在磁盘剩余空间' 'WARN' ('{0}: 剩 {1} GB' -f $isoDrive, $isoFree) 'VM 快照与 VHDX 增长需要余量'
        }
    }
}

# ---------------------------------------------------------------- 8) Hyper-V 模块 / 现有 VM
$hvModule = Get-Module -ListAvailable Hyper-V -ErrorAction SilentlyContinue | Select-Object -First 1
if ($hvModule) {
    Add-Check 'hyperv-module' 'Hyper-V PowerShell 模块' 'PASS' ('{0} {1}' -f $hvModule.Name, $hvModule.Version)
    try {
        $vmList = @(Get-VM -ErrorAction Stop)
        if ($vmList.Count -eq 0) {
            Add-Check 'existing-vms' '现有虚拟机' 'INFO' '0 台（尚无 VM）' ''
        } else {
            Add-Check 'existing-vms' '现有虚拟机' 'WARN' ('{0} 台：{1}' -f $vmList.Count, (($vmList | Select-Object -ExpandProperty Name) -join ', ')) '确认这些 VM 是否需要在启用后一起管理'
        }
    } catch {
        Add-Check 'existing-vms' '现有虚拟机' 'INFO' ('枚举失败：{0}' -f $_.Exception.Message) ''
    }
} else {
    Add-Check 'hyperv-module' 'Hyper-V PowerShell 模块' 'PENDING' '未安装（随 Hyper-V 功能启用后自动出现）' ''
}

# ---------------------------------------------------------------- 9) Sysmon / Aegis 依赖（本机 ART 验证用）
$sysmon = Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($sysmon -and $sysmon.Status -eq 'Running') {
    Add-Check 'sysmon' 'Sysmon 服务（本机 ART 验证依赖）' 'PASS' ('{0}：Running' -f $sysmon.Name)
} elseif ($sysmon) {
    Add-Check 'sysmon' 'Sysmon 服务（本机 ART 验证依赖）' 'WARN' ('{0}：{1}' -f $sysmon.Name, $sysmon.Status) 'Invoke-ARTValidation 抓不到 Sysmon 事件；先在 VM 内安装/启动 Sysmon'
} else {
    Add-Check 'sysmon' 'Sysmon 服务（本机 ART 验证依赖）' 'WARN' '未安装' 'VM 内要先按 Install-Aegis.ps1 部署 Sysmon，再做 ART 验证'
}
if (Test-Path -LiteralPath $script:Collector) {
    Add-Check 'aegis-collector' 'Aegis 检测器' 'PASS' ('存在：{0}' -f $script:Collector)
} else {
    Add-Check 'aegis-collector' 'Aegis 检测器' 'WARN' '找不到 computer\Sysmon-Collector.ps1' '确认仓库根目录（-File 路径）正确'
}

# ---------------------------------------------------------------- 结论
Write-Host ''
Write-Host '------------------------------------------------------------' -ForegroundColor DarkGray
if ($script:BlockerCount -gt 0) {
    $verdict = '未就绪'
    $color = 'Red'
} elseif ($script:PendingCount -gt 0) {
    $verdict = '基本就绪（等待用户批准启用 Hyper-V 并重启）'
    $color = 'Cyan'
} else {
    $verdict = '就绪'
    $color = 'Green'
}
Write-Host ('结论：{0}' -f $verdict) -ForegroundColor $color
Write-Host ('  阻塞 {0} 项 / 警告 {1} 项 / 待启用 {2} 项 / 共 {3} 项检查' -f `
        $script:BlockerCount, $script:WarnCount, $script:PendingCount, $script:Checks.Count)
if ($script:BlockerCount -gt 0) {
    Write-Host ''
    Write-Host '阻塞项需要人工处理（本脚本不会代做）：' -ForegroundColor Red
    foreach ($c in $script:Checks | Where-Object { $_.status -eq 'BLOCKER' }) {
        Write-Host ('  - {0}：{1}' -f $c.label, $c.hint) -ForegroundColor Red
    }
}
Write-Host ''
Write-Host '下一步（须用户明确批准后才执行，不要在未批准时启用/重启）：' -ForegroundColor Yellow
Write-Host '  1. 处理上面的阻塞项（尤其 BIOS/UEFI 里的 VT-x/AMD-V）。'
Write-Host '  2. 批准后：Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart'
Write-Host '  3. 重启一次；重启后重跑本脚本，确认 Hyper-V=Enabled、HypervisorPresent=True。'
Write-Host '  4. 按 docs\VM-验证手册.md 创建 VM（断网/仅主机 + 快照）。'
Write-Host '  5. VM 内跑 Invoke-ARTValidation.ps1（默认干跑）与 Invoke-EICARCheck.ps1（默认干跑）。'
Write-Host ''

# ---------------------------------------------------------------- JSON（可选）
if ($JsonPath) {
    $summary = [pscustomobject]@{
        schema      = 'aegis-vm-readiness/v1'
        checked_at  = $script:CheckedAt.ToString('yyyy-MM-ddTHH:mm:ss')
        host        = $env:COMPUTERNAME
        user        = $env:USERNAME
        repo_root   = $script:RepoRoot
        params      = [pscustomobject]@{
            IsoPath   = $IsoPath
            VmPath    = $VmPath
            MinFreeGB = $MinFreeGB
        }
        verdict     = $verdict
        blocker_count = $script:BlockerCount
        warn_count  = $script:WarnCount
        pending_count = $script:PendingCount
        checks      = @($script:Checks)
        note        = '只读检查：本脚本不修改任何配置、不重启、不下载。'
    }
    try {
        $jsonDir = Split-Path -Parent $JsonPath
        if ($jsonDir -and -not (Test-Path -LiteralPath $jsonDir)) {
            New-Item -ItemType Directory -Path $jsonDir -Force | Out-Null
        }
        $jsonText = $summary | ConvertTo-Json -Depth 6
        [System.IO.File]::WriteAllText($JsonPath, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
        Write-Host ('JSON 已写入：{0}' -f $JsonPath) -ForegroundColor DarkGray
    } catch {
        Write-Host ('写 JSON 失败：{0}' -f $_.Exception.Message) -ForegroundColor Yellow
    }
}

if ($script:BlockerCount -gt 0) { exit 1 }
exit 0
