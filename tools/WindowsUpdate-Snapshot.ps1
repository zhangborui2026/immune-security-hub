# -*- coding: utf-8 -*-
<#
.SYNOPSIS
    Windows 功能更新（如 25H2 → 26H2）前后的 Aegis 安全基线快照/复核。

.DESCRIPTION
    用法：
      powershell -ExecutionPolicy Bypass -File tools\WindowsUpdate-Snapshot.ps1 -Phase Pre
      # 安装 Windows 更新并重启
      powershell -ExecutionPolicy Bypass -File tools\WindowsUpdate-Snapshot.ps1 -Phase Post

    Pre  ：把当前系统/安全状态写入 C:\Logs\win-update-<时间>\（JSON + 任务 XML + Sysmon 哈希）。
    Post ：重新采集，和最近一次 Pre 快照对比，报告变化；并复跑自身加固基线。

    只读采集；唯一写入是快照目录。
#>
[CmdletBinding()]
param(
    [ValidateSet('Pre', 'Post')][string]$Phase = 'Pre',
    [string]$Root = 'C:\Logs\win-update'
)

$ErrorActionPreference = 'Continue'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$dir = Join-Path $Root ($Phase.ToLower() + '-' + $stamp)
New-Item -ItemType Directory -Path $dir -Force | Out-Null

function Get-RegValue([string]$Path, [string]$Name) {
    try { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

function Get-SysmonInfo {
    $svc = Get-CimInstance Win32_Service -Filter "Name='Sysmon64'" -ErrorAction SilentlyContinue
    $binary = if ($svc -and $svc.PathName) { ($svc.PathName -replace '^"', '' -replace '".*$', '') } else { '' }
    $configPath = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Sysmon64' 'ImagePath'
    return [pscustomobject]@{
        service_state = $(if ($svc) { $svc.State } else { 'NotFound' })
        start_mode    = $(if ($svc) { $svc.StartMode } else { '' })
        binary_path   = $binary
        binary_sha256 = $(if ($binary -and (Test-Path $binary)) { (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash } else { '' })
        image_path    = $configPath
    }
}

function Get-FirewallIntel {
    $rules = @(Get-NetFirewallRule -Group 'Aegis-ThreatIntel' -ErrorAction SilentlyContinue)
    return @($rules | ForEach-Object {
        $addr = @(($_ | Get-NetFirewallAddressFilter).RemoteAddress)
        [pscustomobject]@{ name = $_.Name; direction = [string]$_.Direction; action = [string]$_.Action; enabled = [string]$_.Enabled; remote = ($addr -join ',') }
    })
}

$snapshot = [ordered]@{
    phase       = $Phase
    ts          = (Get-Date).ToString('o')
    os          = [pscustomobject]@{
        caption  = (Get-CimInstance Win32_OperatingSystem).Caption
        version  = (Get-CimInstance Win32_OperatingSystem).Version
        build    = (Get-CimInstance Win32_OperatingSystem).BuildNumber
        ubr      = (Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR')
        display  = (Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'DisplayVersion')
        firmware = [string](Get-ComputerInfo -Property BiosFirmwareType -ErrorAction SilentlyContinue).BiosFirmwareType
    }
    power       = [pscustomobject]@{
        pending_cbs = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
        pending_wu  = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    }
    sysmon      = Get-SysmonInfo
    defender    = (Get-MpPreference -ErrorAction SilentlyContinue | Select-Object -Property DisableRealtimeMonitoring, DisableBehaviorMonitoring, DisableScriptScanning, ExclusionPath, ExclusionProcess, ExclusionExtension)
    defender_st = (Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object -Property RealTimeProtectionEnabled, AntivirusEnabled, AntivirusSignatureAge, AntispywareEnabled)
    firewall    = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction)
    firewall_intel = Get-FirewallIntel
    uac         = [pscustomobject]@{
        EnableLUA = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
        ConsentPromptBehaviorAdmin = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin'
    }
    smb         = (Get-SmbServerConfiguration -ErrorAction SilentlyContinue | Select-Object EnableSMB1Protocol, RequireSecuritySignature, EnableSecuritySignature)
    ntlm        = [pscustomobject]@{
        RestrictSendingNTLMTraffic = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' 'RestrictSendingNTLMTraffic'
        RestrictReceivingNTLMTraffic = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' 'RestrictReceivingNTLMTraffic'
    }
    bitlocker   = (Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue | Select-Object MountPoint, ProtectionStatus, VolumeStatus, EncryptionMethod)
    tasks       = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'Aegis*' } | Select-Object TaskName, TaskPath, State)
    git         = [pscustomobject]@{
        head = $(try { (& 'G:\05_Development\Git\cmd\git.exe' -C 'C:\Ops' rev-parse --short HEAD 2>$null) } catch { '' })
        status = $(try { ((& 'G:\05_Development\Git\cmd\git.exe' -C 'C:\Ops' status --porcelain 2>$null) | Out-String).Trim() } catch { 'git unavailable' })
    }
    restore_points = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Select-Object CreationTime, Description, SequenceNumber)
}

# 任务 XML 备份
$taskDir = Join-Path $dir 'tasks'
New-Item -ItemType Directory -Path $taskDir -Force | Out-Null
foreach ($t in @($snapshot.tasks)) {
    try {
        $safe = ($t.TaskPath + $t.TaskName).Replace('\', '_')
        Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath | Set-Content -LiteralPath (Join-Path $taskDir ($safe + '.xml')) -Encoding UTF8
    } catch { }
}

# 自身加固报告（复用现有脚本，输出 JSON 到 C:\Logs）
$hard = $null
$hardScript = 'C:\Ops\computer\Test-SelfHardening.ps1'
if (Test-Path $hardScript) {
    try {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $hardScript 2>&1 | Out-String
        $latest = Get-ChildItem 'C:\Logs' -Filter 'SelfHardening-*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($latest) { $hard = [pscustomobject]@{ file = $latest.FullName; content = (Get-Content $latest.FullName -Raw -Encoding UTF8 | ConvertFrom-Json) } }
    } catch { }
}
$snapshot['hardening'] = $hard

$jsonPath = Join-Path $dir 'snapshot.json'
$snapshot | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
Write-Host ('✓ 快照已写入：' + $jsonPath) -ForegroundColor Green
Write-Host ('  目录：' + $dir)
Write-Host ('  OS：{0} {1} build {2}.{3}' -f $snapshot.os.caption, $snapshot.os.display, $snapshot.os.build, $snapshot.os.ubr)
Write-Host ('  Sysmon：{0}；Defender 实时：{1}' -f $snapshot.sysmon.service_state, $snapshot.defender_st.RealTimeProtectionEnabled)

if ($Phase -eq 'Post') {
    $preDirs = @(Get-ChildItem $Root -Directory -Filter 'pre-*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
    if ($preDirs.Count -eq 0) { Write-Host '（无 Pre 快照，无法对比）' -ForegroundColor Yellow; exit 0 }
    $pre = Get-Content (Join-Path $preDirs[0].FullName 'snapshot.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Write-Host ''
    Write-Host ('对比基线：' + $preDirs[0].Name) -ForegroundColor Cyan
    $diffs = @()
    if ($pre.os.build -ne $snapshot.os.build -or $pre.os.ubr -ne $snapshot.os.ubr) {
        $diffs += ('OS 版本变化：{0}.{1} → {2}.{3}' -f $pre.os.build, $pre.os.ubr, $snapshot.os.build, $snapshot.os.ubr)
    }
    if ($pre.sysmon.service_state -ne $snapshot.sysmon.service_state) { $diffs += ('Sysmon 状态：{0} → {1}' -f $pre.sysmon.service_state, $snapshot.sysmon.service_state) }
    if ($pre.sysmon.binary_sha256 -ne $snapshot.sysmon.binary_sha256) { $diffs += 'Sysmon 二进制哈希变化（升级可能更新驱动，需复验）' }
    if ($pre.defender_st.RealTimeProtectionEnabled -ne $snapshot.defender_st.RealTimeProtectionEnabled) { $diffs += 'Defender 实时防护状态变化' }
    if ($pre.firewall_intel.Count -ne $snapshot.firewall_intel.Count) { $diffs += ('Aegis-ThreatIntel 规则数：{0} → {1}' -f $pre.firewall_intel.Count, $snapshot.firewall_intel.Count) }
    if ($pre.tasks.Count -ne $snapshot.tasks.Count) { $diffs += ('Aegis 计划任务数：{0} → {1}' -f $pre.tasks.Count, $snapshot.tasks.Count) }
    if ($pre.hardening -and $snapshot.hardening) {
        if ($pre.hardening.content.verdict -ne $snapshot.hardening.content.verdict) { $diffs += ('自身加固：{0} → {1}' -f $pre.hardening.content.verdict, $snapshot.hardening.content.verdict) }
        foreach ($id in @($pre.hardening.content.checks | ForEach-Object { $_.id })) {
            $a = ($pre.hardening.content.checks | Where-Object id -eq $id).pass
            $b = ($snapshot.hardening.content.checks | Where-Object id -eq $id).pass
            if ($a -ne $b) { $diffs += ('加固项 {0}：{1} → {2}' -f $id, $a, $b) }
        }
    }
    if ($diffs.Count -eq 0) { Write-Host '✓ 未发现关键变化' -ForegroundColor Green }
    else { Write-Host '⚠ 发现变化：' -ForegroundColor Yellow; $diffs | ForEach-Object { Write-Host ('  - ' + $_) } }
    $diffs | Set-Content -LiteralPath (Join-Path $dir 'diff.txt') -Encoding UTF8
    Write-Host ('差异已写入：' + (Join-Path $dir 'diff.txt'))
}
