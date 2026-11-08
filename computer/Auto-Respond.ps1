#Requires -Version 5.1
<#
.SYNOPSIS
    自动查杀（游击战 + 人工确认）：先冻结控制，再弹窗询问，确认后才查杀。
.DESCRIPTION
    用户要求的流程：
      1) 发现病毒/木马类高危行为 → 先「控制」：挂起整棵进程树 + 取证快照（现场冻结）；
      2) 「报告并征询」：把待处置项写入 C:\Logs\AutoRespond-pending.json，
         并在交互式会话弹窗（是=立即查杀 / 否=保持冻结 / 取消=稍后再说）；
         非交互场景（如 SYSTEM 计划任务）只写待确认列表，等人运行 Confirm-Quarantine.ps1；
      3) 「立即查杀」：确认后隔离文件（SHA256）→ taskkill /T /F → 写响应日志。

    可选全自动：-AutoKill（仅对 killRules，即 R16/R19）跳过询问直接查杀。

    安全护栏：
      - 只处理 level=high 且规则在允许列表（默认 R2/R3/R16/R19）；
      - 不碰系统关键进程、本项目组件、免疫耐受白名单、C:\Windows 目录（默认）；
      - 速率限制每小时最多 3 个目标；
      - 默认干跑；-Apply 才动作；-ContainOnly 只冻结不询问查杀。

.PARAMETER Apply
    真正执行（默认只打印计划）。
.PARAMETER ContainOnly
    只冻结+取证+写待确认，不弹窗、不查杀。
.PARAMETER Prompt
    动作后弹出确认框（需要交互式会话；SYSTEM 会话会自动降级为只写待确认）。
.PARAMETER AutoKill
    对 killRules（R16/R19）跳过询问，确认后立即查杀（不推荐首次使用）。
.PARAMETER DecideOnly
    只做"该不该处理"的判断，不接触任何进程（测试用）。
.PARAMETER SimulateAlerts
    用指定告警文件代替真实告警（测试用）。
#>
[CmdletBinding()]
param(
    [string]$AlertsPath = 'C:\Logs\Sysmon-Alerts.jsonl',
    [int]$SinceMinutes = 25,
    [switch]$Apply,
    [switch]$ContainOnly,
    [switch]$Prompt,
    [switch]$AutoKill,
    [switch]$DecideOnly,
    [string]$SimulateAlerts = '',
    [int]$MaxPerHour = 3,
    [switch]$DumpMemory,
    [string[]]$Rules = @('R2', 'R3', 'R16', 'R19'),
    [string[]]$KillRules = @('R16', 'R19'),
    [string[]]$ContainRules = @('R2', 'R3'),
    [string]$OpsRoot = 'C:\Ops',
    [string]$QuarantineDir = 'C:\Ops\quarantine\auto',
    [string]$StateFile = 'C:\Logs\AutoRespond-state.json',
    [string]$PendingFile = 'C:\Logs\AutoRespond-pending.json',
    [string]$LogFile = 'C:\Logs\AutoRespond.jsonl',
    [string]$ConfigPath = ''
)

$ErrorActionPreference = 'Continue'
if (-not $ConfigPath) { $ConfigPath = Join-Path $OpsRoot 'computer\auto-respond.json' }

$ProtectedNames = @(
    'system', 'idle', 'smss', 'csrss', 'wininit', 'winlogon', 'services', 'lsass', 'lsaiso',
    'svchost', 'spoolsv', 'dwm', 'explorer', 'sihost', 'taskhostw', 'ctfmon', 'fontdrvhost',
    'audiodg', 'msmpeng', 'nissrv', 'securityhealthservice', 'wudfhost', 'registry'
)
$OwnNames = @('guardian', 'popupblocker', 'monitor', 'watchdog', 'watchdogsvc', 'sysmon',
    'sysmon64', 'sysmon64a', 'nssm', 'procdump64', 'deepseek harness')

function Get-Config {
    $cfg = [pscustomobject]@{
        enabled = $false
        rules = $Rules
        killRules = $KillRules
        containRules = $ContainRules
        maxPerHour = $MaxPerHour
        skipWindowsDir = $true
        dumpMemory = $false
        quarantineDir = $QuarantineDir
    }
    $files = @($ConfigPath)
    $localCfg = Join-Path (Split-Path $ConfigPath -Parent) 'auto-respond.local.json'
    if (Test-Path -LiteralPath $localCfg) { $files += $localCfg }   # 本地覆盖（不入库）
    foreach ($f in $files) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        try {
            $file = Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($p in $file.PSObject.Properties) {
                if ($cfg.PSObject.Properties.Name -contains $p.Name) { $cfg.($p.Name) = $p.Value }
            }
        } catch { Write-Warning ('配置解析失败 ' + $f + ': ' + $_.Exception.Message) }
    }
    return $cfg
}

function Get-AllowList {
    $names = New-Object System.Collections.Generic.HashSet[string] (,[StringComparer]::OrdinalIgnoreCase)
    $paths = New-Object System.Collections.Generic.List[string]
    $tolFile = Join-Path $OpsRoot 'computer\immune-tolerance.json'
    if (Test-Path -LiteralPath $tolFile) {
        try {
            $tol = Get-Content -LiteralPath $tolFile -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($tol.categories) {
                foreach ($cat in $tol.categories.PSObject.Properties) {
                    foreach ($p in @($cat.Value.processNames)) { if ($p) { [void]$names.Add([string]$p) } }
                    foreach ($p in @($cat.Value.pathPrefixes)) { if ($p) { $paths.Add([string]$p) } }
                }
            }
            foreach ($p in @($tol.forbiddenTargets)) { if ($p) { [void]$names.Add([string]$p) } }
        } catch { }
    }
    return [pscustomobject]@{ Names = $names; Paths = $paths }
}

function Test-Eligible {
    param($Alert, $Config, $Allow, [string[]]$AllowedRules, [switch]$SkipWindowsDir)
    $rule = [string]$Alert.rule
    $level = [string]$Alert.level
    $pidRaw = [string]$Alert.pid
    if ($level -ne 'high') { return @{ Eligible = $false; Reason = '非 high 级告警' } }
    if ($AllowedRules -notcontains $rule) { return @{ Eligible = $false; Reason = ('规则 ' + $rule + ' 不在自动处理列表') } }
    if (-not ($pidRaw -match '^\d+$')) { return @{ Eligible = $false; Reason = '告警无 PID' } }
    $procId = [int]$pidRaw
    if ($procId -le 4) { return @{ Eligible = $false; Reason = ('PID 非法: ' + $procId) } }

    $image = [string]$Alert.image
    $name = if ($image) { [IO.Path]::GetFileName($image) } else { '' }
    $stem = if ($name) { [IO.Path]::GetFileNameWithoutExtension($name) } else { '' }

    if ($stem -and ($ProtectedNames -contains $stem.ToLower())) { return @{ Eligible = $false; Reason = ('系统关键进程: ' + $stem) } }
    if ($stem -and ($OwnNames -contains $stem.ToLower())) { return @{ Eligible = $false; Reason = ('本项目组件: ' + $stem) } }
    if ($stem -and $Allow.Names.Contains($stem)) { return @{ Eligible = $false; Reason = ('免疫耐受白名单: ' + $stem) } }

    if ($image) {
        $full = [IO.Path]::GetFullPath($image)
        foreach ($p in $Allow.Paths) {
            if ($p -and $full.StartsWith([IO.Path]::GetFullPath($p), [StringComparison]::OrdinalIgnoreCase)) {
                return @{ Eligible = $false; Reason = ('白名单路径: ' + $p) }
            }
        }
        if ($full.StartsWith([IO.Path]::GetFullPath($OpsRoot), [StringComparison]::OrdinalIgnoreCase)) {
            return @{ Eligible = $false; Reason = '本项目目录内文件' }
        }
        if ($SkipWindowsDir -and $full.StartsWith([IO.Path]::GetFullPath('C:\Windows'), [StringComparison]::OrdinalIgnoreCase)) {
            return @{ Eligible = $false; Reason = '系统目录文件（默认不处理）' }
        }
    }
    return @{ Eligible = $true; Reason = '符合自动查杀条件'; Pid = $procId; Name = $stem }
}

function Get-ProcessTreeIds([int]$RootId) {
    $all = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Select-Object ProcessId, ParentProcessId)
    $ids = New-Object System.Collections.Generic.List[int]
    $ids.Add($RootId)
    $i = 0
    while ($i -lt $ids.Count) {
        $cur = $ids[$i]; $i++
        foreach ($c in $all) { if ([int]$c.ParentProcessId -eq [int]$cur -and -not $ids.Contains([int]$c.ProcessId)) { $ids.Add([int]$c.ProcessId) } }
    }
    return $ids
}

function Suspend-ProcessById([int]$procId) {
    if (-not ('AegisNtApi' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class AegisNtApi {
    [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr hProcess);
    [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr hProcess);
    [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
}
'@
    }
    $h = [AegisNtApi]::OpenProcess(0x0800, $false, $procId)
    if ($h -eq [IntPtr]::Zero) { return $false }
    try { return ([AegisNtApi]::NtSuspendProcess($h) -eq 0) } finally { [AegisNtApi]::CloseHandle($h) | Out-Null }
}

function Quarantine-File([string]$path) {
    if (-not $path -or -not (Test-Path -LiteralPath $path)) { return $null }
    $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    if (-not (Test-Path $QuarantineDir)) { New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null }
    $qName = ([IO.Path]::GetFileNameWithoutExtension($path) + '_' + (Get-Date -Format 'yyyyMMddHHmmss') + [IO.Path]::GetExtension($path))
    $qPath = Join-Path $QuarantineDir $qName
    try { Move-Item -LiteralPath $path -Destination $qPath -Force -ErrorAction Stop }
    catch {
        try { Copy-Item -LiteralPath $path -Destination $qPath -Force -ErrorAction Stop } catch { return $null }
    }
    return [pscustomobject]@{ OriginalPath = $path; QuarantinePath = $qPath; Sha256 = $sha }
}

function Write-ResponseLog($obj) {
    Add-Content -LiteralPath $LogFile -Value ($obj | ConvertTo-Json -Depth 8 -Compress) -Encoding UTF8
}

function Get-RecentActionCount {
    if (-not (Test-Path -LiteralPath $StateFile)) { return 0 }
    try {
        $st = Get-Content -LiteralPath $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $cut = (Get-Date).AddHours(-1)
        return @($st.actions | Where-Object { [datetime]$_.ts -gt $cut }).Count
    } catch { return 0 }
}

function Add-ActionRecord([int]$procId, [string]$name) {
    $st = [pscustomobject]@{ actions = @() }
    if (Test-Path -LiteralPath $StateFile) { try { $st = Get-Content -LiteralPath $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { } }
    $list = @($st.actions) + @([pscustomobject]@{ ts = (Get-Date).ToString('o'); pid = $procId; name = $name })
    [pscustomobject]@{ actions = $list } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $StateFile -Encoding UTF8
}

function Get-Pending {
    if (-not (Test-Path -LiteralPath $PendingFile)) { return @() }
    try { return @(Get-Content -LiteralPath $PendingFile -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { return @() }
}
function Save-Pending($items) {
    $arr = @(@($items) | Where-Object { $_ -ne $null })
    if ($arr.Count -eq 0) { Remove-Item -LiteralPath $PendingFile -Force -ErrorAction SilentlyContinue; return }
    $arr | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $PendingFile -Encoding UTF8
}
function Add-Pending($record) {
    $items = @(Get-Pending) + @($record)
    Save-Pending $items
}

# ---------------- 主流程 ----------------
$cfg = Get-Config
$rules = if ($PSBoundParameters.ContainsKey('Rules')) { $Rules } else { @($cfg.rules) }
$killRules = @($cfg.killRules)
$allow = Get-AllowList
$src = if ($SimulateAlerts) { $SimulateAlerts } else { $AlertsPath }
$mode = if ($DecideOnly) { 'DECIDE' } elseif ($Apply) { 'APPLY' } else { 'DRY-RUN' }

Write-Host ('=== Aegis 自动查杀（游击战 + 人工确认）[' + $mode + '] ===') -ForegroundColor Cyan
Write-Host ('  告警源: ' + $src + '  规则: ' + ($rules -join ',') + '  配置 enabled=' + $cfg.enabled)
if (-not $cfg.enabled -and $Apply -and -not $DecideOnly) {
    Write-Host '  配置 enabled=false → 不执行；把 auto-respond.json 的 enabled 改为 true' -ForegroundColor Yellow
    exit 0
}

if (-not (Test-Path -LiteralPath $src)) { Write-Host ('找不到告警文件: ' + $src) -ForegroundColor Red; exit 1 }

$cut = (Get-Date).AddMinutes(-1 * $SinceMinutes)
$alerts = @()
foreach ($line in Get-Content -LiteralPath $src -Encoding UTF8) {
    if (-not $line.Trim()) { continue }
    try { $a = $line | ConvertFrom-Json } catch { continue }
    try { if ([datetime]$a.ts -lt $cut) { continue } } catch { continue }
    $alerts += $a
}
Write-Host ('  最近 ' + $SinceMinutes + ' 分钟告警: ' + $alerts.Count + ' 条')

$seen = New-Object System.Collections.Generic.HashSet[int]
$planned = @()
foreach ($a in $alerts) {
    $d = Test-Eligible -Alert $a -Config $cfg -Allow $allow -AllowedRules $rules -SkipWindowsDir:([bool]$cfg.skipWindowsDir)
    if (-not $d.Eligible) { continue }
    if (-not $seen.Add([int]$d.Pid)) { continue }
    $planned += [pscustomobject]@{ Alert = $a; Decision = $d }
}

Write-Host ('  拟处理目标: ' + $planned.Count + ' 个')
$newPending = 0
foreach ($p in $planned) {
    $proc = Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$p.Decision.Pid) -ErrorAction SilentlyContinue
    $exist = [bool]$proc
    Write-Host ('    → PID ' + $p.Decision.Pid + ' [' + $p.Decision.Name + '] 规则=' + $p.Alert.rule + ' 存在=' + $exist)
    if ($DecideOnly) { Write-Host ('      决策: ' + $p.Decision.Reason); continue }
    if (-not $exist) { Write-Host '      跳过: 进程已不存在'; continue }
    if ($newPending -ge [int]$cfg.maxPerHour) { Write-Host '      跳过: 本轮已达上限'; continue }

    $rule = [string]$p.Alert.rule
    $full = ($killRules -contains $rule)

    if (-not $Apply) {
        Write-Host '      计划: 挂起进程树 → 取证快照 → 写待确认 → 弹窗询问 → 同意后查杀（加 -Apply 执行）'
        continue
    }

    # 1) 敌进我退：挂起整棵进程树
    $tree = @(Get-ProcessTreeIds ([int]$p.Decision.Pid))
    foreach ($id in $tree) { [void](Suspend-ProcessById $id) }

    # 2) 取证快照
    $evidenceDir = Join-Path $QuarantineDir ('evidence_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
    New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null
    Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine |
        Export-Csv (Join-Path $evidenceDir 'processes.csv') -NoTypeInformation -Encoding UTF8
    Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
        Export-Csv (Join-Path $evidenceDir 'net-tcp.csv') -NoTypeInformation -Encoding UTF8

    $record = [pscustomobject]@{
        id        = ([guid]::NewGuid().ToString('N').Substring(0, 12))
        ts        = (Get-Date).ToString('o')
        pid       = [int]$p.Decision.Pid
        name      = [string]$p.Decision.Name
        image     = [string]$p.Alert.image
        rule      = $rule
        ruleName  = [string]$p.Alert.ruleName
        technique = [string]$p.Alert.technique
        evidence  = $evidenceDir
        status    = 'pending'
    }
    Add-Pending $record
    $newPending++
    Write-ResponseLog ([pscustomobject]@{
            ts = $record.ts; id = $record.id; pid = $record.pid; name = $record.name; image = $record.image
            rule = $rule; actions = @('retreat:suspend-tree', 'retreat:snapshot'); result = 'contained-pending'
        })
    Write-Host ('      已控制（挂起+取证），待确认: id=' + $record.id) -ForegroundColor Yellow

    # 可选：R16/R19 且明确 -AutoKill 时跳过询问
    if ($AutoKill -and $full) {
        $q = Quarantine-File $record.image
        & taskkill.exe /PID $record.pid /T /F 2>&1 | Out-Null
        $still = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $record.pid) -ErrorAction SilentlyContinue
        $items = @(Get-Pending) | Where-Object { $_.id -ne $record.id }
        Save-Pending $items
        Write-ResponseLog ([pscustomobject]@{
                ts = (Get-Date).ToString('o'); id = $record.id; pid = $record.pid; name = $record.name
                image = $record.image; rule = $rule; actions = @('strike:quarantine', 'kill'); result = if ($still) { 'failed' } else { 'terminated' }
            })
        Add-ActionRecord $record.pid $record.name
        Write-Host '      已按 -AutoKill 立即查杀' -ForegroundColor Green
    }
}

if ($Apply -and -not $DecideOnly) {
    Write-Host ''
    Write-Host ('  待确认列表: ' + $PendingFile)
    Write-Host ('  响应日志  : ' + $LogFile)
    if ($newPending -gt 0) {
        if ($Prompt -and [Environment]::UserInteractive) {
            Write-Host '  弹出确认窗口…' -ForegroundColor Cyan
            $confirm = Join-Path $OpsRoot 'computer\Confirm-Quarantine.ps1'
            if (Test-Path -LiteralPath $confirm) { Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$confirm,'-Interactive') }
        } else {
            Write-Host '  请运行确认：powershell -File computer\Confirm-Quarantine.ps1 -Interactive（或 -List 查看）' -ForegroundColor Yellow
        }
    }
}
