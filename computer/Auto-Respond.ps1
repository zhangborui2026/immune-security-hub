#Requires -Version 5.1
<#
.SYNOPSIS
    自动查杀（游击战模式）：对高置信度告警执行「挂起 → 取证快照 → 隔离 → 终结 → 记录」。
.DESCRIPTION
    设计目标：病毒/木马要查杀，但不用"直接 taskkill"的莽夫做法，而是游击战四阶段：

      1) 敌进我退（Retreat）：先挂起整棵进程树，防止多进程互拉、防继续破坏；
      2) 敌驻我扰/取证：快照进程与网络连接（quarantine\auto\evidence-*）；
      3) 敌退我追（Strike/Pursue）：隔离可执行文件（SHA256 + 移到隔离区）；
      4) 确认后终结：taskkill /T /F 整棵树，写结构化响应日志（可审计/可复盘）。

    安全护栏（默认全部生效）：
      - 只处理 level=high、且规则在允许列表内的告警（默认 R2/R3/R16/R19）；
      - 进程必须存在、PID>4、不是本项目的组件、不在免疫耐受白名单；
      - 不碰系统关键进程（lsass/csrss/winlogon/wininit/services/svchost/smss…）；
      - 默认不碰 C:\Windows 下的文件（避免误杀系统组件）；
      - 速率限制：默认每小时最多 3 次；
      - 默认干跑，-Apply 才真正动手；每次动作前后都有记录。

.PARAMETER AlertsPath
    Sysmon 告警 JSONL（默认 C:\Logs\Sysmon-Alerts.jsonl）。
.PARAMETER SinceMinutes
    只看最近多少分钟的告警（默认 25，覆盖 15 分钟检测周期）。
.PARAMETER Apply
    真正执行（默认只打印计划）。
.PARAMETER DecideOnly
    只做"该不该处理"的判断并输出，不接触任何进程（用于测试/演示）。
.PARAMETER SimulateAlerts
    用指定的告警文件代替真实告警（测试用）。
.PARAMETER MaxPerHour
    每小时最多处理几个目标。
.PARAMETER DumpMemory
    终结前尝试 dump 内存（需要 procdump 或 dbghelp，较慢）。
.PARAMETER Rules
    允许自动处理的规则编号（默认 R2,R3,R16,R19）。
.PARAMETER ConfigPath
    配置文件（默认 computer\auto-respond.json）。
.EXAMPLE
    powershell -File computer\Auto-Respond.ps1                 # 干跑：看会处理谁
    powershell -File computer\Auto-Respond.ps1 -Apply          # 真查杀
    powershell -File computer\Auto-Respond.ps1 -DecideOnly -SimulateAlerts test.jsonl
#>
[CmdletBinding()]
param(
    [string]$AlertsPath = 'C:\Logs\Sysmon-Alerts.jsonl',
    [int]$SinceMinutes = 25,
    [switch]$Apply,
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
    [string]$LogFile = 'C:\Logs\AutoRespond.jsonl',
    [string]$ConfigPath = ''
)

$ErrorActionPreference = 'Continue'
if (-not $ConfigPath) { $ConfigPath = Join-Path $OpsRoot 'computer\auto-respond.json' }

# 关键进程（永不处理）
$ProtectedNames = @(
    'system', 'idle', 'smss', 'csrss', 'wininit', 'winlogon', 'services', 'lsass', 'lsaiso',
    'svchost', 'spoolsv', 'dwm', 'explorer', 'sihost', 'taskhostw', 'ctfmon', 'fontdrvhost',
    'audiodg', 'msmpeng', 'nissrv', 'securityhealthservice', 'wudfhost', 'registry'
)
# 本项目组件（永不处理）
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
    if (Test-Path -LiteralPath $ConfigPath) {
        try {
            $file = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($p in $file.PSObject.Properties) {
                if ($cfg.PSObject.Properties.Name -contains $p.Name) { $cfg.($p.Name) = $p.Value }
            }
        } catch { Write-Warning ('配置文件解析失败，使用默认值: ' + $_.Exception.Message) }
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
            # 结构：categories.<分类>.processNames / pathPrefixes；禁止目标在 forbiddenTargets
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
    <#
      纯决策函数：不接触进程，只根据告警字段 + 配置 + 白名单判断"该不该自动处理"。
      返回 @{ Eligible; Reason }
    #>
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
    $h = [AegisNtApi]::OpenProcess(0x0800, $false, $procId)  # PROCESS_SUSPEND_RESUME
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
    $json = ($obj | ConvertTo-Json -Depth 8 -Compress)
    Add-Content -LiteralPath $LogFile -Value $json -Encoding UTF8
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

# ---------------- 主流程 ----------------
$cfg = Get-Config
$rules = if ($PSBoundParameters.ContainsKey('Rules')) { $Rules } else { @($cfg.rules) }
$allow = Get-AllowList
$src = if ($SimulateAlerts) { $SimulateAlerts } else { $AlertsPath }
$mode = if ($DecideOnly) { 'DECIDE' } elseif ($Apply) { 'APPLY' } else { 'DRY-RUN' }

Write-Host ('=== Aegis 自动查杀（游击战模式）[' + $mode + '] ===') -ForegroundColor Cyan
Write-Host ('  告警源: ' + $src + '  规则: ' + ($rules -join ',') + '  配置 enabled=' + $cfg.enabled)
if (-not $cfg.enabled -and $Apply -and -not $DecideOnly) {
    Write-Host '  配置 enabled=false → 不执行；如需启用，把 auto-respond.json 的 enabled 改为 true' -ForegroundColor Yellow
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
foreach ($p in $planned) {
    $proc = Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$p.Decision.Pid) -ErrorAction SilentlyContinue
    $exist = [bool]$proc
    Write-Host ('    → PID ' + $p.Decision.Pid + ' [' + $p.Decision.Name + '] 规则=' + $p.Alert.rule + ' 存在=' + $exist)
    if ($DecideOnly) {
        Write-Host ('      决策: ' + $p.Decision.Reason)
        continue
    }
    if (-not $exist) { Write-Host '      跳过: 进程已不存在'; continue }

    $actions = @()
    $rule = [string]$p.Alert.rule
    $kill = (@($cfg.killRules) -contains $rule)
    $contain = (@($cfg.containRules) -contains $rule)
    $evidenceDir = Join-Path $QuarantineDir ('evidence_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
    if ($Apply) {
        $count = Get-RecentActionCount
        if ($count -ge [int]$cfg.maxPerHour) {
            Write-Host ('      跳过: 速率限制（近 1 小时已处理 ' + $count + ' 个）') -ForegroundColor Yellow
            continue
        }
        New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null
        # 1) 敌进我退：挂起整棵树
        $tree = @(Get-ProcessTreeIds ([int]$p.Decision.Pid))
        foreach ($id in $tree) { [void](Suspend-ProcessById $id) }
        $actions += ('retreat:suspend ' + $tree.Count + ' procs')
        # 2) 取证快照
        Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine |
            Export-Csv (Join-Path $evidenceDir 'processes.csv') -NoTypeInformation -Encoding UTF8
        Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
            Export-Csv (Join-Path $evidenceDir 'net-tcp.csv') -NoTypeInformation -Encoding UTF8
        $actions += 'retreat:snapshot'
        # 3) 追：可选内存 dump
        if ($cfg.dumpMemory -or $DumpMemory) {
            $dumpOk = $false
            $pd = 'C:\Ops\tools\procdump\procdump64.exe'
            if (Test-Path -LiteralPath $pd) {
                & $pd -accepteula -ma ([int]$p.Decision.Pid) (Join-Path $evidenceDir ('dump_' + $p.Decision.Pid + '.dmp')) 2>&1 | Out-Null
                $dumpOk = Test-Path -LiteralPath (Join-Path $evidenceDir ('dump_' + $p.Decision.Pid + '.dmp'))
            }
            $actions += ('pursue:dump=' + $dumpOk)
        }
        if ($contain -and -not $kill) {
            # R2/R3：只"包围"不歼灭——挂起进程树 + 留证，等人工确认
            Write-ResponseLog ([pscustomobject]@{
                    ts = (Get-Date).ToString('o'); alert = $p.Alert; pid = $p.Decision.Pid; name = $p.Decision.Name
                    image = [string]$p.Alert.image; actions = $actions; evidence = $evidenceDir
                    result = 'contained'
                })
            Add-ActionRecord ([int]$p.Decision.Pid) ([string]$p.Decision.Name)
            Write-Host ('      已包围（挂起，未杀）: ' + ($actions -join ' → ') + '  → 人工确认后再处置') -ForegroundColor Yellow
            continue
        }
        # 4) 隔离文件 + 终结（高置信规则）
        $q = Quarantine-File ([string]$p.Alert.image)
        $actions += $(if ($q) { 'strike:quarantined sha256=' + $q.Sha256 } else { 'strike:skip(no-file)' })
        & taskkill.exe /PID ([int]$p.Decision.Pid) /T /F 2>&1 | Out-Null
        $still = Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$p.Decision.Pid) -ErrorAction SilentlyContinue
        $actions += ('kill:' + (-not [bool]$still))
        Write-ResponseLog ([pscustomobject]@{
                ts      = (Get-Date).ToString('o'); alert = $p.Alert; pid = $p.Decision.Pid; name = $p.Decision.Name
                image   = [string]$p.Alert.image; actions = $actions; evidence = $evidenceDir
                result  = if ($still) { 'failed' } else { 'terminated' }
            })
        Add-ActionRecord ([int]$p.Decision.Pid) ([string]$p.Decision.Name)
        Write-Host ('      已处置: ' + ($actions -join ' → ')) -ForegroundColor Green
    } else {
        Write-Host '      计划: 挂起进程树 → 取证快照 → 隔离文件 → taskkill /T /F → 记录（加 -Apply 执行）'
    }
}

if ($Apply -and -not $DecideOnly) {
    Write-Host ''
    Write-Host ('  响应日志: ' + $LogFile)
    Write-Host ('  隔离区  : ' + $QuarantineDir)
}
