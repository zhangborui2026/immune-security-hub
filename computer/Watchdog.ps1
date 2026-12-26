<#
.SYNOPSIS
    看门狗：自保护巡检——守护进程 / 计划任务 / 服务 / 检测引擎掉线自动拉起并记日志。
.DESCRIPTION
    由 WatchdogSvc 服务或 Watchdog 计划任务每 5 分钟运行一次。只做"检查 + 拉起"，不杀任何进程。

    检查面（缺一项就等于防护出现缺口）：
      1) 进程：Guardian / Monitor 进程是否在跑，不在则 schtasks /Run 拉起；
      2) 计划任务：Guardian / PopupBlocker / Cleaner / Monitor / Watchdog 是否还存在，
         被攻击者 schtasks /Delete 删掉也能重建；Aegis* 任务缺失则重跑注册脚本；
      3) 服务：WatchdogSvc（服务级自愈）与 Sysmon64（检测引擎的数据源）是否运行，停了就启动；
      4) 白名单完整性：调用 Verify-ImmuneTolerance.ps1 做 FIM 校验。

    日志：C:\Logs\Watchdog.log（人读）；异常另写 C:\Logs\SelfProtect.jsonl（机读，一行一事件）。
.PARAMETER NoHeal
    只巡检不修复（诊断用）。
#>
[CmdletBinding()]
param(
    [switch]$NoHeal
)

$ErrorActionPreference = 'Continue'
$LogFile = 'C:\Logs\Watchdog.log'
$JsonlFile = 'C:\Logs\SelfProtect.jsonl'

function Write-WLog {
    param([string]$Message)
    try {
        if (-not (Test-Path -LiteralPath 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
        Add-Content -LiteralPath $LogFile -Value ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) -Encoding UTF8
    } catch { }
}

function Write-Alert {
    param([string]$Type, [string]$Target, [string]$Action, [bool]$Ok)
    try {
        if (-not (Test-Path -LiteralPath 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
        $o = [ordered]@{
            time   = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
            type   = $Type
            target = $Target
            action = $Action
            ok     = $Ok
            host   = $env:COMPUTERNAME
        }
        Add-Content -LiteralPath $JsonlFile -Value ($o | ConvertTo-Json -Compress) -Encoding UTF8
    } catch { }
}

$script:healed = 0
$script:anomalies = 0

function Enable-AegisTaskIfDisabled {
    param([string]$Name)
    $t = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    if (-not $t -or $t.State -ne 'Disabled') { return }
    $script:anomalies++
    Write-Alert 'task_disabled' $Name $(if ($NoHeal) { 'observed-only' } else { 'enable-task' }) $false
    if ($NoHeal) { return }
    try {
        Enable-ScheduledTask -TaskName $Name -ErrorAction Stop | Out-Null
        Write-WLog ('[自愈] 计划任务 {0} 被禁用，已重新启用' -f $Name)
        $script:healed++
    } catch {
        Write-WLog ('[失败] 计划任务 {0} 启用失败：{1}' -f $Name, $_.Exception.Message)
    }
}

# ==================== 1. 进程 ====================
$targets = @(
    [pscustomobject]@{ Name = 'Guardian'; Path = 'C:\Ops\computer\Guardian.ps1'; Task = 'Guardian' },
    [pscustomobject]@{ Name = 'Monitor';  Path = 'C:\Ops\computer\Monitor.ps1';  Task = 'Monitor'  }
)

foreach ($t in $targets) {
    Enable-AegisTaskIfDisabled -Name $t.Task
    # 优先看计划任务状态：SYSTEM 进程的 CommandLine 在非管理员下可能读不到，只看命令行会误判并重复拉起
    $taskObj = Get-ScheduledTask -TaskName $t.Task -ErrorAction SilentlyContinue
    $alive = [bool]($taskObj -and $taskObj.State -eq 'Running')
    if (-not $alive) {
        $alive = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -and $_.CommandLine.Contains($t.Path) }).Count -gt 0
    }
    if ($alive) { continue }
    $script:anomalies++
    Write-Alert 'process_down' $t.Name $(if ($NoHeal) { 'observed-only' } else { 'schtasks-run' }) $false
    if ($NoHeal) { continue }
    & schtasks.exe /Run /TN $t.Task 2>&1 | Out-Null
    Write-WLog ("[自愈] {0} 进程未运行，已重新拉起（任务 {1}）" -f $t.Name, $t.Task)
    $script:healed++
}

# ==================== 2. 计划任务存在性（防 schtasks /Delete）====================
$taskSpecs = @(
    @{ Name = 'Guardian';     Args = @('/TR', 'wscript.exe C:\Ops\computer\Guardian.vbs', '/SC', 'ONSTART', '/RU', 'SYSTEM', '/RL', 'HIGHEST') },
    @{ Name = 'PopupBlocker'; Args = @('/TR', 'wscript.exe C:\Ops\computer\PopupBlocker.vbs', '/SC', 'ONLOGON', '/IT', '/RL', 'HIGHEST') },
    @{ Name = 'Cleaner';      Args = @('/TR', 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Ops\computer\Cleaner.ps1', '/SC', 'WEEKLY', '/D', 'SUN', '/ST', '03:00', '/RU', 'SYSTEM', '/RL', 'HIGHEST') },
    @{ Name = 'Monitor';      Args = @('/TR', 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\Ops\computer\Monitor.ps1', '/SC', 'ONLOGON', '/IT', '/RL', 'HIGHEST') },
    @{ Name = 'Watchdog';     Args = @('/TR', 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Ops\computer\Watchdog.ps1', '/SC', 'MINUTE', '/MO', '5', '/RU', 'SYSTEM', '/RL', 'HIGHEST') }
)

$tasksMissing = @()
foreach ($s in $taskSpecs) {
    Enable-AegisTaskIfDisabled -Name $s.Name
    $q = ((& schtasks.exe /Query /TN $s.Name 2>&1) | Out-String)
    if ($q -notmatch 'ERROR|cannot find|找不到') { continue }
    $script:anomalies++
    $tasksMissing += $s.Name
    Write-Alert 'task_missing' $s.Name $(if ($NoHeal) { 'observed-only' } else { 'schtasks-create' }) $false
    if ($NoHeal) { continue }
    & schtasks.exe /Create /TN $s.Name @($s.Args) /F 2>&1 | Out-Null
    $q2 = ((& schtasks.exe /Query /TN $s.Name 2>&1) | Out-String)
    if ($q2 -notmatch 'ERROR|cannot find|找不到') {
        Write-WLog ("[自愈] 计划任务 {0} 缺失，已重建" -f $s.Name)
        $script:healed++
    } else {
        Write-WLog ("[失败] 计划任务 {0} 重建失败（可能缺少管理员/SYSTEM 权限）" -f $s.Name)
    }
}

# Aegis* 检测任务缺失 → 重跑注册脚本（注册脚本本身幂等）
$aegisTasks = @('AegisBaselineDaily', 'AegisSysmonDetect', 'AegisSysmonIntegrity')
$presentAegis = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $aegisTasks -contains $_.TaskName })
foreach ($n in $aegisTasks) { Enable-AegisTaskIfDisabled -Name $n }
$presentAegis = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $aegisTasks -contains $_.TaskName })
$missingAegis = @()
foreach ($n in $aegisTasks) {
    if (-not ($presentAegis | Where-Object { $_.TaskName -eq $n })) { $missingAegis += $n }
}
if ($missingAegis.Count -gt 0) {
    $script:anomalies++
    Write-Alert 'task_missing' ($missingAegis -join ',') $(if ($NoHeal) { 'observed-only' } else { 'rerun-register' }) $false
    if (-not $NoHeal) {
        $repaired = $false
        foreach ($reg in 'Register-SysmonTasks.ps1', 'Register-IntegrityTask.ps1') {
            $p = Join-Path 'C:\Ops\computer' $reg
            if (Test-Path -LiteralPath $p) {
                & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $p 2>&1 | Out-Null
                $repaired = $true
            }
        }
        if ($repaired) { Write-WLog '[自愈] Aegis 检测任务缺失，已重跑注册脚本'; $script:healed++ }
        else { Write-WLog '[失败] Aegis 检测任务缺失且找不到注册脚本' }
    }
}

# ==================== 3. 服务 ====================
$serviceChecks = @(
    [pscustomobject]@{ Name = 'Sysmon64';    Critical = $true },
    [pscustomobject]@{ Name = 'WatchdogSvc'; Critical = $false }
)
$servicesOk = 0
foreach ($s in $serviceChecks) {
    $svc = Get-Service -Name $s.Name -ErrorAction SilentlyContinue
    if (-not $svc) {
        $script:anomalies++
        Write-Alert 'service_missing' $s.Name 'none' $false
        Write-WLog ("[{0}] 服务 {1} 未安装{2}" -f $(if ($s.Critical) { '严重' } else { '警告' }), $s.Name, $(if ($s.Critical) { '：检测将失去事件源，请重跑 Install-Aegis.ps1' } else { '' }))
        continue
    }
    if ($svc.Status -eq 'Running') { $servicesOk++; continue }
    $script:anomalies++
    Write-Alert 'service_down' $s.Name $(if ($NoHeal) { 'observed-only' } else { 'start-service' }) $false
    if ($NoHeal) { continue }
    try {
        Start-Service -Name $s.Name -ErrorAction Stop
        $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(10))
    } catch { }
    $svc = Get-Service -Name $s.Name -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') {
        Write-WLog ("[自愈] 服务 {0} 已停止，已重新启动" -f $s.Name)
        $servicesOk++
        $script:healed++
    } else {
        Write-WLog ("[失败] 服务 {0} 启动失败" -f $s.Name)
    }
}

# ==================== 4. 白名单完整性（FIM）====================
$fim = 'C:\Ops\computer\Verify-ImmuneTolerance.ps1'
if (Test-Path -LiteralPath $fim) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $fim 2>&1 | Out-Null
}

# ==================== 汇总 ====================
$taskTotal = $taskSpecs.Count + $aegisTasks.Count
$taskOk = $taskTotal - $tasksMissing.Count - $missingAegis.Count
$svcTotal = $serviceChecks.Count
$line = '自保护巡检：任务 {0}/{1} 在线；服务 {2}/{3} 运行；自愈 {4} 项；异常 {5} 项' -f $taskOk, $taskTotal, $servicesOk, $svcTotal, $script:healed, $script:anomalies
Write-Host $line
if ($script:anomalies -eq 0) { Write-WLog '巡检完成：进程、任务、服务均在线。' } else { Write-WLog $line }
exit 0
