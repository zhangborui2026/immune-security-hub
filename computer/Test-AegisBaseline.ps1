#Requires -Version 5.1
<#
.SYNOPSIS
    Aegis-Immune 阶段二验收基线：检测性能 + 资源占用 + 告警分布（误报采样）。

.DESCRIPTION
    对应 PRR 阶段二 DoD 中的三项可量化指标：
      - 单事件处理耗时（ms/事件）          → 衡量规则引擎性能
      - Sysmon 代理 CPU / 内存占用          → 衡量系统开销
      - 告警按规则分布与量级               → 误报采样的基础数据

    输出 JSON 到 -OutFile，并在控制台打印摘要。

.PARAMETER Minutes
    检测回溯窗口（分钟），默认 15。

.PARAMETER Samples
    性能采样次数（取平均），默认 3。

.PARAMETER OutFile
    基线结果输出路径，默认 C:\Logs\AegisBaseline.json。

.EXAMPLE
    .\Test-AegisBaseline.ps1
    .\Test-AegisBaseline.ps1 -Minutes 30 -Samples 5
#>
[CmdletBinding()]
param(
    [int]$Minutes = 15,
    [int]$Samples = 3,
    [string]$OutFile = 'C:\Logs\AegisBaseline.json'
)

$ErrorActionPreference = 'Continue'
$script:Channel = 'Microsoft-Windows-Sysmon/Operational'
$collector = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'Sysmon-Collector.ps1'
$alertLog = 'C:\Logs\Sysmon-Alerts.jsonl'

function Get-ChannelCount {
    $log = Get-WinEvent -ListLog $script:Channel -ErrorAction SilentlyContinue
    if ($log) { return [int64]$log.RecordCount }
    return 0
}

function Get-AlertCount {
    if (-not (Test-Path $alertLog)) { return 0 }
    return (Get-Content -LiteralPath $alertLog -ErrorAction SilentlyContinue | Measure-Object).Count
}

if (-not (Test-Path $collector)) {
    Write-Error "找不到检测器：$collector"
    exit 1
}

Write-Host '=== Aegis-Immune 阶段二基线采集 ===' -ForegroundColor Cyan
Write-Host "窗口: 近 $Minutes 分钟 / 采样 $Samples 次" -ForegroundColor DarkGray

# ---------------- 1) 检测性能 ----------------
Write-Host ''
Write-Host '[1/3] 检测性能（事件处理吞吐）' -ForegroundColor Yellow
$perfRuns = @()
for ($i = 1; $i -le $Samples; $i++) {
    $before = Get-ChannelCount
    $alertBefore = Get-AlertCount
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $collectorOut = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector -Once -Minutes $Minutes 2>&1) | Out-String
    $sw.Stop()
    $after = Get-ChannelCount
    $alertAfter = Get-AlertCount
    $processed = if ($collectorOut -match '采集 (\d+) 条事件') { [int]$matches[1] } else { [Math]::Max(0, $after - $before) }
    $perEvent = if ($processed -gt 0) { [math]::Round($sw.Elapsed.TotalMilliseconds / $processed, 2) } else { $null }
    $perfRuns += [pscustomobject]@{
        runMs       = [int]$sw.Elapsed.TotalMilliseconds
        newEvents   = $processed
        msPerEvent  = $perEvent
        newAlerts   = [Math]::Max(0, $alertAfter - $alertBefore)
    }
    Write-Host ("  第 $i 次：{0} ms / 新增事件 {1} / ms·事件 {2} / 新增告警 {3}" -f `
            [int]$sw.Elapsed.TotalMilliseconds, $processed, $perEvent, ([Math]::Max(0, $alertAfter - $alertBefore))) -ForegroundColor DarkGray
    Start-Sleep -Seconds 1
}

$avgMs = [math]::Round(($perfRuns | Measure-Object -Property runMs -Average).Average, 0)
$avgPerEvent = [math]::Round((($perfRuns | Where-Object { $_.msPerEvent } | Measure-Object -Property msPerEvent -Average).Average), 2)

# ---------------- 2) 资源占用 ----------------
Write-Host ''
Write-Host '[2/3] 代理资源占用' -ForegroundColor Yellow
$sysmon = Get-Process -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
$agent = $null
if ($sysmon) {
    $ws = [math]::Round($sysmon.WorkingSet64 / 1MB, 1)
    $cpuSec = [math]::Round($sysmon.CPU, 1)
    $started = $sysmon.StartTime
    $uptimeMin = [math]::Max(1, ((Get-Date) - $started).TotalMinutes)
    $cpuPct = [math]::Round($cpuSec / ($uptimeMin * 60) * 100, 2)
    $agent = [pscustomobject]@{
        name      = $sysmon.ProcessName
        pid       = $sysmon.Id
        wsMB      = $ws
        cpuSec    = $cpuSec
        uptimeMin = [int]$uptimeMin
        cpuPctAvg = $cpuPct
    }
    Write-Host ("  {0}：内存 {1} MB / 累计 CPU {2}s / 运行 {3} 分钟 / 平均 CPU {4}%" -f `
            $sysmon.ProcessName, $ws, $cpuSec, [int]$uptimeMin, $cpuPct) -ForegroundColor DarkGray
} else {
    Write-Host '  Sysmon 进程未找到（未安装或未运行）' -ForegroundColor Red
}

# ---------------- 3) 告警分布（误报采样基础） ----------------
Write-Host ''
Write-Host '[3/3] 告警分布（按规则）' -ForegroundColor Yellow
$byRule = @()
if (Test-Path $alertLog) {
    $all = @(Get-Content -LiteralPath $alertLog -ErrorAction SilentlyContinue | ForEach-Object {
            try { $_ | ConvertFrom-Json } catch { }
        })
    $byRule = @($all | Group-Object -Property rule | ForEach-Object {
            [pscustomobject]@{
                rule     = $_.Name
                count    = $_.Count
                example  = ($_.Group | Select-Object -First 1).detail
            }
        } | Sort-Object -Property count -Descending)
    Write-Host ("  告警总数：{0}" -f $all.Count) -ForegroundColor DarkGray
    foreach ($r in $byRule) {
        Write-Host ("    {0,-4} {1,3} 条  {2}" -f $r.rule, $r.count, $r.example) -ForegroundColor DarkGray
    }
    if ($all.Count -eq 0) { Write-Host '  暂无告警（干净窗口）' -ForegroundColor DarkGray }
} else {
    Write-Host '  告警日志不存在' -ForegroundColor DarkGray
}

# ---------------- 汇总 ----------------
$alertTotal = 0
if (Test-Path $alertLog) { $alertTotal = (Get-Content -LiteralPath $alertLog | Measure-Object).Count }

$result = [pscustomobject]@{
    ts            = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    windowMinutes = $Minutes
    samples       = $Samples
    performance   = [pscustomobject]@{
        avgRunMs     = $avgMs
        avgMsPerEvent = $avgPerEvent
        runs         = $perfRuns
    }
    agent         = $agent
    alerts        = [pscustomobject]@{
        total  = $alertTotal
        byRule = $byRule
    }
    dod           = [pscustomobject]@{
        msPerEvent_target = '仅记录，无硬性门槛'
        cpuPct_target     = '< 3%'
        cpuPct_actual     = $(if ($agent) { $agent.cpuPctAvg } else { $null })
        cpuMet            = $(if ($agent) { $agent.cpuPctAvg -lt 3 } else { $false })
    }
}

$dir = Split-Path -Parent $OutFile
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
[System.IO.File]::WriteAllText($OutFile, ($result | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))

Write-Host ''
Write-Host '=== 基线摘要 ===' -ForegroundColor Cyan
Write-Host ("  平均单次检测耗时 : {0} ms" -f $avgMs)
Write-Host ("  平均单事件耗时   : {0} ms/事件" -f $avgPerEvent)
if ($agent) {
    Write-Host ("  Sysmon 内存      : {0} MB" -f $agent.wsMB)
    Write-Host ("  Sysmon 平均 CPU  : {0}%  (DoD < 3% → {1})" -f $agent.cpuPctAvg, $(if ($agent.cpuPctAvg -lt 3) { '达标' } else { '未达标' }))
}
Write-Host ("  告警总数         : {0}" -f $result.alerts.total)
Write-Host ("  结果已写入       : {0}" -f $OutFile) -ForegroundColor DarkGray
