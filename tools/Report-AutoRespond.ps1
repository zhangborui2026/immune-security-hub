#Requires -Version 5.1
<#
.SYNOPSIS
    自动查杀观察报告：汇总 C:\Logs\AutoRespond.jsonl，判断"一周内有没有误伤"。
.DESCRIPTION
    自动查杀（游击战 + 人工确认）默认开启后，需要观察真实环境里的误报/误冻结。
    本脚本只读日志，输出：
      - 时间窗内的事件总数、按结果分布（已查杀 / 仅冻结 / 保持冻结 / 失败）
      - 按规则分布（R16/R19 等）、按天分布
      - 当前待确认项、隔离区文件数与体积
      - 最近 5 条明细
    -Json 时额外输出 JSON，便于留档或给定时任务写报告。
.PARAMETER Days
    观察窗口（默认 7 天）。
.PARAMETER Json
    同时输出 JSON 到指定路径（默认 C:\Logs\AutoRespond-report-<时间>.json）。
.PARAMETER LogFile
    响应日志路径（默认 C:\Logs\AutoRespond.jsonl）。
.EXAMPLE
    powershell -File tools\Report-AutoRespond.ps1
    powershell -File tools\Report-AutoRespond.ps1 -Days 14 -Json C:\Logs\ar-report.json
#>
[CmdletBinding()]
param(
    [int]$Days = 7,
    [string]$Json = '',
    [string]$LogFile = 'C:\Logs\AutoRespond.jsonl',
    [string]$PendingFile = 'C:\Logs\AutoRespond-pending.json',
    [string]$QuarantineDir = 'C:\Ops\quarantine\auto'
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$cut = (Get-Date).AddDays(-1 * [Math]::Abs($Days))

$entries = @()
if (Test-Path -LiteralPath $LogFile) {
    foreach ($line in Get-Content -LiteralPath $LogFile -Encoding UTF8) {
        if (-not $line.Trim()) { continue }
        try {
            $o = $line | ConvertFrom-Json
            if ($o.ts) {
                try { if ([datetime]$o.ts -lt $cut) { continue } } catch { }
            }
            $entries += $o
        } catch { }
    }
}

function Group-Count($items, [string]$key) {
    $items | Group-Object -Property { [string]$_.$key } | Sort-Object Count -Descending | ForEach-Object {
        [pscustomobject]@{ key = $_.Name; count = $_.Count }
    }
}

$byResult = @(Group-Count $entries 'result')
$byRule = @(Group-Count $entries 'rule')

# 按天
$byDay = @()
if ($entries.Count -gt 0) {
    $byDay = $entries | Group-Object -Property { try { ([datetime]$_.ts).ToString('yyyy-MM-dd') } catch { '?' } } |
        Sort-Object Name | ForEach-Object { [pscustomobject]@{ day = $_.Name; count = $_.Count } }
}

# 待确认
$pending = @()
if (Test-Path -LiteralPath $PendingFile) {
    try { $pending = @(Get-Content -LiteralPath $PendingFile -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { }
}

# 隔离区
$qFiles = @()
if (Test-Path -LiteralPath $QuarantineDir) {
    $qFiles = @(Get-ChildItem -LiteralPath $QuarantineDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike 'evidence_*' })
}
$qSizeMB = 0
if ($qFiles.Count -gt 0) { $qSizeMB = [math]::Round((($qFiles | Measure-Object Length -Sum).Sum) / 1MB, 2) }

$report = [pscustomobject]@{
    generatedAt = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
    windowDays = [Math]::Abs($Days)
    total = $entries.Count
    byResult = $byResult
    byRule = $byRule
    byDay = $byDay
    pendingCount = $pending.Count
    pending = $pending
    quarantinedFiles = $qFiles.Count
    quarantinedMB = $qSizeMB
    recent = @($entries | Select-Object -Last 5)
}

# 文本输出
Write-Host ('=== 自动查杀观察报告（最近 ' + [Math]::Abs($Days) + ' 天）===') -ForegroundColor Cyan
Write-Host ('  生成: ' + $report.generatedAt)
Write-Host ('  日志: ' + $LogFile)
Write-Host ''
Write-Host ('  事件总数: ' + $report.total) -ForegroundColor $(if ($report.total -eq 0) { 'Yellow' } else { 'Gray' })
if ($byResult.Count) {
    Write-Host '  按结果:'
    $byResult | ForEach-Object { Write-Host ('    ' + $_.key + '  ' + $_.count) -ForegroundColor Gray }
}
if ($byRule.Count) {
    Write-Host '  按规则:'
    $byRule | ForEach-Object { Write-Host ('    ' + $_.key + '  ' + $_.count) -ForegroundColor Gray }
}
if ($byDay.Count) {
    Write-Host '  按天:'
    $byDay | ForEach-Object { Write-Host ('    ' + $_.day + '  ' + $_.count) -ForegroundColor Gray }
}
Write-Host ''
Write-Host ('  待确认: ' + $report.pendingCount + ' 个')
Write-Host ('  隔离区: ' + $report.quarantinedFiles + ' 个文件 / ' + $report.quarantinedMB + ' MB')
if ($pending.Count) {
    $pending | ForEach-Object { Write-Host ('    待确认 id=' + $_.id + ' ' + $_.name + ' pid=' + $_.pid + ' 规则=' + $_.rule + ' 状态=' + $_.status) -ForegroundColor Yellow }
}
if ($report.recent.Count) {
    Write-Host ''
    Write-Host '  最近 5 条:'
    $report.recent | ForEach-Object {
        Write-Host ('    ' + $_.ts + ' | ' + $_.rule + ' | ' + $_.name + ' | ' + $_.result + ' | ' + (($_.actions) -join ' → ')) -ForegroundColor DarkGray
    }
}

# 判断提示
Write-Host ''
if ($report.pendingCount -gt 0) {
    Write-Host '  提示：有待确认项，请运行 computer\Confirm-Quarantine.ps1 -List 处理。' -ForegroundColor Yellow
} elseif ($report.total -eq 0) {
    Write-Host '  提示：窗口内没有自动查杀事件（可能没有高危告警，或任务未启用）。' -ForegroundColor Gray
} else {
    Write-Host '  提示：无待确认项；请人工核对上方"按规则/按天"是否有异常（例如同一进程反复出现 = 误报候选）。' -ForegroundColor Gray
}
Write-Host ''
Write-Host '  误报判断标准：同一进程多次被冻结/查杀、或明显是正常开发工具 → 加入免疫耐受白名单或调整规则。' -ForegroundColor Gray

if ($Json) {
    $outPath = $Json
} else {
    $outPath = Join-Path 'C:\Logs' ('AutoRespond-report-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
}
try {
    [System.IO.File]::WriteAllText($outPath, ($report | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ('  JSON: ' + $outPath) -ForegroundColor DarkGray
} catch {
    Write-Host ('  ⚠ JSON 写入失败: ' + $_.Exception.Message) -ForegroundColor Red
}
exit 0
