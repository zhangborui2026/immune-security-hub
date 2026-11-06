#Requires -Version 5.1
<#
.SYNOPSIS
    Windows 双跑对比：PowerShell 规则引擎 vs Python core（同一批 Sysmon 事件）。
.DESCRIPTION
    目的：证明"抽核"没有改变行为。做法：
      1) wevtutil 导出同一批 Sysmon 事件（XML）；
      2) PowerShell 侧：调用检测器自带的**只读回放模式**
         `Sysmon-Collector.ps1 -ReplayXml <xml>`（真实规则表，不做白名单/限速）；
      3) Python 侧：`adapters.windows.sysmon` 解析同一份 XML → `core.rules`；
      4) 比**可移植规则 R1/R2/R3/R6/R16** 的命中数，差异必须为 0。
    两侧口径一致：都不做免疫耐受压制、不做速率抑制。

.PARAMETER MaxEvents
    导出事件条数上限（默认 5000）。
.PARAMETER OutputReport
    报告路径（默认 docs/platforms/windows-dualrun.md）。
.PARAMETER ReuseXml
    复用已有 XML（不再导出）。
.PARAMETER KeepXml
    保留导出的 XML 以便人工核对。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\Compare-Adapters.ps1
#>
[CmdletBinding()]
param(
    [int]$MaxEvents = 5000,
    [string]$OutputReport = 'docs\platforms\windows-dualrun.md',
    [string]$ReuseXml = '',
    [switch]$KeepXml
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$root = Split-Path -Parent $PSScriptRoot
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$work = Join-Path $root ('quarantine\dualrun\' + $stamp)
New-Item -ItemType Directory -Path $work -Force | Out-Null
$xmlPath = if ($ReuseXml) { $ReuseXml } else { Join-Path $work 'sysmon-events.xml' }
$collector = Join-Path $root 'computer\Sysmon-Collector.ps1'
$portable = @('R1', 'R2', 'R3', 'R6', 'R16')

Write-Host '=== Windows 双跑对比 ===' -ForegroundColor Cyan

# ---------- 1) 导出（或复用） ----------
if (-not $ReuseXml) {
    Write-Host ('  导出事件：' + $MaxEvents + ' 条') -ForegroundColor Gray
    $raw = & wevtutil.exe qe 'Microsoft-Windows-Sysmon/Operational' /f:xml /c:$MaxEvents /rd:true /e:$true 2>&1
    [System.IO.File]::WriteAllText($xmlPath, ($raw -join "`r`n"), (New-Object System.Text.UTF8Encoding($true)))
    Write-Host ('  导出完成：' + [math]::Round((Get-Item $xmlPath).Length / 1KB) + ' KB') -ForegroundColor Gray
} else {
    if (-not (Test-Path $xmlPath)) { throw ('复用的 XML 不存在：' + $xmlPath) }
    Write-Host ('  复用已有 XML：' + $xmlPath) -ForegroundColor Gray
}

# ---------- 2) PowerShell 侧（只读回放） ----------
Write-Host '  [PS] 调用检测器只读回放 …' -ForegroundColor Gray
$replayText = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector -ReplayXml $xmlPath 2>&1) | Out-String
$replayText = $replayText.Trim()
try { $psResult = $replayText | ConvertFrom-Json } catch { throw ('回放输出不是 JSON：' + $replayText) }
if (-not $psResult.events) { throw ('回放失败：' + $replayText) }
$psCounts = @{}
foreach ($p in $portable) { $psCounts[$p] = 0 }
foreach ($p in $psResult.by_rule.PSObject.Properties) {
    if ($psCounts.ContainsKey($p.Name)) { $psCounts[$p.Name] = [int]$p.Value }
}
$allPsRules = ($psResult.by_rule.PSObject.Properties | ForEach-Object { $_.Name + '=' + $_.Value }) -join ' '
Write-Host ('  [PS] 回放 ' + $psResult.events + ' 条事件；全部规则命中：' + $(if ($allPsRules) { $allPsRules } else { '无' })) -ForegroundColor Gray

# ---------- 3) Python 侧 ----------
Write-Host '  [PY] 解析同一份 XML 并跑 core 规则 …' -ForegroundColor Gray
$py = $null
foreach ($c in @('python', 'python3', 'G:\05_Development\Miniconda3\python.exe')) {
    $exe = $null
    $cmd = Get-Command $c -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { $exe = $cmd.Source } elseif (Test-Path $c) { $exe = $c }
    if (-not $exe) { continue }
    $ver = (& $exe --version 2>&1) | Out-String
    if ($LASTEXITCODE -eq 0 -and $ver -match 'Python\s+3\.') { $py = $exe; break }
}
if (-not $py) { throw '未检测到可用的 Python 3（对比需要它）' }
$pyOut = (& $py (Join-Path $root 'tools\compare_adapters.py') --xml $xmlPath --json 2>&1) | Out-String
if ($LASTEXITCODE -ne 0) { throw ('Python 侧失败：' + $pyOut) }
$pyResult = $pyOut | ConvertFrom-Json
$pyCounts = @{}
foreach ($p in $portable) { $pyCounts[$p] = 0 }
foreach ($p in $pyResult.by_rule.PSObject.Properties) {
    if ($pyCounts.ContainsKey($p.Name)) { $pyCounts[$p.Name] = [int]$p.Value }
}
Write-Host ('  [PY] 解析 ' + $pyResult.events + ' 条事件；可移植规则命中：' + (($pyCounts.GetEnumerator() | ForEach-Object { $_.Key + '=' + $_.Value }) -join ' ')) -ForegroundColor Gray

# ---------- 4) 对比 ----------
Write-Host ''
Write-Host '  规则   PS   PY   差异' -ForegroundColor Cyan
$diff = 0
$rows = @()
foreach ($r in $portable) {
    $d = [int]$psCounts[$r] - [int]$pyCounts[$r]
    if ($d -ne 0) { $diff++ }
    $rows += [pscustomobject]@{ Rule = $r; PS = [int]$psCounts[$r]; PY = [int]$pyCounts[$r]; Diff = $d }
    $color = if ($d -eq 0) { 'Green' } else { 'Red' }
    Write-Host ('  {0,-5} {1,3}  {2,3}  {3,3}' -f $r, $psCounts[$r], $pyCounts[$r], $d) -ForegroundColor $color
}
$psTotal = ($portable | ForEach-Object { [int]$psCounts[$_] } | Measure-Object -Sum).Sum
$pyTotal = ($portable | ForEach-Object { [int]$pyCounts[$_] } | Measure-Object -Sum).Sum
$eventDiff = [int]$psResult.events - [int]$pyResult.events

Write-Host ''
if ($diff -eq 0 -and $eventDiff -eq 0) {
    Write-Host ('  ✅ 一致：事件数 PS=' + $psResult.events + ' / PY=' + $pyResult.events + '，可移植规则命中 PS=' + $psTotal + ' / PY=' + $pyTotal + '（差异 0）') -ForegroundColor Green
} else {
    Write-Host ('  ❌ 不一致：规则差异 ' + $diff + ' 条，事件数差异 ' + $eventDiff) -ForegroundColor Red
}

# ---------- 5) 报告 ----------
$md = @()
$md += '# Windows 双跑对比（PowerShell 规则引擎 vs Python core）'
$md += ''
$md += '- 时间：' + (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
$md += '- 主机：' + $env:COMPUTERNAME + ' / ' + [Environment]::OSVersion.VersionString
$md += '- 事件来源：`Microsoft-Windows-Sysmon/Operational`（wevtutil 导出 ' + $psResult.events + ' 条）'
$md += '- 口径：两侧都不做免疫耐受压制、不做速率抑制；只比可移植规则 R1/R2/R3/R6/R16'
$md += '- PS 侧：`Sysmon-Collector.ps1 -ReplayXml`（真实规则表，只读回放）'
$md += '- PY 侧：`tools/compare_adapters.py`（adapters.windows.sysmon → core.rules）'
$md += '- 结论：' + $(if ($diff -eq 0 -and $eventDiff -eq 0) { '**完全一致（差异 0）**' } else { '**规则差异 ' + $diff + ' 条 / 事件数差异 ' + $eventDiff + '**' })
$md += ''
$md += '| 规则 | PowerShell | Python core | 差异 |'
$md += '| :--- | ---: | ---: | ---: |'
foreach ($r in $rows) { $md += ('| ' + $r.Rule + ' | ' + $r.PS + ' | ' + $r.PY + ' | ' + $r.Diff + ' |') }
$md += ''
$md += '| 合计 | ' + $psTotal + ' | ' + $pyTotal + ' | ' + ($psTotal - $pyTotal) + ' |'
$md += ''
$md += 'PS 侧全部规则命中（含 Windows 专属规则，仅供参照）：'
$md += ''
$md += '```'
$md += $(if ($allPsRules) { $allPsRules } else { '(无)' })
$md += '```'
$md += ''
$md += '事件类型分布（Python 侧）：'
$md += ''
$md += '```json'
$md += ($pyResult.types | ConvertTo-Json -Compress)
$md += '```'
$md += ''
$md += '> 复现：`powershell -ExecutionPolicy Bypass -File tools\Compare-Adapters.ps1`'
$reportPath = Join-Path $root $OutputReport
$mdDir = Split-Path $reportPath -Parent
if (-not (Test-Path $mdDir)) { New-Item -ItemType Directory -Path $mdDir -Force | Out-Null }
[System.IO.File]::WriteAllText($reportPath, ($md -join "`r`n"), (New-Object System.Text.UTF8Encoding($true)))
Write-Host ('  报告：' + $reportPath) -ForegroundColor Gray

if (-not $KeepXml -and -not $ReuseXml) { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
exit $(if ($diff -eq 0 -and $eventDiff -eq 0) { 0 } else { 1 })
