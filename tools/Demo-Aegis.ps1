#Requires -Version 5.1
<#
.SYNOPSIS
    Aegis-Immune 一键演示（安全、只读、不修改系统）。
.DESCRIPTION
    给评委/新用户"3 分钟看到效果"的引导式演示：

      第 1 步  环境体检：守护进程 / 计划任务 / Sysmon / 免疫耐受 四项状态
      第 2 步  规则自测：16 条内置合成事件，逐条验证 R1–R19 是否命中
      第 3 步  真实采集：跑一次 -Once（只读统计），展示采集/命中/压制/耗时
      第 4 步  降噪说明：读取免疫耐受条目数与最近压制数
      第 5 步  给出控制台入口

    本脚本不安装、不修改、不删除任何东西；所有动作都是只读或内存内运算。

.PARAMETER Minutes
    第 3 步采集窗口（默认 5 分钟）。
.PARAMETER Quick
    跳过第 3 步的真实采集（只跑自测）。

.EXAMPLE
    .\Demo-Aegis.ps1
    .\Demo-Aegis.ps1 -Minutes 15
#>
[CmdletBinding()]
param(
    [int]$Minutes = 5,
    [switch]$Quick
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$collector = Join-Path $root 'computer\Sysmon-Collector.ps1'
$tolerance = Join-Path $root 'computer\immune-tolerance.json'
$console = Join-Path $root 'web\启动控制台.bat'

function Section([string]$n, [string]$t) {
    Write-Host ''
    Write-Host ('━' * 62) -ForegroundColor DarkGray
    Write-Host (' 第 {0} 步  {1}' -f $n, $t) -ForegroundColor Cyan
    Write-Host ('━' * 62) -ForegroundColor DarkGray
}
function Ok([string]$m) { Write-Host ('  ✅ ' + $m) -ForegroundColor Green }
function Info([string]$m) { Write-Host ('  ·  ' + $m) -ForegroundColor Gray }
function Warn([string]$m) { Write-Host ('  ⚠  ' + $m) -ForegroundColor Yellow }

Write-Host ''
Write-Host '  ╔══════════════════════════════════════════════════════════╗' -ForegroundColor DarkCyan
Write-Host '  ║        Aegis-Immune 演示  ·  双沙箱免疫安全中枢           ║' -ForegroundColor DarkCyan
Write-Host '  ║        分层 · 特异 · 自愈 · 有记忆 · 可审计              ║' -ForegroundColor DarkCyan
Write-Host '  ╚══════════════════════════════════════════════════════════╝' -ForegroundColor DarkCyan
Info '本演示只读：不安装、不改配置、不删文件。'

# ---------- 第 1 步 ----------
Section 1 '环境体检（四个关键指标）'

$daemonNames = @('Guardian.ps1', 'PopupBlocker.ps1', 'Monitor.ps1', 'Watchdog')
$runningDaemons = New-Object System.Collections.Generic.HashSet[string]
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
    $cmd = [string]$_.CommandLine
    foreach ($n in $daemonNames) {
        if ($cmd -match [regex]::Escape($n)) { [void]$runningDaemons.Add($n) }
    }
}
$daemonCount = $runningDaemons.Count
$tasks = @(Get-ScheduledTask -TaskName 'Aegis*' -ErrorAction SilentlyContinue)
$svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
$tolCount = 0
if (Test-Path $tolerance) {
    try {
        $json = Get-Content $tolerance -Raw -Encoding UTF8 | ConvertFrom-Json
        function Count-Rules($o) {
            if ($null -eq $o) { return 0 }
            if ($o -is [array]) { $s = 0; foreach ($x in $o) { $s += (Count-Rules $x) }; return $s }
            if ($o -is [pscustomobject]) {
                $s = 0
                foreach ($p in $o.PSObject.Properties) { if ($p.Name -eq 'label') { continue }; $s += (Count-Rules $p.Value) }
                return $s
            }
            return 1
        }
        $tolCount = (Count-Rules $json.categories) + (Count-Rules $json.forbiddenTargets) + (Count-Rules $json.cmdlinePatterns)
    } catch { $tolCount = -1 }
}

Write-Host ''
Write-Host ('  守护进程        : ' + $(if ($daemonCount -ge 4) { $daemonCount.ToString() + ' / 4  ✅' } else { $daemonCount.ToString() + ' / 4  ⚠' })) -ForegroundColor $(if ($daemonCount -ge 4) { 'Green' } else { 'Yellow' })
Write-Host ('  计划任务        : ' + $tasks.Count + ' 个  ' + $(if ($tasks.Count -ge 4) { '✅' } else { '⚠' }))
Write-Host ('  Sysmon64 服务   : ' + $(if ($svc) { $svc.Status.ToString() + '  ' + $(if ($svc.Status -eq 'Running') { '✅' } else { '⚠' }) } else { '未安装  ⚠' }))
Write-Host ('  免疫耐受条目    : ' + $(if ($tolCount -ge 0) { $tolCount.ToString() + ' 条  ' + $(if ($tolCount -ge 40) { '✅' } else { '⚠ 白名单可能未加载' }) } else { '读取失败 ⚠' }))

if ($daemonCount -lt 4) { Warn '守护进程不足 4 个，可执行 Deploy-All.ps1 修复' }
if (-not $svc -or $svc.Status -ne 'Running') { Warn 'Sysmon 未运行，检测能力受限' }

# ---------- 第 2 步 ----------
Section 2 '规则自测（16 条内置合成事件，内存内运算）'
if (-not (Test-Path $collector)) { Write-Host '  ❌ 找不到 Sysmon-Collector.ps1' -ForegroundColor Red; exit 1 }

$out = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector -SelfTest 2>&1) | Out-String
$pass = ([regex]::Matches($out, '(?i)\bPASS\b')).Count
$fail = ([regex]::Matches($out, '(?i)\bFAIL\b')).Count
Write-Host ''
$out -split "`n" | Where-Object { $_.Trim() } | ForEach-Object {
    $line = $_.TrimEnd()
    if ($line -match '(?i)PASS') { Write-Host ('  ' + $line) -ForegroundColor Green }
    elseif ($line -match '(?i)FAIL') { Write-Host ('  ' + $line) -ForegroundColor Red }
    else { Write-Host ('  ' + $line) -ForegroundColor Gray }
}
Write-Host ''
if ($fail -eq 0 -and $pass -gt 0) { Ok ('自测通过：' + $pass + ' / ' + ($pass + $fail)) }
else { Warn ('自测结果：通过 ' + $pass + ' / 失败 ' + $fail) }

# ---------- 第 3 步 ----------
if (-not $Quick) {
    Section 3 ('真实采集（最近 ' + $Minutes + ' 分钟，只读统计）')
    Info '正在采集 Sysmon 事件并按 19 条规则判定……'
    Write-Host ''
    $stat = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector -Once -Minutes $Minutes -Quiet 2>&1) | Out-String
    $stat -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { Write-Host ('  ' + $_.TrimEnd()) -ForegroundColor Gray }
    if ($stat -match '采集\s+(\d+)') { Ok ('采集 ' + $Matches[1] + ' 条事件') }
    if ($stat -match '命中\s+(\d+)') { Ok ('命中 ' + $Matches[1] + ' 条告警') }
    if ($stat -match '压制\s+(\d+)') { Info ('免疫耐受压制 ' + $Matches[1] + ' 条噪声（这就是"降噪"的实际效果）') }
    if ($stat -match '耗时\s+(\d+)\s*ms') { Info ('耗时 ' + $Matches[1] + ' ms（目标：单次 < 30 秒）') }
}

# ---------- 第 4 步 ----------
Section 4 '免疫耐受（本系统的"灵魂"）'
Info '它回答一个问题：怎么在"该报的报"和"别烦我"之间取平衡。'
Info '白名单不是散落在脚本里的 if 判断，而是统一 JSON + 生命周期工具（预览 / 加白 / 撤销）。'
if (Test-Path $tolerance) {
    $size = [math]::Round((Get-Item $tolerance).Length / 1KB, 1)
    Write-Host ('  配置文件：' + $tolerance + '（' + $size + ' KB，' + $tolCount + ' 条）') -ForegroundColor Gray
}
Info '撤销一条：computer\Add-ImmuneTolerance.ps1 -Undo -Name <进程名>'

# ---------- 第 5 步 ----------
Section 5 '下一步'
Write-Host '  · 打开控制台（图形界面）：' -ForegroundColor Gray
Write-Host ('      ' + $console) -ForegroundColor White
Write-Host '  · 看使用指南（写给使用者）：' -ForegroundColor Gray
Write-Host ('      ' + (Join-Path $root 'docs\使用指南.md')) -ForegroundColor White
Write-Host '  · 看自我评估（我知道自己弱在哪）：' -ForegroundColor Gray
Write-Host ('      ' + (Join-Path $root 'Production-Readiness-Review.md')) -ForegroundColor White
Write-Host ''
Write-Host '  演示结束。以上每一步都可在本机复现。' -ForegroundColor Cyan
Write-Host ''
