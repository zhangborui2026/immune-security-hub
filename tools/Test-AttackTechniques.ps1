# -*- coding: utf-8 -*-
<#
.SYNOPSIS
    真实攻击技术验证（安全、可回滚）：用无害命令触发 T1218/T1053/T1059，
    验证 Aegis 的检测链路能抓到真实 Sysmon 事件。

.DESCRIPTION
    只使用"技术手法"而非恶意样本：
      T1218.010  regsvr32 代理执行（/i: 参数，指向 System32 无害 DLL，不联网）
      T1053.005  计划任务创建（测试任务，执行后立即删除）
      T1059.001  PowerShell 编码命令（只打印标记字符串）

    不落持久化、不联网下载、不修改系统文件；所有测试对象在 finally 中清理。
    本脚本用于证明"检测器对真实攻击手法的可见性"，不证明"查杀真实木马"。

.PARAMETER OutDir
    证据输出目录（默认 C:\Logs\reports）。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\Test-AttackTechniques.ps1
#>
[CmdletBinding()]
param(
    [string]$OutDir = 'C:\Logs\reports'
)

$ErrorActionPreference = 'Continue'  # 验证脚本：单条技术失败不中断，记录后继续
$testTask = 'AegisCIVTest_T1053'
$start = Get-Date
$events = @()

function Write-Evidence([string]$name, [string]$cmd, [string]$result) {
    Write-Host ('  [{0}] {1} -> {2}' -f $name, $cmd, $result)
}

function Invoke-Technique([string]$id, [string]$name, [scriptblock]$action) {
    $before = (Get-Date)
    $err = $null
    try {
        & $action 2>&1 | Out-Null
    } catch { $err = $_.Exception.Message }
    $script:events += [pscustomobject]@{
        id = $id; name = $name; at = $before.ToString('yyyy-MM-ddTHH:mm:ss'); error = $err
    }
    Write-Evidence $id $name $(if ($err) { '执行异常（仍记录事件）：' + $err } else { '已执行' })
}

Write-Host ('真实攻击技术验证开始：{0}' -f $start.ToString('yyyy-MM-dd HH:mm:ss'))

# 1) T1218.010：regsvr32 代理执行（无网络、无害 DLL）
Invoke-Technique 'T1218.010' 'regsvr32 代理执行（/i: 参数）' {
    $sys = Join-Path $env:windir 'System32\zipfldr.dll'
    & regsvr32.exe /s /u /n /i:aegis_validation_test $sys
}

# 2) T1053.005：计划任务创建（5 分钟后自删；先确保删除旧任务）
Invoke-Technique 'T1053.005' '计划任务创建（测试任务）' {
    & schtasks.exe /delete /tn $testTask /f 2>&1 | Out-Null
    $at = (Get-Date).AddMinutes(5).ToString('HH:mm')
    & schtasks.exe /create /tn $testTask /tr 'cmd.exe /c exit 0' /sc ONCE /st $at /f 2>&1 | Out-Null
}

# 3) T1059.001：PowerShell 编码命令（只打印标记）
Invoke-Technique 'T1059.001' 'PowerShell 编码命令（打印标记）' {
    $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Output AEGIS_T1059_VALIDATION'))
    & powershell.exe -NoProfile -EncodedCommand $b64 2>&1 | Out-Null
}

# 清理（无论成功失败都删测试任务）
try { & schtasks.exe /delete /tn $testTask /f 2>&1 | Out-Null; Write-Host '  已清理测试计划任务' } catch { Write-Host ('  清理任务失败：' + $_.Exception.Message) }

# 等待 Sysmon 落盘，并手动跑一次检测器（避免等 15 分钟周期）
Start-Sleep -Seconds 2
$collector = Join-Path $PSScriptRoot '..\computer\Sysmon-Collector.ps1'
Write-Host '  触发检测器 -Once（最近 10 分钟）...'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector -Once -Minutes 10 2>&1 | Out-Null

# 读取本次时间窗内的告警
$alertFile = 'C:\Logs\Sysmon-Alerts.jsonl'
$alerts = @()
if (Test-Path $alertFile) {
    $alerts = @(Get-Content $alertFile -Encoding UTF8 | ForEach-Object {
        try { $r = $_ | ConvertFrom-Json; if ([datetime]$r.ts -ge $start.AddMinutes(-2)) { $r } } catch { }
    })
}

$ruleHits = @{}
foreach ($a in $alerts) { $ruleHits[[string]$a.rule] = 1 + $(if ($ruleHits.ContainsKey([string]$a.rule)) { $ruleHits[[string]$a.rule] } else { 0 }) }

# 输出证据
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$stamp = $start.ToString('yyyyMMdd-HHmmss')
$jsonPath = Join-Path $OutDir ('attack-technique-validation-{0}.json' -f $stamp)
$mdPath = Join-Path $OutDir ('attack-technique-validation-{0}.md' -f $stamp)
$report = [pscustomobject]@{
    started_at = $start.ToString('yyyy-MM-ddTHH:mm:ss')
    finished_at = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    techniques = $events
    alert_count = $alerts.Count
    rules = $ruleHits
    alerts = $alerts
    note = '仅验证真实攻击手法的检测可见性；未使用恶意样本，未落持久化。'
}
[System.IO.File]::WriteAllText($jsonPath, ($report | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))

$md = @()
$md += '# 真实攻击技术验证报告'
$md += ''
$md += ('- 开始：{0}' -f $start.ToString('yyyy-MM-dd HH:mm:ss'))
$md += ('- 结束：{0}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
$md += ''
$md += '## 执行的技术'
$md += ''
$md += '| 技术 | 说明 | 结果 |'
$md += '| :--- | :--- | :--- |'
foreach ($e in $events) { $md += ('| {0} | {1} | {2} |' -f $e.id, $e.name, $(if ($e.error) { '异常：' + $e.error } else { '已执行' })) }
$md += ''
$md += '## 检测结果'
$md += ''
$md += ('- 本次时间窗内告警：**{0}** 条' -f $alerts.Count)
foreach ($k in ($ruleHits.Keys | Sort-Object)) { $md += ('  - {0}: {1}' -f $k, $ruleHits[$k]) }
$md += ''
$md += '> 说明：只验证"真实攻击手法是否被看见"；未使用恶意样本，不落持久化，测试任务已删除。'
$md += ''
[System.IO.File]::WriteAllText($mdPath, ($md -join "`n"), (New-Object System.Text.UTF8Encoding($false)))

Write-Host ''
Write-Host ('结果：告警 {0} 条；规则命中：{1}' -f $alerts.Count, (($ruleHits.Keys | Sort-Object | ForEach-Object { $_ + '=' + $ruleHits[$_] }) -join ', '))
Write-Host ('证据：{0}' -f $mdPath)
Write-Host ('      {0}' -f $jsonPath)
