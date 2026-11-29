#Requires -Version 5.1
<#
.SYNOPSIS
    把 v1 的 Aegis* PowerShell 计划任务改由无窗口 wscript 启动，减少闪窗。
.DESCRIPTION
    - 只改 Execute 为 powershell.exe 的 Aegis* 任务；
    - 解析原 -File 脚本与其余参数，交给 Run-Hidden.vbs；
    - 保留任务的触发器、身份、设置；幂等。
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$vbs = Join-Path $PSScriptRoot 'Run-Hidden.vbs'
if (-not (Test-Path -LiteralPath $vbs)) { throw "缺少 $vbs" }
$changed = 0
foreach ($t in (Get-ScheduledTask | Where-Object { $_.TaskName -like 'Aegis*' })) {
    $a = $t.Actions[0]
    if ($a.Execute -notmatch 'powershell(\.exe)?$') { continue }
    if ($a.Arguments -notmatch '-File\s+"?([^"\s]+\.ps1)"?\s*(.*)$') { continue }
    $script = $Matches[1]
    $rest = $Matches[2].Trim()
    $args = '"' + $vbs + '" "' + $script + '"'
    if ($rest) { $args += ' ' + $rest }
    $new = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument $args
    Set-ScheduledTask -TaskName $t.TaskName -Action $new | Out-Null
    Write-Host ('hidden: ' + $t.TaskName + ' -> ' + $script) -ForegroundColor Green
    $changed++
}
Write-Host ('完成：' + $changed + ' 个任务已改为无窗口启动')
