#Requires -Version 5.1
<#
.SYNOPSIS
    注册 Aegis-Immune 阶段二的计划任务（幂等，可重复执行）。

.DESCRIPTION
    注册两个计划任务：
      AegisSysmonDetect  —— 每 15 分钟运行一次 Sysmon 行为检测（-Once -Minutes 20 -Quiet）
      AegisBaselineDaily —— 每日 03:20 采集一次性能/资源/告警分布基线

    默认以最高权限、隐藏窗口运行；已存在的同名任务会先删除再重建（幂等）。

.PARAMETER Remove
    删除这两个任务，不注册。

.PARAMETER WhatIf2
    仅打印将要执行的动作，不实际注册。

.EXAMPLE
    .\Register-SysmonTasks.ps1
    .\Register-SysmonTasks.ps1 -Remove
#>
[CmdletBinding()]
param(
    [switch]$Remove,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$computerDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$collector = Join-Path $computerDir 'Sysmon-Collector.ps1'
$baseline = Join-Path $computerDir 'Test-AegisBaseline.ps1'

$tasks = @(
    @{
        Name        = 'AegisSysmonDetect'
        Description = 'Aegis-Immune 阶段二：Sysmon 行为规则检测（每 15 分钟）'
        Script      = $collector
        Arguments   = '-Once -Minutes 20 -Quiet'
        Trigger     = { New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 15) -RepetitionDuration (New-TimeSpan -Days 3650) }
    },
    @{
        Name        = 'AegisBaselineDaily'
        Description = 'Aegis-Immune 阶段二：性能与告警基线采集（每日 03:20）'
        Script      = $baseline
        Arguments   = '-Minutes 60 -Samples 2'
        Trigger     = { New-ScheduledTaskTrigger -Daily -At '03:20' }
    }
)

if ($Remove) {
    foreach ($t in $tasks) {
        if (Get-ScheduledTask -TaskName $t.Name -ErrorAction SilentlyContinue) {
            if ($DryRun) { Write-Host ("[DryRun] 将删除任务：$($t.Name)") }
            else {
                Unregister-ScheduledTask -TaskName $t.Name -Confirm:$false
                Write-Host ("已删除任务：$($t.Name)") -ForegroundColor Yellow
            }
        } else {
            Write-Host ("任务不存在，跳过：$($t.Name)") -ForegroundColor DarkGray
        }
    }
    exit 0
}

foreach ($f in @($collector, $baseline)) {
    if (-not (Test-Path $f)) { throw "缺少脚本：$f" }
}

foreach ($t in $tasks) {
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" {1}' -f $t.Script, $t.Arguments)
    $trigger = & $t.Trigger
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 30) `
        -RestartCount 2 -RestartInterval (New-TimeSpan -Minutes 5)
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType S4U -RunLevel Highest

    if (Get-ScheduledTask -TaskName $t.Name -ErrorAction SilentlyContinue) {
        if ($DryRun) { Write-Host ("[DryRun] 将重建任务：$($t.Name)") }
        else {
            Unregister-ScheduledTask -TaskName $t.Name -Confirm:$false
            Write-Host ("已移除旧任务：$($t.Name)") -ForegroundColor DarkGray
        }
    }

    if ($DryRun) {
        Write-Host ("[DryRun] 将注册：{0} → {1} {2}" -f $t.Name, $t.Script, $t.Arguments)
        continue
    }

    Register-ScheduledTask -TaskName $t.Name -Action $action -Trigger $trigger `
        -Settings $settings -Principal $principal -Description $t.Description | Out-Null
    Write-Host ("✅ 已注册：{0}" -f $t.Name) -ForegroundColor Green
}

Write-Host ''
Write-Host '当前状态：' -ForegroundColor Cyan
foreach ($t in $tasks) {
    $st = Get-ScheduledTask -TaskName $t.Name -ErrorAction SilentlyContinue
    if ($st) {
        $info = $st | Get-ScheduledTaskInfo
        $next = if ($info.NextRunTime) { $info.NextRunTime.ToString('yyyy-MM-dd HH:mm:ss') } else { '-' }
        Write-Host ("  {0,-20} {1,-10} 下次 {2}" -f $t.Name, [string]$st.State, $next)
    } else {
        Write-Host ("  {0,-20} 未注册" -f $t.Name) -ForegroundColor Red
    }
}
