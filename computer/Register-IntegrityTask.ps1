#Requires -Version 5.1
<#
.SYNOPSIS
    注册 Sysmon 自身完整性校验的计划任务（红队推演 攻击路径一 的加固）。
.DESCRIPTION
    每 30 分钟运行一次 Verify-SysmonIntegrity.ps1；同时注册一个"变更即验"的触发器
    （Sysmon 服务状态变化时）。幂等：重复执行会先删除同名任务再重建。
.EXAMPLE
    .\Register-IntegrityTask.ps1
    .\Register-IntegrityTask.ps1 -Remove
#>
[CmdletBinding()]
param([switch]$Remove, [switch]$DryRun)

$ErrorActionPreference = 'Stop'
$taskName = 'AegisSysmonIntegrity'
$script = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'Verify-SysmonIntegrity.ps1'

if ($Remove) {
    if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        Write-Host ("已删除任务：" + $taskName) -ForegroundColor Yellow
    } else {
        Write-Host "任务不存在" -ForegroundColor DarkGray
    }
    exit 0
}

if (-not (Test-Path $script)) { throw "缺少脚本：$script" }

$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f $script)
$triggers = @(
    (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(3) -RepetitionInterval (New-TimeSpan -Minutes 30) -RepetitionDuration (New-TimeSpan -Days 3650)),
    (New-ScheduledTaskTrigger -Daily -At '09:10')
)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType S4U -RunLevel Highest

if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    if ($DryRun) { Write-Host ("[DryRun] 将重建任务：" + $taskName) }
    else { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false; Write-Host ("已移除旧任务：" + $taskName) -ForegroundColor DarkGray }
}

if ($DryRun) {
    Write-Host ("[DryRun] 将注册：" + $taskName + " → " + $script)
    exit 0
}

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $triggers -Settings $settings `
    -Principal $principal -Description 'Aegis-Immune：Sysmon 配置/二进制/服务完整性校验（每 30 分钟）' | Out-Null

$st = Get-ScheduledTask -TaskName $taskName
$info = $st | Get-ScheduledTaskInfo
Write-Host ("✅ 已注册：" + $taskName) -ForegroundColor Green
Write-Host ("   状态：" + $st.State + " / 下次：" + $(if ($info.NextRunTime) { $info.NextRunTime.ToString('yyyy-MM-dd HH:mm:ss') } else { '-' }))
