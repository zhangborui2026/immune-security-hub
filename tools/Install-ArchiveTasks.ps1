#Requires -Version 5.1
<#
.SYNOPSIS
    注册 P0-A / P1-A 的本地定时任务（幂等）。
.DESCRIPTION
    - AegisLogArchive：每小时增量归档蜜罐日志到 C:\Logs\archive\aegis（保留 7 天）；
    - AegisAnchorSync：每小时拉取 AI-CAP 链头到 C:\Logs\anchors（本地 Windows 第二信任域）。
    以 Administrator + S4U 运行，避免 SYSTEM 账户无法读取用户 SSH 私钥。
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$tasks = @(
    @{ Name = 'AegisAnchorSync'; Script = 'C:\Ops\tools\Sync-AiCapAnchor.ps1'; Desc = 'Aegis P1-A: 每小时拉取 AI-CAP 链头到本地 Windows 锚点' },
    @{ Name = 'AegisLogArchive'; Script = 'C:\Ops\tools\Sync-LogArchive.ps1'; Desc = 'Aegis P0-A: 每小时增量归档蜜罐日志到本地（保留7天）' },
    @{ Name = 'AegisAnchorOSS'; Script = 'C:\Ops\tools\Sync-AiCapAnchorOSS.ps1'; Desc = 'Aegis P1-B: 每小时把链头摘要写入 OSS 对象锁（未配置时跳过）' },
    @{ Name = 'AegisAcceptanceCheck'; Script = 'C:\Ops\tools\Test-ArchiveAcceptance.ps1'; Desc = 'Aegis P0-A/P1-A: 每天 09:00 自动验收任务/归档/锚点' }
)
foreach ($t in $tasks) {
    $action = New-ScheduledTaskAction -Execute $ps -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $t.Script + '"')
    if ($t.Name -eq 'AegisAcceptanceCheck') {
        $trigger = New-ScheduledTaskTrigger -Daily -At '09:00'
    } else {
        $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(2)) -RepetitionInterval (New-TimeSpan -Hours 1) -RepetitionDuration (New-TimeSpan -Days 3650)
    }
    $principal = New-ScheduledTaskPrincipal -UserId 'Administrator' -LogonType S4U -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable
    Register-ScheduledTask -TaskName $t.Name -Description $t.Desc -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Write-Host ('已注册: ' + $t.Name) -ForegroundColor Green
}
