#Requires -Version 5.1
<#
.SYNOPSIS
    360 回归事件取证：什么时候被装回来的（只读）。
#>
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

Write-Host '=== 1) 当前 360 进程 ===' -ForegroundColor Cyan
Get-Process | Where-Object { $_.ProcessName -match '360|qihoo|QHSafe|QHActiveDefense|ZhuDongFangYu|safe' } |
    Select-Object ProcessName, Id, StartTime, Path | Format-Table -AutoSize | Out-String | Write-Host

Write-Host '=== 2) 服务与驱动（含安装时间近似值）===' -ForegroundColor Cyan
Get-CimInstance Win32_Service | Where-Object { $_.Name -match '360|qihoo|QHSafe|ZhuDong' } |
    Select-Object Name, State, StartMode, PathName | Format-Table -AutoSize | Out-String | Write-Host
Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -match '360|qihoo|QHSafe|ZhuDong' } |
    Select-Object Name, State, StartMode, PathName | Format-Table -AutoSize | Out-String | Write-Host

Write-Host '=== 3) 计划任务 ===' -ForegroundColor Cyan
Get-ScheduledTask | Where-Object { $_.TaskName -match '360|qihoo' -or (($_.Actions | ForEach-Object { $_.Execute }) -join ' ') -match '360|qihoo' } |
    Select-Object TaskPath, TaskName, State | Format-Table -AutoSize | Out-String | Write-Host

Write-Host '=== 4) 注册表卸载项（含 InstallDate）===' -ForegroundColor Cyan
foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
                  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') {
    foreach ($k in Get-ChildItem $root) {
        $p = Get-ItemProperty $k.PSPath
        $text = ($p.DisplayName, $p.Publisher, $p.InstallLocation) -join ' '
        if ($text -match '360|奇虎|qihoo') {
            Write-Host ('  ' + $p.DisplayName)
            Write-Host ('    版本=' + $p.DisplayVersion + '  安装日期=' + $p.InstallDate + '  位置=' + $p.InstallLocation)
            Write-Host ('    键=' + ($k.PSPath -replace '.*Registry::', ''))
        }
    }
}

Write-Host '=== 5) 安装目录时间戳（关键证据）===' -ForegroundColor Cyan
$dirs = @(
    'C:\Program Files (x86)\360', 'C:\Program Files\360',
    'C:\ProgramData\360safe', 'C:\ProgramData\360',
    "$env:LOCALAPPDATA\360Chrome", "$env:APPDATA\360safe",
    'C:\Users\Administrator\AppData\Roaming\360safe',
    'C:\Users\Administrator\AppData\Roaming\360se6',
    'D:\Program Files (x86)\360', 'D:\360',
    'C:\Windows\System32\drivers\360FsFlt.sys'
)
foreach ($d in $dirs) {
    if (Test-Path $d) {
        $i = Get-Item $d
        Write-Host ('  ' + $d)
        Write-Host ('    创建=' + $i.CreationTime + '  修改=' + $i.LastWriteTime)
    }
}

Write-Host '=== 6) 安装包残留（下载目录中的 360 安装文件）===' -ForegroundColor Cyan
$dl = @("$env:USERPROFILE\Downloads", "$env:TEMP", 'D:\Temp', "$env:USERPROFILE\Desktop")
foreach ($d in $dl) {
    if (Test-Path $d) {
        Get-ChildItem $d -File -Filter '*360*' -Recurse -Depth 1 |
            Sort-Object LastWriteTime -Descending | Select-Object -First 8 |
            ForEach-Object { Write-Host ('  ' + $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm') + '  ' + [math]::Round($_.Length/1MB,1) + ' MB  ' + $_.FullName) }
    }
}

Write-Host '=== 7) 服务安装事件（System 日志 7045）===' -ForegroundColor Cyan
Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045 } -MaxEvents 200 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match '360|qihoo|QHSafe' } |
    Select-Object -First 10 |
    ForEach-Object { Write-Host ('  ' + $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss') + '  ' + (($_.Message -split "`n")[0])) }

Write-Host '=== 8) 程序安装事件（Application 日志 MsiInstaller / 11707）===' -ForegroundColor Cyan
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 11707, 11724 } -MaxEvents 100 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match '360|qihoo' } |
    Select-Object -First 8 |
    ForEach-Object { Write-Host ('  ' + $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss') + '  ' + (($_.Message -split "`n")[0])) }

Write-Host '=== 9) Sysmon 中的 360 进程创建（EventID 1）===' -ForegroundColor Cyan
$ev = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5000 -ErrorAction SilentlyContinue |
    Where-Object { $_.Id -eq 1 -and $_.Message -match '360' }
$ev | Select-Object -First 10 | ForEach-Object {
    $m = ($_.Message -split "`n" | Where-Object { $_ -match 'Image:|ParentImage:|UtcTime:' }) -join '  '
    Write-Host ('  ' + $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss') + '  ' + $m.Trim())
}
Write-Host ('  命中条数: ' + @($ev).Count)

Write-Host '=== 10) Prefetch（首次运行时间）===' -ForegroundColor Cyan
Get-ChildItem 'C:\Windows\Prefetch' -Filter '360*.pf' -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 10 |
    ForEach-Object { Write-Host ('  ' + $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm') + '  创建=' + $_.CreationTime.ToString('yyyy-MM-dd HH:mm') + '  ' + $_.Name) }

Write-Host '=== 11) Aegis 告警日志中的 360 相关记录 ===' -ForegroundColor Cyan
$log = 'C:\Logs\Sysmon-Alerts.jsonl'
if (Test-Path $log) {
    Get-Content $log | ForEach-Object { try { $_ | ConvertFrom-Json } catch { } } |
        Where-Object { $_.image -match '360|qihoo' -or $_.detail -match '360|qihoo' -or $_.target -match '360|qihoo' } |
        Select-Object -Last 10 |
        ForEach-Object { Write-Host ('  ' + $_.ts + ' [' + $_.rule + '] ' + $_.detail) }
} else { Write-Host '  无告警日志' }

Write-Host '=== 12) Defender 检测历史（近 7 天）===' -ForegroundColor Cyan
Get-MpThreatDetection -ErrorAction SilentlyContinue |
    Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-7) } |
    Sort-Object InitialDetectionTime -Descending | Select-Object -First 10 |
    ForEach-Object {
        $t = Get-MpThreat -ThreatID $_.ThreatID -ErrorAction SilentlyContinue
        Write-Host ('  ' + $_.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm:ss') + '  ' + $(if ($t) { $t.ThreatName } else { 'ID=' + $_.ThreatID }) + '  ' + $_.Resources)
    }
