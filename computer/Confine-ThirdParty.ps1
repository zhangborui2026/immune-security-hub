#Requires -Version 5.1
<#
.SYNOPSIS
    第三方组件「软禁」：保留功能，切断自启动、联网与对外改写能力。
.DESCRIPTION
    针对 360 系残留组件（护眼精灵 QYDesktopRest / 清理Pro SysCleanPro）执行：
      ① 移除自启动（HKCU Run），保留手动启动
      ② 防火墙阻断其程序联网（入站+出站），不影响本地护眼/清理功能
      ③ 清理Pro 的常驻服务：停止并改为手动启动（不删除，可恢复）
      ④ 壁纸切换到受控文件（由 360browser 壁纸路径导致）
      ⑤ 注册壁纸守卫计划任务（每 2 分钟）
    全部操作先备份到 C:\Ops\quarantine\360-remnants\<时间戳>\，可回滚。

.PARAMETER WhatIf
    仅打印将执行的动作。
#>
[CmdletBinding()]
param(
    [switch]$WhatIf,
    [string]$QYDir = 'C:\Users\Administrator\AppData\Roaming\QYDesktopRest',
    [string]$SysCleanDir = 'C:\Users\Administrator\AppData\Roaming\SysCleanPro'
)

$ErrorActionPreference = 'Continue'
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$backup = Join-Path 'C:\Ops\quarantine' ('360-remnants\confine_' + $stamp)
$log = Join-Path 'C:\Logs' ('360-confine_' + $stamp + '.log')
$wallpaperTarget = 'C:\Users\Administrator\Pictures\Aegis-wallpaper.jpg'

if (-not (Test-Path 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
function Log([string]$m) {
    Write-Host ('  ' + $m)
    Add-Content -LiteralPath $log -Value ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m) -Encoding UTF8
}
if (-not $WhatIf) { New-Item -ItemType Directory -Path $backup -Force | Out-Null }

Write-Host '=== 第三方组件软禁 ==='
if ($WhatIf) { Write-Host '  [WhatIf] 仅演练' -ForegroundColor Yellow }

# ---------- ① 移除护眼精灵自启动 ----------
Write-Host ''
Write-Host '--- ① 护眼精灵：移除自启动（保留手动运行）---'
$runKey = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$props = Get-ItemProperty $runKey -ErrorAction SilentlyContinue
$toRemove = @()
if ($props) {
    $props.PSObject.Properties | Where-Object {
        $_.Name -notmatch '^PS' -and ($_.Name + ' ' + $_.Value) -match 'QYDesktopRest|DesktopRestTray|SysCleanPro'
    } | ForEach-Object { $toRemove += [pscustomobject]@{ Name = $_.Name; Value = $_.Value } }
}
foreach ($item in $toRemove) {
    if ($WhatIf) { Log ('[WhatIf] 将删除自启动：' + $item.Name + ' = ' + $item.Value); continue }
    $regFile = Join-Path $backup ('HKCU_Run_' + $item.Name + '.reg')
    & reg.exe export 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' $regFile /y 2>&1 | Out-Null
    Remove-ItemProperty -Path $runKey -Name $item.Name -Force -ErrorAction SilentlyContinue
    Log ('已移除自启动：' + $item.Name)
}
if ($toRemove.Count -eq 0) { Log '未发现护眼精灵/清理Pro 的自启动项' }

# 停止正在运行的托盘进程（保留程序本体）
Write-Host ''
Write-Host '--- ①b 停止当前托盘进程（程序本体保留）---'
foreach ($pn in 'DesktopRestTray', 'SysCleanPro', '360CleanHelper') {
    $ps = @(Get-Process -Name $pn -ErrorAction SilentlyContinue)
    foreach ($p in $ps) {
        if ($WhatIf) { Log ('[WhatIf] 将结束进程：' + $pn + ' PID=' + $p.Id); continue }
        try { $p.Kill(); Log ('已结束进程：' + $pn + ' PID=' + $p.Id) } catch { Log ('结束失败：' + $pn + ' ' + $_.Exception.Message) }
    }
}

# ---------- ② 防火墙阻断联网 ----------
Write-Host ''
Write-Host '--- ② 切断联网（保留本地功能）---'
$exes = @()
if (Test-Path $QYDir) { $exes += @(Get-ChildItem $QYDir -Filter '*.exe' -File -ErrorAction SilentlyContinue).FullName }
if (Test-Path $SysCleanDir) { $exes += @(Get-ChildItem $SysCleanDir -Filter '*.exe' -File -ErrorAction SilentlyContinue).FullName }
$ruleCount = 0
foreach ($exe in $exes) {
    $tag = 'Aegis-Confine-' + [IO.Path]::GetFileNameWithoutExtension($exe)
    if ($WhatIf) { Log ('[WhatIf] 将阻断联网：' + $exe); continue }
    & netsh advfirewall firewall delete rule name="$tag-out" 2>&1 | Out-Null
    & netsh advfirewall firewall delete rule name="$tag-in" 2>&1 | Out-Null
    & netsh advfirewall firewall add rule name="$tag-out" dir=out "program=$exe" action=block enable=yes 2>&1 | Out-Null
    & netsh advfirewall firewall add rule name="$tag-in" dir=in "program=$exe" action=block enable=yes 2>&1 | Out-Null
    $ruleCount++
}
Log ('已建立 ' + $ruleCount + ' 组联网阻断规则（出站+入站）')

# ---------- ③ 清理Pro 服务：停止 + 改手动 ----------
Write-Host ''
Write-Host '--- ③ 清理Pro 常驻服务：停止并改为手动 ---'
$svc = Get-CimInstance Win32_Service -Filter "Name='SysCleanProService'" -ErrorAction SilentlyContinue
if ($svc) {
    if ($WhatIf) { Log ('[WhatIf] 将停止并将 SysCleanProService 设为 Manual'); }
    else {
        & sc.exe stop SysCleanProService 2>&1 | Out-Null
        Start-Sleep -Seconds 1
        & sc.exe config SysCleanProService start= demand 2>&1 | Out-Null
        $after = Get-CimInstance Win32_Service -Filter "Name='SysCleanProService'"
        Log ('SysCleanProService：状态=' + $after.State + ' 启动=' + $after.StartMode + '（原为 Auto/Running）')
    }
} else { Log '未找到 SysCleanProService' }

# ---------- ④ 壁纸切换到受控文件 ----------
Write-Host ''
Write-Host '--- ④ 壁纸：改用受控文件（切断 360 壁纸路径）---'
$curWp = (Get-ItemProperty 'HKCU:\Control Panel\Desktop' -ErrorAction SilentlyContinue).Wallpaper
Log ('当前壁纸：' + $curWp)
if (-not $WhatIf) {
    $transcoded = "$env:APPDATA\Microsoft\Windows\Themes\TranscodedWallpaper"
    New-Item -ItemType Directory -Path (Split-Path $wallpaperTarget -Parent) -Force | Out-Null
    if (Test-Path $transcoded) {
        Copy-Item $transcoded $wallpaperTarget -Force
        Log ('已把当前视觉壁纸导出为受控文件：' + $wallpaperTarget)
    } elseif ($curWp -and (Test-Path -LiteralPath $curWp)) {
        Copy-Item $curWp $wallpaperTarget -Force
        Log ('已复制当前壁纸为受控文件：' + $wallpaperTarget)
    } else {
        Copy-Item 'C:\Windows\Web\Wallpaper\Windows\img0.jpg' $wallpaperTarget -Force -ErrorAction SilentlyContinue
        Log ('当前壁纸不可用，改用系统默认图作为受控壁纸')
    }
    if (Test-Path $wallpaperTarget) {
        Set-ItemProperty 'HKCU:\Control Panel\Desktop' -Name 'Wallpaper' -Value $wallpaperTarget
        Set-ItemProperty 'HKCU:\Control Panel\Desktop' -Name 'WallpaperStyle' -Value '10'
        Set-ItemProperty 'HKCU:\Control Panel\Desktop' -Name 'TileWallpaper' -Value '0'
        & rundll32.exe user32.dll,UpdatePerUserSystemParameters 2>&1 | Out-Null
        Log '壁纸已切换为受控文件'
    }
} else { Log '[WhatIf] 将把壁纸切换到受控文件' }

# ---------- ⑤ 注册壁纸守卫任务 ----------
Write-Host ''
Write-Host '--- ⑤ 注册壁纸守卫（每 2 分钟）---'
$guard = 'C:\Ops\computer\Wallpaper-Guard.ps1'
if (-not $WhatIf) {
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Quiet' -f $guard)
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 2) -RepetitionDuration (New-TimeSpan -Days 3650)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType S4U -RunLevel Limited
    if (Get-ScheduledTask -TaskName 'AegisWallpaperGuard' -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName 'AegisWallpaperGuard' -Confirm:$false
    }
    Register-ScheduledTask -TaskName 'AegisWallpaperGuard' -Action $action -Trigger $trigger `
        -Settings $settings -Principal $principal -Description 'Aegis-Immune：阻止第三方组件改写桌面壁纸' | Out-Null
    Log '已注册计划任务 AegisWallpaperGuard（每 2 分钟）'
} else { Log '[WhatIf] 将注册 AegisWallpaperGuard 任务' }

Write-Host ''
Write-Host '=== 完成 ===' -ForegroundColor Cyan
Write-Host ('  备份: ' + $backup) -ForegroundColor DarkGray
Write-Host ('  日志: ' + $log) -ForegroundColor DarkGray
Write-Host '  回滚：导入备份 .reg；netsh 删除 Aegis-Confine-* 规则；sc config SysCleanProService start= auto' -ForegroundColor DarkGray
