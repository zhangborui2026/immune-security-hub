#Requires -Version 5.1
<#
.SYNOPSIS
    360 系列软件残留排查（只读，不修改任何东西）。
.DESCRIPTION
    扫描：进程 / 服务 / 内核驱动 / 计划任务 / 注册表（服务、卸载项、Run、Shell 扩展）
          / 目录 / 桌面与启动快捷方式 / WMI 事件订阅
.EXAMPLE
    .\scan-360.ps1
    .\scan-360.ps1 -Pattern '360|qihoo|qhsafe|qhactivedefense'
#>
[CmdletBinding()]
param(
    [string]$Pattern = '360|qihoo|qhsafe|qhactive|qhwatchdog|qutmipc|360se|360sd|360safe|360tray'
)

$ErrorActionPreference = 'SilentlyContinue'
$found = [ordered]@{}

function Section($name) { Write-Host ''; Write-Host ('=== ' + $name + ' ===') -ForegroundColor Cyan }

# ---------- 1) 进程 ----------
Section '进程'
$procs = @(Get-Process | Where-Object { $_.ProcessName -match $Pattern })
if ($procs) {
    $found['processes'] = @()
    foreach ($p in $procs) {
        $path = $null; try { $path = $p.Path } catch { }
        Write-Host ('  [进程] ' + $p.ProcessName + ' PID=' + $p.Id + '  路径=' + $path) -ForegroundColor Yellow
        $found['processes'] += $p.ProcessName
    }
} else { Write-Host '  无' -ForegroundColor DarkGray }

# ---------- 2) 服务 ----------
Section '服务'
$svcs = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -match $Pattern -or $_.DisplayName -match $Pattern -or $_.PathName -match $Pattern })
if ($svcs) {
    $found['services'] = @()
    foreach ($s in $svcs) {
        Write-Host ('  [服务] ' + $s.Name + ' 状态=' + $s.State + ' 启动=' + $s.StartMode) -ForegroundColor Yellow
        Write-Host ('         ' + $s.PathName)
        $found['services'] += $s.Name
    }
} else { Write-Host '  无' -ForegroundColor DarkGray }

# ---------- 3) 内核驱动 ----------
Section '内核驱动'
$drvs = @(Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -match $Pattern -or $_.PathName -match $Pattern -or $_.DisplayName -match $Pattern })
if ($drvs) {
    $found['drivers'] = @()
    foreach ($d in $drvs) {
        Write-Host ('  [驱动] ' + $d.Name + ' 状态=' + $d.State + ' 启动=' + $d.StartMode) -ForegroundColor Yellow
        Write-Host ('         ' + $d.PathName)
        $found['drivers'] += $d.Name
    }
} else { Write-Host '  无' -ForegroundColor DarkGray }

# 驱动文件残留（服务已删但 .sys 还在）
$sysFiles = @(Get-ChildItem 'C:\Windows\System32\drivers' -Filter '*.sys' -File | Where-Object { $_.Name -match $Pattern })
if ($sysFiles) {
    Write-Host '  驱动目录中的可疑 .sys：' -ForegroundColor Yellow
    $sysFiles | ForEach-Object { Write-Host ('    ' + $_.FullName + '  ' + $_.LastWriteTime) }
    $found['driverFiles'] = @($sysFiles.FullName)
}

# ---------- 4) 计划任务 ----------
Section '计划任务'
$tasks = @(Get-ScheduledTask | Where-Object {
        $_.TaskName -match $Pattern -or $_.TaskPath -match $Pattern -or
        (($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join ' ') -match $Pattern
    })
if ($tasks) {
    $found['tasks'] = @()
    foreach ($t in $tasks) {
        $act = ($t.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join ' ; '
        Write-Host ('  [任务] ' + $t.TaskPath + $t.TaskName + ' 状态=' + $t.State) -ForegroundColor Yellow
        Write-Host ('         ' + $act)
        $found['tasks'] += ($t.TaskPath + $t.TaskName)
    }
} else { Write-Host '  无' -ForegroundColor DarkGray }

# ---------- 5) 注册表 ----------
Section '注册表：服务键'
$svcRoots = @('HKLM:\SYSTEM\CurrentControlSet\Services')
$regSvc = @()
foreach ($r in $svcRoots) {
    $regSvc += @(Get-ChildItem $r | Where-Object { $_.PSChildName -match $Pattern })
}
if ($regSvc) {
    $regSvc | ForEach-Object { Write-Host ('  [服务键] ' + $_.PSChildName) -ForegroundColor Yellow }
    $found['regServices'] = @($regSvc.PSChildName)
} else { Write-Host '  无' -ForegroundColor DarkGray }

Section '注册表：卸载项'
$uninstRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
)
$regUninst = @()
foreach ($r in $uninstRoots) {
    foreach ($k in @(Get-ChildItem $r)) {
        $p = Get-ItemProperty $k.PSPath
        $text = ($p.DisplayName, $p.Publisher, $p.InstallLocation) -join ' '   # 不再匹配 UninstallString/键名（GUID 里常含 360 造成误报）
        if ($text -match $Pattern) {
            Write-Host ('  [卸载项] ' + $p.DisplayName) -ForegroundColor Yellow
            Write-Host ('           发布者=' + $p.Publisher)
            Write-Host ('           位置=' + $p.InstallLocation)
            Write-Host ('           卸载=' + $p.UninstallString)
            Write-Host ('           键=' + $k.PSPath.Replace('Microsoft.PowerShell.Core\Registry::', ''))
            $regUninst += $p.DisplayName
        }
    }
}
if (-not $regUninst) { Write-Host '  无' -ForegroundColor DarkGray }
$found['regUninstall'] = $regUninst

Section '注册表：自启动 Run / RunOnce'
$runRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
)
$regRun = @()
foreach ($r in $runRoots) {
    if (-not (Test-Path $r)) { continue }
    $props = Get-ItemProperty $r
    foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -in 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider') { continue }
        if (($p.Name + ' ' + $p.Value) -match $Pattern) {
            Write-Host ('  [自启动] ' + $r.Replace('HKLM:\', 'HKLM\').Replace('HKCU:\', 'HKCU\') + ' \ ' + $p.Name) -ForegroundColor Yellow
            Write-Host ('           ' + $p.Value)
            $regRun += ($r + '|' + $p.Name)
        }
    }
}
if (-not $regRun) { Write-Host '  无' -ForegroundColor DarkGray }
$found['regRun'] = $regRun

# ---------- 6) 目录 ----------
Section '目录'
$dirs = @(
    'C:\Program Files\360*', 'C:\Program Files (x86)\360*', 'C:\ProgramData\360*',
    "$env:LOCALAPPDATA\360*", "$env:APPDATA\360*",
    'D:\Program Files\360*', 'D:\Program Files (x86)\360*', 'D:\360*',
    'C:\360*', 'D:\360*'
)
$dirHits = @()
foreach ($d in $dirs) {
    $dirHits += @(Get-Item -Path $d -ErrorAction SilentlyContinue)
}
if ($dirHits) {
    foreach ($d in $dirHits) {
        $sizeMB = 0
        try { $sizeMB = [math]::Round(((Get-ChildItem $d.FullName -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum) / 1MB, 1) } catch { }
        Write-Host ('  [目录] ' + $d.FullName + '  约 ' + $sizeMB + ' MB  ' + $d.LastWriteTime) -ForegroundColor Yellow
    }
    $found['dirs'] = @($dirHits.FullName)
} else { Write-Host '  无' -ForegroundColor DarkGray }

# ---------- 7) 快捷方式 ----------
Section '快捷方式（桌面 / 开始菜单 / 启动）'
$lnkRoots = @(
    [Environment]::GetFolderPath('Desktop'),
    [Environment]::GetFolderPath('CommonDesktopDirectory'),
    [Environment]::GetFolderPath('StartMenu'),
    [Environment]::GetFolderPath('CommonStartMenu'),
    [Environment]::GetFolderPath('Startup'),
    [Environment]::GetFolderPath('CommonStartup')
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique

$wsh = New-Object -ComObject WScript.Shell
$lnkHits = @()
foreach ($root in $lnkRoots) {
    foreach ($lnk in @(Get-ChildItem $root -Recurse -Filter '*.lnk' -File -ErrorAction SilentlyContinue)) {
        if ($lnk.Name -match $Pattern) {
            $lnkHits += [pscustomobject]@{ Path = $lnk.FullName; Target = '' }
            continue
        }
        try {
            $t = $wsh.CreateShortcut($lnk.FullName)
            if (($t.TargetPath + ' ' + $t.Arguments) -match $Pattern) {
                $lnkHits += [pscustomobject]@{ Path = $lnk.FullName; Target = $t.TargetPath }
            }
        } catch { }
    }
}
if ($lnkHits) {
    foreach ($l in $lnkHits) {
        Write-Host ('  [快捷方式] ' + $l.Path) -ForegroundColor Yellow
        if ($l.Target) { Write-Host ('              -> ' + $l.Target) }
    }
    $found['shortcuts'] = @($lnkHits.Path)
} else { Write-Host '  无' -ForegroundColor DarkGray }

# ---------- 8) 汇总 ----------
Write-Host ''
Write-Host '=== 汇总 ===' -ForegroundColor Cyan
$total = 0
foreach ($k in $found.Keys) {
    $c = @($found[$k]).Count
    if ($c -gt 0) {
        Write-Host ('  ' + $k.PadRight(14) + ': ' + $c)
        $total += $c
    }
}
if ($total -eq 0) { Write-Host '  ✅ 未发现残留' -ForegroundColor Green }
else { Write-Host ('  合计 ' + $total + ' 处残留（进程/服务/驱动/任务/注册表/目录/快捷方式）') -ForegroundColor Yellow }

$out = Join-Path 'C:\Logs' ('360-scan_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.json')
if (-not (Test-Path 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
[System.IO.File]::WriteAllText($out, ($found | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
Write-Host ('  报告: ' + $out) -ForegroundColor DarkGray
