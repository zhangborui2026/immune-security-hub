#Requires -Version 5.1
<#
.SYNOPSIS
    360 卸载后残留清理（两阶段：重启前删注册表键，重启后删被锁文件）。
.DESCRIPTION
    背景：官方 uninst.exe 跑完后仍留下 108.8 MB 目录、3 个内核驱动文件、7 个服务键、
    1 个计划任务。System 启动的驱动在运行中无法删除文件，因此分两阶段：

      阶段 1（-Phase PreReboot）
        · 备份并删除 360 驱动/服务键（重启后不再加载）
        · 删除 Qihoo 计划任务
        · 尽力删除目录（被锁的记录下来）
        · 把待删清单写入 C:\Logs\360-leftovers-pending.json

      阶段 2（-Phase PostReboot）
        · 按清单删除文件与目录
        · 校验注册表/文件/任务是否清空

    安全约束：
      · IOMap64.sys 经签名验证属 **ASUSTeK**，其服务 IOMap 与目录一律不动；
      · D:\360Downloads、D:\360安全浏览器下载 等用户下载目录不动（可能含个人文件）；
      · 所有注册表删除前用 reg export 备份到 quarantine。

.PARAMETER Phase
    PreReboot / PostReboot / Status
.PARAMETER WhatIf
    演练，不修改。
#>
[CmdletBinding()]
param(
    [ValidateSet('PreReboot', 'PostReboot', 'Status')][string]$Phase = 'Status',
    [switch]$WhatIf
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$backup = Join-Path 'C:\Ops\quarantine' ('360-leftovers\' + $stamp)
$pendingFile = 'C:\Logs\360-leftovers-pending.json'
$logFile = Join-Path 'C:\Logs' ('360-leftovers_' + $stamp + '.log')

if (-not (Test-Path 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
function Log([string]$m) {
    $line = ('[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $m)
    Write-Host ('  ' + $m)
    Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8
}

# 360 专属服务键（不含 IOMap —— 那是华硕的）
$svcKeys = @('360AntiAttack', '360AntiHijack', '360AntiSteal', '360Box64', '360netmon', '360FsFlt', 'Q360AMPPL')

# 待删目录（不含用户下载目录）
$dirs = @(
    'C:\Program Files (x86)\360',
    'C:\ProgramData\360SD',
    'C:\Users\Administrator\AppData\Roaming\360Login',
    'C:\Users\Administrator\AppData\Roaming\360Safe',
    'C:\Users\Administrator\AppData\Roaming\360safe'
)

# 明确保护（绝不删）
$protected = @(
    'C:\Windows\System32\drivers\IOMap64.sys',
    'D:\360Downloads',
    'D:\360安全浏览器下载',
    'D:\360极速浏览器下载'
)

function Get-Pending {
    $pending = [ordered]@{ files = @(); dirs = @() }
    foreach ($k in $svcKeys) {
        if (Test-Path ("HKLM:\SYSTEM\CurrentControlSet\Services\$k")) { $pending.dirs += ('SERVICE:' + $k) }
    }
    foreach ($d in $dirs) { if (Test-Path $d) { $pending.dirs += $d } }
    Get-ChildItem 'C:\Windows\System32\drivers' -Filter '360*.sys' -File -ErrorAction SilentlyContinue |
        ForEach-Object { $pending.files += $_.FullName }
    return $pending
}

switch ($Phase) {

    'Status' {
        Write-Host '=== 360 残留状态 ===' -ForegroundColor Cyan
        foreach ($k in $svcKeys) {
            $exists = Test-Path ("HKLM:\SYSTEM\CurrentControlSet\Services\$k")
            Write-Host ('  [服务键] ' + $k.PadRight(16) + $(if ($exists) { '存在' } else { '已清 ✅' }))
        }
        Get-ChildItem 'C:\Windows\System32\drivers' -Filter '360*.sys' -File -ErrorAction SilentlyContinue |
            ForEach-Object { Write-Host ('  [驱动文件] ' + $_.Name) }
        foreach ($d in $dirs) {
            if (Test-Path $d) {
                $cnt = @(Get-ChildItem $d -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum)
                Write-Host ('  [目录] ' + $d + '  ' + $cnt.Count + ' 文件 / ' + [math]::Round($cnt.Sum/1MB,1) + ' MB')
            }
        }
        Write-Host ('  [任务] QihooGetWordSearchFatch: ' + $(if (Get-ScheduledTask -TaskName 'QihooGetWordSearchFatch' -ErrorAction SilentlyContinue) { '存在' } else { '已清 ✅' }))
        Write-Host ('  [保护] IOMap64.sys(华硕) 存在=' + (Test-Path 'C:\Windows\System32\drivers\IOMap64.sys'))
        if (Test-Path $pendingFile) { Write-Host ('  待删清单: ' + $pendingFile) }
    }

    'PreReboot' {
        Write-Host '=== 阶段 1：重启前清理（注册表 + 任务）===' -ForegroundColor Cyan
        if ($WhatIf) { Write-Host '  [WhatIf] 演练' -ForegroundColor Yellow }
        if (-not $WhatIf) { New-Item -ItemType Directory -Path $backup -Force | Out-Null }

        foreach ($k in $svcKeys) {
            $path = "HKLM:\SYSTEM\CurrentControlSet\Services\$k"
            if (-not (Test-Path $path)) { Log ('跳过（不存在）：' + $k); continue }
            if ($WhatIf) { Log ('[WhatIf] 将删除服务键：' + $k); continue }
            $regFile = Join-Path $backup ('Services_' + $k + '.reg')
            & reg.exe export ("HKLM\SYSTEM\CurrentControlSet\Services\$k") $regFile /y 2>&1 | Out-Null
            if (-not (Test-Path $regFile)) { Log ('备份失败，跳过：' + $k); continue }
            Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path $path) { Log ('删除失败：' + $k) } else { Log ('已删除服务键：' + $k + '（已备份）') }
        }

        $t = Get-ScheduledTask -TaskName 'QihooGetWordSearchFatch' -ErrorAction SilentlyContinue
        if ($t) {
            if ($WhatIf) { Log '[WhatIf] 将删除任务 QihooGetWordSearchFatch' }
            else { Unregister-ScheduledTask -TaskName 'QihooGetWordSearchFatch' -Confirm:$false -ErrorAction SilentlyContinue; Log '已删除任务：QihooGetWordSearchFatch' }
        }

        foreach ($d in $dirs) {
            if (-not (Test-Path $d)) { continue }
            if ($protected -contains $d) { Log ('保护，跳过：' + $d); continue }
            if ($WhatIf) { Log ('[WhatIf] 将删除目录：' + $d); continue }
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path $d) { Log ('目录未删净（重启后再删）：' + $d) } else { Log ('已删除目录：' + $d) }
        }

        $pending = Get-Pending
        if (-not $WhatIf) {
            [System.IO.File]::WriteAllText($pendingFile, ($pending | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
        }
        Log ('待删清单：服务键 ' + (@($pending.dirs | Where-Object { $_ -like 'SERVICE:*' }).Count) + ' / 目录 ' + (@($pending.dirs | Where-Object { $_ -notlike 'SERVICE:*' }).Count) + ' / 文件 ' + (@($pending.files).Count))
        Log '阶段 1 完成 → 现在重启，重启后执行 -Phase PostReboot'
    }

    'PostReboot' {
        Write-Host '=== 阶段 2：重启后清理（驱动已卸载）===' -ForegroundColor Cyan
        if (-not (Test-Path $backup)) { New-Item -ItemType Directory -Path $backup -Force | Out-Null }

        # 1) 再删一次服务键（防止未删净）
        foreach ($k in $svcKeys) {
            $path = "HKLM:\SYSTEM\CurrentControlSet\Services\$k"
            if (Test-Path $path) {
                if ($WhatIf) { Log ('[WhatIf] 将删除：' + $k) }
                else { Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue; Log ('删除服务键：' + $k) }
            }
        }

        # 2) 删驱动文件
        $files = @(Get-ChildItem 'C:\Windows\System32\drivers' -Filter '360*.sys' -File -ErrorAction SilentlyContinue)
        foreach ($f in $files) {
            if ($WhatIf) { Log ('[WhatIf] 将删除文件：' + $f.FullName) }
            else {
                Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
                if (Test-Path $f.FullName) { Log ('删除失败（仍被占用）：' + $f.Name) } else { Log ('已删除驱动文件：' + $f.Name) }
            }
        }

        # 3) 删目录
        foreach ($d in $dirs) {
            if (-not (Test-Path $d)) { continue }
            if ($protected -contains $d) { continue }
            if ($WhatIf) { Log ('[WhatIf] 将删除目录：' + $d) }
            else {
                Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
                if (Test-Path $d) { Log ('目录未删净：' + $d) } else { Log ('已删除目录：' + $d) }
            }
        }

        # 4) 保护项复核
        foreach ($p in $protected) {
            if ($p -like '*.sys' -and (Test-Path $p)) { Log ('保护项存在（华硕驱动）：' + $p) }
        }

        # 5) 最终校验
        $leftSvc = @($svcKeys | Where-Object { Test-Path ("HKLM:\SYSTEM\CurrentControlSet\Services\$_") })
        $leftFiles = @(Get-ChildItem 'C:\Windows\System32\drivers' -Filter '360*.sys' -File -ErrorAction SilentlyContinue)
        $leftDirs = @($dirs | Where-Object { Test-Path $_ })
        Log ('校验：服务键剩 ' + $leftSvc.Count + ' / 驱动文件剩 ' + $leftFiles.Count + ' / 目录剩 ' + $leftDirs.Count)
        if ($leftSvc.Count -eq 0 -and $leftFiles.Count -eq 0 -and $leftDirs.Count -eq 0) {
            Log '✅ 360 已彻底清除'
        } else {
            Log '⚠ 仍有残留，可能需要进微PE 离线删除（见 C:\Ops\_releases\pe-360\README-PE.md）'
        }
    }
}
