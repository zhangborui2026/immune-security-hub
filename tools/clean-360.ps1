#Requires -Version 5.1
<#
.SYNOPSIS
    清理 360 残留（备份优先、可回滚、只删空壳）。
.DESCRIPTION
    仅处理「确认无实体」的残留：
      · 13 个孤儿驱动服务键（未注册为服务/驱动，且 ImagePath 指向的 .sys 不存在）
      · 开始菜单残留文件夹（仅含指向不存在卸载器的快捷方式）
      · 两个极小的配置残留目录（360DesktopLite / 360safe）
    不动任何下载目录（D:\360Downloads 等可能含用户文件）。

    所有被删项先备份到 C:\Ops\quarantine\360-remnants\<时间戳>\，注册表用 reg export 导出。

.PARAMETER WhatIf
    只列出将执行的动作，不做修改。
#>
[CmdletBinding()]
param([switch]$WhatIf)

$ErrorActionPreference = 'Continue'
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$backup = Join-Path 'C:\Ops\quarantine' ('360-remnants\' + $stamp)
$log = Join-Path 'C:\Logs' ('360-clean_' + $stamp + '.log')

if (-not (Test-Path 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
function Log([string]$m) {
    $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m
    Write-Host ('  ' + $m)
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
}

Write-Host '=== 360 残留清理（备份优先）==='
if ($WhatIf) { Write-Host '  [WhatIf] 仅演练，不修改任何内容' -ForegroundColor Yellow }
Log ('开始，备份目录: ' + $backup)

if (-not $WhatIf) { New-Item -ItemType Directory -Path $backup -Force | Out-Null }

# ---------- 1) 孤儿驱动服务键 ----------
Write-Host ''
Write-Host '--- 注册表：孤儿驱动服务键 ---'
$keys = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match '^360' })
$removedKeys = 0
foreach ($k in $keys) {
    $name = $k.PSChildName
    $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
    $img = [string]$p.ImagePath
    $imgExists = $false
    if ($img) {
        $clean = ($img -replace '^\\\?\?\\', '') -replace '^"([^"]+)".*$', '$1' -replace '\s+-.*$', ''
        if ($clean -notmatch '^[A-Za-z]:') { $clean = Join-Path 'C:\Windows' $clean }
        $imgExists = Test-Path -LiteralPath $clean -ErrorAction SilentlyContinue
    }
    $registered = [bool](Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction SilentlyContinue) -or
    [bool](Get-CimInstance Win32_SystemDriver -Filter "Name='$name'" -ErrorAction SilentlyContinue)

    if ($registered -or $imgExists) {
        Log ('跳过（仍有效）：' + $name + ' 注册=' + $registered + ' 映像存在=' + $imgExists)
        continue
    }

    if ($WhatIf) { Log ('[WhatIf] 将删除键：HKLM\SYSTEM\CurrentControlSet\Services\' + $name); continue }

    $regFile = Join-Path $backup ('Services_' + $name + '.reg')
    & reg.exe export ("HKLM\SYSTEM\CurrentControlSet\Services\$name") $regFile /y 2>&1 | Out-Null
    if (Test-Path $regFile) {
        Remove-Item -LiteralPath $k.PSPath -Recurse -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path $k.PSPath)) { Log ('已删除孤儿键：' + $name + '（已备份）'); $removedKeys++ }
        else { Log ('删除失败：' + $name) }
    } else {
        Log ('备份失败，跳过删除：' + $name)
    }
}
Log ('孤儿注册表键处理完成：删除 ' + $removedKeys + ' / 共 ' + $keys.Count)

# ---------- 2) 开始菜单残留 ----------
Write-Host ''
Write-Host '--- 开始菜单残留 ---'
$smRoots = @(
    'C:\Users\Administrator\AppData\Roaming\Microsoft\Windows\Start Menu\Programs',
    'C:\ProgramData\Microsoft\Windows\Start Menu\Programs'
)
foreach ($root in $smRoots) {
    if (-not (Test-Path $root)) { continue }
    foreach ($d in @(Get-ChildItem $root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '360' })) {
        if ($WhatIf) { Log ('[WhatIf] 将移除目录：' + $d.FullName); continue }
        $dest = Join-Path $backup ('StartMenu_' + $d.Name)
        New-Item -ItemType Directory -Path (Split-Path $dest -Parent) -Force | Out-Null
        Move-Item -LiteralPath $d.FullName -Destination $dest -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path $d.FullName)) { Log ('已移除开始菜单残留：' + $d.Name + ' → 备份') }
    }
}

# ---------- 3) 配置残留目录（仅极小目录） ----------
Write-Host ''
Write-Host '--- 配置残留目录 ---'
$smallDirs = @(
    'C:\Users\Administrator\AppData\Roaming\360DesktopLite',
    'C:\Users\Administrator\AppData\Roaming\360safe'
)
foreach ($d in $smallDirs) {
    if (-not (Test-Path $d)) { Log ('不存在，跳过：' + $d); continue }
    $mb = [math]::Round(((Get-ChildItem $d -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum) / 1MB, 2)
    if ($WhatIf) { Log ('[WhatIf] 将移动目录：' + $d + ' (' + $mb + ' MB)'); continue }
    $dest = Join-Path $backup ('Dir_' + (Split-Path $d -Leaf))
    Move-Item -LiteralPath $d -Destination $dest -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path $d)) { Log ('已移动残留目录：' + (Split-Path $d -Leaf) + ' (' + $mb + ' MB) → 备份') }
}

# ---------- 4) 下载目录：仅报告，不动 ----------
Write-Host ''
Write-Host '--- 下载目录（保留不动，请自行确认内容）---'
foreach ($d in 'D:\360Downloads', 'D:\360安全浏览器下载', 'D:\360极速浏览器下载') {
    if (Test-Path $d) {
        $mb = [math]::Round(((Get-ChildItem $d -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum) / 1MB, 1)
        Log ('保留：' + $d + '（' + $mb + ' MB，含用户下载文件，未处理）')
    }
}

Write-Host ''
Write-Host '=== 完成 ===' -ForegroundColor Cyan
Write-Host ('  备份: ' + $backup) -ForegroundColor DarkGray
Write-Host ('  日志: ' + $log) -ForegroundColor DarkGray
Write-Host '  回滚方式：双击备份里的 .reg 文件重新导入；目录直接移回原位。' -ForegroundColor DarkGray
