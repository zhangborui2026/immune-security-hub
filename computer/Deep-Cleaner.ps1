<#
.SYNOPSIS
    Deep-Cleaner —— 安全的 C 盘深度清理（Aegis-Immune 专用）。
.DESCRIPTION
    白名单机制：只清已知缓存/临时目录，绝不碰 Windows 核心、Program Files、用户文档。
    默认 -Preview（只统计不删）；加 -Execute 才真正删除。
.PARAMETER Preview
    预览模式（默认）：只打印"将释放多少 MB"，不删除。
.PARAMETER Execute
    真正执行删除（白名单外的缓存/临时目录）。
.PARAMETER ScanLargeFiles
    扫描 C 盘大于 500MB 的文件（只列不删）。
.EXAMPLE
    .\Deep-Cleaner.ps1                 # 预览
    .\Deep-Cleaner.ps1 -Execute        # 执行清理
    .\Deep-Cleaner.ps1 -ScanLargeFiles # 扫描大文件
#>
[CmdletBinding()]
param(
    [switch]$Preview,
    [switch]$Execute,
    [switch]$ScanLargeFiles,
    [int]$LargeFileMB = 500,
    [string]$UserProfile = $env:USERPROFILE
)
$ErrorActionPreference = 'Continue'
$LogFile = 'C:\Logs\DeepCleaner.log'
# 若以 SYSTEM 运行，$env:USERPROFILE 是 systemprofile，自动改用真实用户目录
if ($UserProfile -match 'systemprofile|system32\\config\\systemprofile') {
    $real = Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(Public|Default|All Users|Default User)$' } | Select-Object -First 1
    if ($real) { $UserProfile = $real.FullName }
}
$userLocal = Join-Path $UserProfile 'AppData\Local'
$userRoaming = Join-Path $UserProfile 'AppData\Roaming'
$userTemp = Join-Path $userLocal 'Temp'

function Write-CleanLog([string]$m) {
    try {
        if (-not (Test-Path 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
        Add-Content -LiteralPath $LogFile -Value ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m) -Encoding UTF8
    } catch { }
}

# ==================== 安全白名单（绝不动）====================
function Test-Protected([string]$Path) {
    # 例外：临时目录 / Windows 更新缓存 允许清理
    if ($Path -like 'C:\Windows\Temp*') { return $false }
    if ($Path -like 'C:\Windows\SoftwareDistribution\Download*') { return $false }
    $protected = @(
        'C:\Windows', 'C:\Program Files', 'C:\Program Files (x86)', 'C:\ProgramData',
        'C:\Users\*\Documents', 'C:\Users\*\Desktop', 'C:\Users\*\Pictures',
        'C:\Users\*\Videos', 'C:\Users\*\Music', 'C:\Users\*\Downloads', 'C:\Users\*\OneDrive'
    )
    foreach ($p in $protected) { if ($Path -like $p -or $Path -like ($p + '\*')) { return $true } }
    return $false
}

# ==================== 大文件扫描（只列不删）====================
if ($ScanLargeFiles) {
    Write-Host ('=== 扫描 C 盘 > ' + $LargeFileMB + ' MB 的文件（只列，不删除）===')
    $big = @(Get-ChildItem 'C:\' -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -gt ($LargeFileMB * 1MB) } |
        Sort-Object Length -Descending)
    if ($big.Count -eq 0) { Write-Host '  未发现' }
    foreach ($f in $big) { Write-Host ('  ' + ('{0:N1}' -f ($f.Length / 1MB)) + ' MB  ' + $f.FullName) }
    Write-CleanLog ('扫描大文件: 找到 ' + $big.Count + ' 个 > ' + $LargeFileMB + 'MB')
    Write-Host ''
}

# ==================== 清理目标 ====================
$targets = @(
    @{ Name = '用户临时目录';     Path = $userTemp },
    @{ Name = 'Windows 临时目录'; Path = 'C:\Windows\Temp' },
    @{ Name = 'Windows 更新缓存'; Path = 'C:\Windows\SoftwareDistribution\Download' },
    @{ Name = 'Chrome 缓存';      Path = (Join-Path $userLocal 'Google\Chrome\User Data\Default\Cache') },
    @{ Name = 'Edge 缓存';        Path = (Join-Path $userLocal 'Microsoft\Edge\User Data\Default\Cache') },
    @{ Name = 'npm 缓存';         Path = (Join-Path $userRoaming 'npm-cache') },
    @{ Name = 'pip 缓存';         Path = (Join-Path $userLocal 'pip\Cache') }
)
# conda 缓存（自动检测）
$conda = Get-Command conda.exe -ErrorAction SilentlyContinue
if ($conda) {
    $condaBase = ((& $conda.Source info --base 2>$null) | Select-Object -First 1)
    if ($condaBase -and (Test-Path (Join-Path $condaBase 'pkgs'))) { $targets += @{ Name = 'conda 包缓存'; Path = (Join-Path $condaBase 'pkgs') } }
} else {
    foreach ($cand in 'G:\05_Development\Miniconda3\pkgs','C:\Users\Administrator\Miniconda3\pkgs') {
        if (Test-Path -LiteralPath $cand) { $targets += @{ Name = 'conda 包缓存'; Path = $cand }; break }
    }
}

$doExecute = [bool]$Execute
if ($Preview -and $doExecute) { Write-Host '不能同时指定 -Preview 和 -Execute'; exit 2 }
$mode = if ($doExecute) { 'EXECUTE' } else { 'PREVIEW' }

Write-Host ('=== Deep-Cleaner [' + $mode + '] ===')
Write-CleanLog ('开始清理，模式=' + $mode)

$totalBytes = 0
$totalFiles = 0
$lines = @()
foreach ($t in $targets) {
    $p = $t.Path
    if (-not $p) { continue }
    if (-not (Test-Path -LiteralPath $p)) { $lines += ('  [跳过] ' + $t.Name + '（不存在）'); continue }
    if (Test-Protected $p) { $lines += ('  [保护] ' + $t.Name + '（在白名单内，跳过）'); continue }

    $files = @(Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue)
    $sum = 0
    foreach ($f in $files) { $sum += $f.Length }
    $totalBytes += $sum
    $totalFiles += $files.Count
    $lines += ('  ' + $t.Name + '  ' + ('{0:N1}' -f ($sum / 1MB)) + ' MB (' + $files.Count + ' 文件)  ' + $p)

    if ($doExecute) {
        foreach ($f in $files) { try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue } catch { } }
        Get-ChildItem -LiteralPath $p -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Delete($true) } catch { } }
    }
}
$lines | ForEach-Object { Write-Host $_ }

Write-Host ''
Write-Host ('合计: ' + ('{0:N1}' -f ($totalBytes / 1MB)) + ' MB / ' + $totalFiles + ' 文件')
if ($doExecute) { Write-Host '已执行清理。' } else { Write-Host '当前为预览模式，未删除任何文件；确认无误后加 -Execute 执行。' }
Write-CleanLog ('完成: ' + ('{0:N1}' -f ($totalBytes / 1MB)) + ' MB / ' + $totalFiles + ' 文件, 模式=' + $mode)