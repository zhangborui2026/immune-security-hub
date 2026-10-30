<#
.SYNOPSIS
    每周自动清理（模板）：系统/用户临时文件、Windows 更新缓存、回收站。
.DESCRIPTION
    供 schtasks 每周日凌晨 3 点调度。
    注意：以 SYSTEM 运行时 $env:TEMP 指向 C:\Windows\Temp；用户临时目录可自行追加。
#>
$ErrorActionPreference = 'SilentlyContinue'
$log = 'C:\Logs\Cleaner.log'
if (-not (Test-Path 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }

$targets = @(
    'C:\Windows\Temp',
    $env:TEMP,
    'C:\Windows\SoftwareDistribution\Download'
)

foreach ($t in $targets | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) {
    Get-ChildItem -LiteralPath $t -Force -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Add-Content -LiteralPath $log -Value ('[{0}] 已清理 {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $t) -Encoding UTF8
}

Clear-RecycleBin -Force -ErrorAction SilentlyContinue