#Requires -Version 5.1
<#
.SYNOPSIS
    壁纸守卫：阻止第三方组件把桌面壁纸改回它自己的推广图。
.DESCRIPTION
    红队视角：护眼精灵/清理类软件常通过改写
    HKCU\Control Panel\Desktop\Wallpaper 来推广自家壁纸。
    本脚本定期检查，若发现壁纸被指向受限路径（QYDesktopRest / 360browser / 360 / SysCleanPro）
    或指向不存在的文件，则恢复为受控壁纸并记录事件。

.PARAMETER Preferred
    受控壁纸路径（默认 C:\Users\Administrator\Pictures\Aegis-wallpaper.jpg）

.PARAMETER Quiet
    无变更时不输出。
#>
[CmdletBinding()]
param(
    [string]$Preferred = 'C:\Users\Administrator\Pictures\Aegis-wallpaper.jpg',
    [string]$LogFile = 'C:\Logs\Aegis-WallpaperGuard.log',
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'

function Write-GLog([string]$m) {
    $dir = Split-Path -Parent $LogFile
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Add-Content -LiteralPath $LogFile -Value ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m) -Encoding UTF8
    if (-not $Quiet) { Write-Host $m }
}

function Set-Wallpaper([string]$path) {
    Set-ItemProperty 'HKCU:\Control Panel\Desktop' -Name 'Wallpaper' -Value $path
    Set-ItemProperty 'HKCU:\Control Panel\Desktop' -Name 'WallpaperStyle' -Value '10'   # 10 = 填充
    Set-ItemProperty 'HKCU:\Control Panel\Desktop' -Name 'TileWallpaper' -Value '0'
    Add-Type -Namespace AegisWin32 -Name Desk -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true)]
public static extern bool SystemParametersInfo(int uAction, int uParam, string lpvParam, int fuWinIni);
'@ -ErrorAction SilentlyContinue
    try { [AegisWin32.Desk]::SystemParametersInfo(20, 0, $path, 3) | Out-Null } catch { }
    & rundll32.exe user32.dll,UpdatePerUserSystemParameters 2>&1 | Out-Null
}

$cur = (Get-ItemProperty 'HKCU:\Control Panel\Desktop' -ErrorAction SilentlyContinue).Wallpaper
$blocked = 'QYDesktopRest|360browser|\\360|SysCleanPro|\\360safe|DesktopRest'

$reason = $null
if (-not $cur) { $reason = '壁纸键为空' }
elseif ($cur -match $blocked) { $reason = '被第三方组件改写：' + $cur }
elseif (-not (Test-Path -LiteralPath $cur)) { $reason = '壁纸文件不存在：' + $cur }

if (-not $reason) {
    if (-not $Quiet) { Write-Host ('壁纸正常：' + $cur) }
    exit 0
}

if (-not (Test-Path -LiteralPath $Preferred)) {
    Write-GLog ('[未处理] ' + $reason + ' —— 受控壁纸缺失（' + $Preferred + '）')
    exit 2
}

Set-Wallpaper $Preferred
Write-GLog ('[已恢复] ' + $reason + ' → ' + $Preferred)
exit 0
