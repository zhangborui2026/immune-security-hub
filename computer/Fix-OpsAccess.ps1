#Requires -Version 5.1
<#
.SYNOPSIS
    启用 UAC 后，修复「DSH / 终端无法写 C:\Ops」的问题（检查 / 提权重启 / 临时授权 / 建管理员快捷方式）。
.DESCRIPTION
    背景：UAC 已启用（EnableLUA=1），且 C:\Ops 已收紧为「管理员/SYSTEM 可写，Users 只读」。
    因此从**非提权**窗口启动的 DSH / PowerShell 会以 Medium 完整性运行，写 C:\Ops 会被拒绝——这是预期行为。

    本脚本提供三种处理方式：
      -Check（默认）      只诊断：当前是否提权、能否写 C:\Ops、ACL 现状
      -Elevate            以管理员身份重新启动当前 PowerShell 窗口（会弹 UAC）
      -ElevateDSH         以管理员身份重新启动 DeepSeek Harness（关闭当前窗口后生效）
      -GrantCurrentUser   临时给当前用户写权限（**降低加固强度，仅应急**；-UndoGrant 撤销）
      -CreateShortcut     在桌面创建「DeepSeek Harness（管理员）」快捷方式（一次性）
.PARAMETER Apply
    与 -GrantCurrentUser / -UndoGrant / -CreateShortcut 配合时确认执行（避免误操作）。
.EXAMPLE
    powershell -File computer\Fix-OpsAccess.ps1
    powershell -File computer\Fix-OpsAccess.ps1 -CreateShortcut -Apply
    powershell -File computer\Fix-OpsAccess.ps1 -ElevateDSH
    powershell -File computer\Fix-OpsAccess.ps1 -GrantCurrentUser -Apply   # 应急，不推荐长期
#>
[CmdletBinding()]
param(
    [switch]$Check,
    [switch]$Elevate,
    [switch]$ElevateDSH,
    [switch]$GrantCurrentUser,
    [switch]$UndoGrant,
    [switch]$CreateShortcut,
    [switch]$Apply,
    [string]$OpsRoot = 'C:\Ops'
)

$ErrorActionPreference = 'Continue'
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($me)
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$dshExe = 'E:\Program Files\DeepSeek Harness\DeepSeek Harness.exe'

function Test-Writable([string]$path) {
    try {
        $probe = Join-Path $path ('_write_probe_' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.tmp')
        [System.IO.File]::WriteAllText($probe, 'x')
        Remove-Item -LiteralPath $probe -Force
        return $true
    } catch { return $false }
}

function Show-Status {
    Write-Host '=== 诊断 ===' -ForegroundColor Cyan
    Write-Host ('  当前用户        : ' + $me.Name)
    Write-Host ('  已提权(Elevated): ' + $elevated) -ForegroundColor $(if ($elevated) { 'Green' } else { 'Yellow' })
    Write-Host ('  可写 ' + $OpsRoot + '   : ' + (Test-Writable $OpsRoot)) -ForegroundColor $(if (Test-Writable $OpsRoot) { 'Green' } else { 'Red' })
    $acl = Get-Acl -LiteralPath $OpsRoot -ErrorAction SilentlyContinue
    if ($acl) {
        Write-Host ('  ' + $OpsRoot + ' ACL:')
        $acl.Access | ForEach-Object { Write-Host ('    ' + $_.IdentityReference + ' | ' + $_.FileSystemRights) -ForegroundColor DarkGray }
    }
    Write-Host ''
    if (-not $elevated) {
        Write-Host '  结论：当前窗口是 Medium 完整性（UAC 过滤令牌）→ 写 C:\Ops 会被拒绝，这是预期。' -ForegroundColor Yellow
        Write-Host '  处理：右键「以管理员身份运行」重新打开终端/DSH，或执行：' -ForegroundColor Yellow
        Write-Host '        powershell -File ' + $MyInvocation.MyCommand.Path + ' -Elevate' -ForegroundColor Gray
    } elseif (-not (Test-Writable $OpsRoot)) {
        Write-Host '  结论：已提权但不可写 → ACL 异常，请检查 C:\Ops ACL（或运行 -GrantCurrentUser -Apply 应急）。' -ForegroundColor Red
    } else {
        Write-Host '  结论：可写，一切正常。' -ForegroundColor Green
    }
}

if ($Check -or (-not ($Elevate -or $ElevateDSH -or $GrantCurrentUser -or $UndoGrant -or $CreateShortcut))) {
    Show-Status
    exit 0
}

if ($Elevate) {
    Write-Host '以管理员身份重新启动 PowerShell…'
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoExit', '-NoProfile', '-Command', 'Write-Host "已提权：现在可以写 C:\Ops"; Set-Location C:\Ops')
    Write-Host '已发起提权请求（请在 UAC 弹窗点"是"）。'
    exit 0
}

if ($ElevateDSH) {
    if (-not (Test-Path -LiteralPath $dshExe)) { Write-Host ('找不到 DSH: ' + $dshExe) -ForegroundColor Red; exit 1 }
    Write-Host '以管理员身份启动 DeepSeek Harness…'
    Start-Process -FilePath $dshExe -Verb RunAs
    Write-Host '已发起提权；若当前窗口仍在，请保存工作后关闭它，使用新窗口继续。'
    exit 0
}

if ($CreateShortcut) {
    if (-not $Apply) { Write-Host '预览：将在桌面创建「DeepSeek Harness（管理员）」快捷方式；加 -Apply 执行'; exit 0 }
    $desktop = [Environment]::GetFolderPath('Desktop')
    $lnk = Join-Path $desktop 'DeepSeek Harness（管理员）.lnk'
    $ws = New-Object -ComObject WScript.Shell
    $sc = $ws.CreateShortcut($lnk)
    $sc.TargetPath = $dshExe
    $sc.Arguments = ''
    $sc.WorkingDirectory = Split-Path $dshExe -Parent
    $sc.Description = '以管理员身份启动 DSH（能写 C:\Ops）'
    $sc.Save()
    Write-Host ('已创建快捷方式: ' + $lnk) -ForegroundColor Green
    exit 0
}

if ($GrantCurrentUser) {
    if (-not $elevated) { Write-Host '需要管理员权限才能改 ACL，请先提权。' -ForegroundColor Red; exit 1 }
    if (-not $Apply) {
        Write-Host '预览：给当前用户 ' + $me.Name + ' 授予 C:\Ops 的 Modify 权限（会降低加固强度，建议仅应急）。加 -Apply 执行。'
        exit 0
    }
    $sid = $me.User.Value
    Write-Host ('正在授予 ' + $me.Name + ' Modify…')
    & icacls.exe $OpsRoot /grant ('*' + $sid + ':(OI)(CI)M') 2>&1 | Out-Null
    Write-Host '已授予（应急）；用完建议执行 -UndoGrant -Apply 撤销。' -ForegroundColor Yellow
    exit 0
}

if ($UndoGrant) {
    if (-not $elevated) { Write-Host '需要管理员权限，请先提权。' -ForegroundColor Red; exit 1 }
    if (-not $Apply) { Write-Host '预览：撤销当前用户的 C:\Ops Modify 授权（加 -Apply 执行）。'; exit 0 }
    $sid = $me.User.Value
    & icacls.exe $OpsRoot /remove ('*' + $sid) 2>&1 | Out-Null
    Write-Host '已撤销当前用户的显式授权。'
    exit 0
}
