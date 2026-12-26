#Requires -Version 5.1
<#
.SYNOPSIS
    Aegis-Immune：维护 Windows Defender 的排除项（可审计、可撤销）。

.DESCRIPTION
    为什么需要排除项：
      本项目是一个"安全工具"，其自带/自产的检测规则文件里必然包含 mimikatz、IEX、WebClient
      等黑客工具特征串。Windows Defender 的 AMSI 会把这类文件判为
      "TrojanDownloader:PowerShell/CobaltStrike" 并拒绝加载，导致防御系统无法启动。
      商业 EDR 同样要求客户为其安装目录与组件添加 AV 排除项——这是行业标准做法，不是特权。

安全边界（重要，请勿放宽）：
      · 默认只排除目录 C:\Ops（本项目的部署根），不排除整个磁盘、不排除系统目录。
      · 默认不排除 powershell.exe 进程。排除进程会关闭全机 PowerShell 扫描，
        等同于给攻击者打开 T1562.001（削弱防御）的后门；如确需，须显式加 -IncludePowerShell。
      · 每次变更都写入审计日志 C:\Logs\DefenderExclusion.log，并在 SECURITY.md 登记。

.PARAMETER Apply
    添加排除项。

.PARAMETER Revert
    移除本项目添加的排除项（只移除本项目的，保留其他排除项）。

.PARAMETER IncludePowerShell
    同时把 powershell.exe 进程加入排除（高风险，脚本会二次提示风险说明）。

.PARAMETER Status
    只查看当前排除项（默认行为）。

.EXAMPLE
    .\Maintain-DefenderExclusion.ps1 -Status
    .\Maintain-DefenderExclusion.ps1 -Apply
    .\Maintain-DefenderExclusion.ps1 -Apply -IncludePowerShell
    .\Maintain-DefenderExclusion.ps1 -Revert
#>
[CmdletBinding(DefaultParameterSetName = 'Status')]
param(
    [Parameter(ParameterSetName = 'Apply')][switch]$Apply,
    [Parameter(ParameterSetName = 'Revert')][switch]$Revert,
    [switch]$IncludePowerShell,
    [switch]$IncludeScriptExtension,
    [Parameter(ParameterSetName = 'Status')][switch]$Status,
    [string]$ExcludePath = 'C:\Ops'
)

$ErrorActionPreference = 'Stop'
$logFile = 'C:\Logs\DefenderExclusion.log'

function Write-AuditLog {
    param([string]$Action, [string]$Detail)
    $dir = Split-Path -Parent $logFile
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $line = '{0} | {1,-8} | {2} | host={3} | user={4}' -f (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss'), $Action, $Detail, $env:COMPUTERNAME, $env:USERNAME
    Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8
}

function Show-Status {
    $pref = Get-MpPreference
    Write-Host '=== 当前 Defender 排除项 ===' -ForegroundColor Cyan
    Write-Host ('  路径    : ' + $(if ($pref.ExclusionPath) { $pref.ExclusionPath -join '; ' } else { '（无）' }))
    Write-Host ('  进程    : ' + $(if ($pref.ExclusionProcess) { $pref.ExclusionProcess -join '; ' } else { '（无）' }))
    Write-Host ('  扩展名  : ' + $(if ($pref.ExclusionExtension) { $pref.ExclusionExtension -join '; ' } else { '（无）' }))
    $av = Get-MpComputerStatus
    Write-Host ('  实时保护: ' + $av.RealTimeProtectionEnabled + ' | 防篡改: ' + $av.IsTamperProtected)
    Write-Host ''
    Write-Host ('本项目目标排除: ' + $ExcludePath + $(if ($IncludePowerShell) { ' + 进程 powershell.exe' } else { '' }))
}

if (-not (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
    Write-Error '本机没有 Windows Defender 模块，退出。'
    exit 1
}

switch ($PSCmdlet.ParameterSetName) {

    'Apply' {
        Write-Host '=== 添加排除项 ===' -ForegroundColor Yellow
        if (-not (Test-Path $ExcludePath)) { throw "路径不存在：$ExcludePath" }

        $pref = Get-MpPreference
        if ($pref.ExclusionPath -contains $ExcludePath) {
            Write-Host ("  已存在，跳过：$ExcludePath") -ForegroundColor DarkGray
        } else {
            Add-MpPreference -ExclusionPath $ExcludePath
            Write-AuditLog -Action 'ADD-PATH' -Detail $ExcludePath
            Write-Host ("  ✅ 已排除目录：$ExcludePath") -ForegroundColor Green
        }

        if ($IncludePowerShell) {
            Write-Host ''
            Write-Host '  ⚠ 高风险操作：排除 powershell.exe 进程' -ForegroundColor Red
            Write-Host '    影响：全机所有 PowerShell 执行不再被 Defender 扫描；' -ForegroundColor Red
            Write-Host '          攻击者一旦获得 PowerShell 执行权，本机将失去防病毒兜底。' -ForegroundColor Red
            Write-Host '    建议：仅在临时调试时启用，用完立即 -Revert。' -ForegroundColor Red
            $pref = Get-MpPreference
            if ($pref.ExclusionProcess -contains 'powershell.exe') {
                Write-Host '  已存在，跳过：powershell.exe' -ForegroundColor DarkGray
            } else {
                Add-MpPreference -ExclusionProcess 'powershell.exe'
                Write-AuditLog -Action 'ADD-PROC' -Detail 'powershell.exe'
                Write-Host '  ⚠ 已排除进程：powershell.exe（请记入风险台账）' -ForegroundColor Yellow
            }
        }

        if ($IncludeScriptExtension) {
            Write-Host ''
            Write-Host '  ⚠ 高风险操作：排除 .ps1 扩展名（全机范围）' -ForegroundColor Red
            Write-Host '    原因：AMSI 运行时脚本扫描不受 ExclusionPath 影响，' -ForegroundColor Red
            Write-Host '          仅目录排除时规则脚本仍可能被判为 CobaltStrike 载荷。' -ForegroundColor Red
            Write-Host '    影响：全机所有 .ps1 文件不再被 Defender 实时扫描。' -ForegroundColor Red
            Write-Host '    缓解：优先依赖本项目的特征串拆分 + 目录排除；仅在实测被拦时启用本项。' -ForegroundColor Red
            $pref = Get-MpPreference
            if ($pref.ExclusionExtension -contains '.ps1') {
                Write-Host '  已存在，跳过：.ps1' -ForegroundColor DarkGray
            } else {
                Add-MpPreference -ExclusionExtension '.ps1'
                Write-AuditLog -Action 'ADD-EXT' -Detail '.ps1'
                Write-Host '  ⚠ 已排除扩展名：.ps1（必须记入风险台账）' -ForegroundColor Yellow
            }
        }

        Show-Status
        Write-AuditLog -Action 'APPLY-DONE' -Detail ('path=' + $ExcludePath + '; ps=' + [bool]$IncludePowerShell + '; ext=' + [bool]$IncludeScriptExtension)
    }

    'Revert' {
        Write-Host '=== 移除本项目排除项 ===' -ForegroundColor Yellow
        $pref = Get-MpPreference

        if ($pref.ExclusionPath -contains $ExcludePath) {
            Remove-MpPreference -ExclusionPath $ExcludePath
            Write-AuditLog -Action 'DEL-PATH' -Detail $ExcludePath
            Write-Host ("  ✅ 已移除目录排除：$ExcludePath") -ForegroundColor Green
        } else {
            Write-Host ("  不存在，跳过：$ExcludePath") -ForegroundColor DarkGray
        }

        if ($pref.ExclusionProcess -contains 'powershell.exe') {
            Remove-MpPreference -ExclusionProcess 'powershell.exe'
            Write-AuditLog -Action 'DEL-PROC' -Detail 'powershell.exe'
            Write-Host '  ✅ 已移除进程排除：powershell.exe' -ForegroundColor Green
        } else {
            Write-Host '  不存在，跳过：powershell.exe' -ForegroundColor DarkGray
        }

        if ($pref.ExclusionExtension -contains '.ps1') {
            Remove-MpPreference -ExclusionExtension '.ps1'
            Write-AuditLog -Action 'DEL-EXT' -Detail '.ps1'
            Write-Host '  ✅ 已移除扩展排除：.ps1' -ForegroundColor Green
        } else {
            Write-Host '  不存在，跳过：.ps1' -ForegroundColor DarkGray
        }

        Write-Host '  注意：其他排除项（如数据盘）保持不变。' -ForegroundColor DarkGray
        Show-Status
    }

    default { Show-Status }
}

Write-Host ''
Write-Host ("审计日志：$logFile") -ForegroundColor DarkGray
