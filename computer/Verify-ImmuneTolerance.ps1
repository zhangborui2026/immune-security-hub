<#
.SYNOPSIS
    免疫耐受清单完整性监控（FIM）：校验 immune-tolerance.json 是否被未授权篡改。
.DESCRIPTION
    以 Git HEAD 为基准。若发现未提交的修改（= 绕过 Add-ImmuneTolerance 的篡改），
    立刻告警 + 从 Git 恢复原文件。由 Watchdog 每 5 分钟调用。
#>
$ErrorActionPreference = 'Continue'
$Root = 'C:\Ops'
$Rel = 'computer/immune-tolerance.json'
$LogFile = 'C:\Logs\ImmuneToleranceFIM.log'

function Write-FimLog([string]$m) {
    try {
        if (-not (Test-Path 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
        Add-Content -LiteralPath $LogFile -Value ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m) -Encoding UTF8
    } catch { }
}

# Git 自动探测：PATH -> G 盘便携版
$Git = $null
$cmd = Get-Command git.exe -ErrorAction SilentlyContinue
if ($cmd) { $Git = $cmd.Source }
elseif (Test-Path -LiteralPath 'G:\05_Development\Git\cmd\git.exe') { $Git = 'G:\05_Development\Git\cmd\git.exe' }
if (-not $Git) { Write-FimLog 'ERROR 找不到 git.exe，FIM 跳过'; exit 2 }

Push-Location $Root
try {
    $status = ((& $Git status --porcelain -- $Rel 2>&1) | Out-String).Trim()
    if ($status) {
        Write-FimLog ("[篡改告警] immune-tolerance.json 出现未授权修改：" + $status)
        (& $Git checkout -- $Rel 2>&1) | Out-Null
        if ($LASTEXITCODE -eq 0) { Write-FimLog '已从 Git HEAD 恢复免疫耐受清单' }
        else { Write-FimLog '恢复失败，请人工介入' }
        # 不阻塞的告警：蜂鸣 + 控制台红字（避免卡住 Watchdog）
        try { [console]::beep(1200, 400); [console]::beep(800, 400) } catch { }
        Write-Host '[告警] 免疫耐受清单被未授权修改，已从 Git 恢复！' -ForegroundColor Red
        exit 1
    } else {
        Write-FimLog '校验通过（与 Git HEAD 一致）'
        exit 0
    }
} finally { Pop-Location }