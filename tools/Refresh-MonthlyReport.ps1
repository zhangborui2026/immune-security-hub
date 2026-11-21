# -*- coding: utf-8 -*-
<#
.SYNOPSIS
    每日凌晨刷新攻击月报：拉取服务器最新日报 → 重新生成四份中文月报。

.DESCRIPTION
    服务器在每天 01:05 生成"前一天"的日报（例如 11-15 01:05 生成 11-14 的）。
    本脚本在 01:15 运行：
      1) scp 拉取最近 3 天服务器日报（缺失日期容忍）；
      2) 调用 tools\AttackMonthlyReport.py 重建当月四份报告；
      3) 写日志 C:\Logs\reports\monthly\refresh-YYYYMMDD.log。
    只读服务器日报；不修改服务器。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\Refresh-MonthlyReport.ps1
#>
[CmdletBinding()]
param(
    [string]$Month = (Get-Date).ToString('yyyy-MM'),
    [string]$Python = 'G:\05_Development\Miniconda3\python.exe',
    [string]$RepoRoot = 'C:\Ops',
    [switch]$SkipThreatIntel
)

$ErrorActionPreference = 'Continue'
$env:PYTHONIOENCODING = 'utf-8'
$logDir = 'C:\Logs\reports\monthly'
$log = Join-Path $logDir ('refresh-{0}.log' -f (Get-Date).ToString('yyyyMMdd'))
New-Item -ItemType Directory -Path $logDir -Force | Out-Null

function Write-Log([string]$msg) {
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
    Write-Host $line
}

Write-Log ('开始刷新月报：month={0}' -f $Month)

# 1) 拉服务器日报（复用 sync_daily 的 scp 回退逻辑；失败不阻断月报生成）
try {
    $sync = Join-Path $RepoRoot 'server\scripts\sync_daily.ps1'
    if (Test-Path $sync) {
        # 开机/网络恢复期间 scp 可能短暂失败：最多重试 3 次（每次间隔 15 秒）
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sync 2>&1
            $code = $LASTEXITCODE
            foreach ($l in @($out)) { if ("$l".Trim()) { Write-Log (('[sync] try{0} ' -f $attempt) + "$l".Trim()) } }
            Write-Log ('同步尝试 {0}/3 完成，退出码={1}' -f $attempt, $code)
            if ($code -eq 0) { break }
            if ($attempt -lt 3) { Start-Sleep -Seconds 15 }
        }
    } else {
        Write-Log ('[WARN] sync_daily.ps1 不存在：' + $sync) 'warn'
    }
} catch {
    Write-Log ('[WARN] 同步失败（不阻断）：' + $_.Exception.Message) 'warn'
}

# 2) 重建月报（四份中文名）
try {
    $tool = Join-Path $RepoRoot 'tools\AttackMonthlyReport.py'
    if (-not (Test-Path $tool)) { throw '找不到 AttackMonthlyReport.py' }
    if (-not (Test-Path $Python)) {
        $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
        if ($cmd) { $Python = $cmd.Source } else { throw '找不到 Python（-Python 指定）' }
    }
    $out = & $Python $tool --month $Month 2>&1
    foreach ($l in @($out)) { if ("$l".Trim()) { Write-Log ('[report] ' + "$l".Trim()) } }
    if ($LASTEXITCODE -ne 0) { Write-Log ('[ERROR] 月报生成退出码=' + $LASTEXITCODE) 'error' }
    else { Write-Log '月报生成完成' }

    # 归档副本到仓库（server/攻击日报/月报），方便随仓库交付/审查
    try {
        $repoMonthly = Join-Path $RepoRoot 'server\攻击日报\月报'
        New-Item -ItemType Directory -Path $repoMonthly -Force | Out-Null
        $names = @(
            ('服务器攻击月报-{0}.pdf' -f $Month), ('服务器攻击月报-{0}.json' -f $Month),
            ('电脑攻击月报-{0}.pdf' -f $Month), ('电脑攻击月报-{0}.json' -f $Month)
        )
        foreach ($n in $names) {
            $src = Join-Path $logDir $n
            if (Test-Path $src) { Copy-Item $src (Join-Path $repoMonthly $n) -Force; Write-Log ('[mirror] ' + $n) }
        }
    } catch {
        Write-Log ('[WARN] 月报归档复制失败（不阻断）：' + $_.Exception.Message) 'warn'
    }
} catch {
    Write-Log ('[ERROR] 月报生成失败：' + $_.Exception.Message) 'error'
}

# 3) 月报 → Aegis 威胁情报（云端挨打，本地拉黑；失败不阻断月报）
if (-not $SkipThreatIntel) {
    try {
        $ti = Join-Path $RepoRoot 'tools\Update-ThreatIntel.ps1'
        if (Test-Path $ti) {
            $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ti -Apply -TopN 20 2>&1
            $code = $LASTEXITCODE
            foreach ($l in @($out)) { if ("$l".Trim()) { Write-Log ('[threat-intel] ' + "$l".Trim()) } }
            Write-Log ('威胁情报同步退出码={0}' -f $code)
        } else {
            Write-Log ('[WARN] 找不到 Update-ThreatIntel.ps1：' + $ti) 'warn'
        }
    } catch {
        Write-Log ('[WARN] 威胁情报同步失败（不阻断）：' + $_.Exception.Message) 'warn'
    }
} else {
    Write-Log '[INFO] 已指定 -SkipThreatIntel，跳过威胁情报同步'
}

Write-Log '刷新结束'
