#Requires -Version 5.1
<#
.SYNOPSIS
    P1-B：把最新 AI-CAP 锚点摘要写入阿里云 OSS 对象锁（WORM）。
.DESCRIPTION
    - 读取 C:\Logs\anchors\ai-cap-anchor.jsonl 的最后一条；
    - 调用 tools/oss_anchor.py，利用环境变量 AEGIS_OSS_* 上传；
    - 未配置 OSS 时只写 oss-sync.log，不失败、不阻塞 P1-A；
    - AK/SK 只从环境变量读取，绝不写入日志/仓库。
.NOTES
    Task: AegisAnchorOSS（每小时，Administrator/S4U）。
#>
[CmdletBinding()]
param(
    [string]$AnchorFile = 'C:\Logs\anchors\ai-cap-anchor.jsonl',
    [string]$LogFile = 'C:\Logs\anchors\oss-sync.log',
    [string]$Python = 'C:\Tools\Miniconda3\python.exe',
    [string]$Helper = 'C:\Ops\tools\oss_anchor.py'
)
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
New-Item -ItemType Directory -Path (Split-Path $LogFile -Parent) -Force | Out-Null
function Write-Log([string]$msg, [string]$level = 'info') {
    $line = '{0}  [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $level, $msg
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
}
$need = 'AEGIS_OSS_ENDPOINT', 'AEGIS_OSS_BUCKET', 'AEGIS_OSS_ACCESS_KEY_ID', 'AEGIS_OSS_ACCESS_KEY_SECRET'
$missing = @($need | Where-Object { -not [Environment]::GetEnvironmentVariable($_, 'Machine') -and -not [Environment]::GetEnvironmentVariable($_, 'User') -and -not [Environment]::GetEnvironmentVariable($_, 'Process') })
if ($missing.Count -gt 0) {
    Write-Log ('not_configured missing=' + ($missing -join ',')) 'warn'
    exit 0
}
if (-not (Test-Path -LiteralPath $AnchorFile)) { Write-Log 'anchor file missing' 'error'; exit 0 }
$last = Get-Content -LiteralPath $AnchorFile -Tail 1 -Encoding UTF8 -ErrorAction SilentlyContinue
if (-not $last) { Write-Log 'anchor empty' 'error'; exit 0 }
try { $anchor = $last | ConvertFrom-Json } catch { Write-Log ('bad anchor: ' + $_.Exception.Message) 'error'; exit 0 }
$payload = [ordered]@{
    schema = 1
    source = 'ai-cap'
    seq = $anchor.seq
    ts_source = $anchor.ts_source
    chain_head = $anchor.chain_head
    anchor_ts = (Get-Date).ToString('o')
    local_anchor_ts = $anchor.ts_anchor
    local_hmac = $anchor.hmac
    host = $env:COMPUTERNAME
}
$tmp = Join-Path $env:TEMP ('aegis-oss-anchor-' + [guid]::NewGuid().ToString('N') + '.json')
$payload | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $tmp -Encoding UTF8
try {
    if (-not (Test-Path -LiteralPath $Helper)) { Write-Log 'oss_anchor.py missing' 'error'; exit 0 }
    $out = (& $Python $Helper $tmp 2>&1 | Out-String).Trim()
    Write-Log ('upload ' + $out)
    if ($out -match '"ok": true') { exit 0 } else { exit 0 }  # 上传失败不阻塞 P1-A，但日志可观测
} finally {
    Remove-Item $tmp -ErrorAction SilentlyContinue
}
