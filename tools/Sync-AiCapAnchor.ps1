#Requires -Version 5.1
<#
.SYNOPSIS
    从蜜罐服务器拉取 AI-CAP 链头，写入本地 Windows 外部锚点（P1-A）。
.DESCRIPTION
    - 本地 Windows 作为第二信任域，每小时拉取一次链头；
    - 只写摘要（seq/ts/chain_head），不写明文事件；
    - 本地 HMAC-SHA256 签名，锚点文件只追加；
    - 发现链头回退/重复 seq/哈希不连续时写告警，不静默。
.NOTES
    任务计划：AegisAnchorSync（每小时）。依赖 WireGuard 10.66.66.1 与默认 SSH key。
#>
[CmdletBinding()]
param(
    [string]$Server = 'root@10.66.66.1',
    [string]$RemoteChain = '/opt/opencanary/logs/security_events.jsonl',
    [string]$AnchorDir = 'C:\Logs\anchors',
    [string]$KeyFile = 'C:\Logs\aegis-anchor.key',
    [string]$SshKey = 'C:\Users\Administrator\.ssh\id_ed25519'
)
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
New-Item -ItemType Directory -Path $AnchorDir -Force | Out-Null
$log = Join-Path $AnchorDir 'anchor-sync.log'
$anchorFile = Join-Path $AnchorDir 'ai-cap-anchor.jsonl'

function Write-Log([string]$msg, [string]$level = 'info') {
    $line = '{0}  [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $level, $msg
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
    Write-Host $line
}

function Get-OrCreateKey {
    if (Test-Path -LiteralPath $KeyFile) {
        return [System.IO.File]::ReadAllBytes($KeyFile)
    }
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    [System.IO.File]::WriteAllBytes($KeyFile, $bytes)
    try { & icacls.exe $KeyFile /inheritance:r /grant:r 'Administrators:F' 'SYSTEM:F' 'Administrator:F' 2>&1 | Out-Null } catch { }
    Write-Log ('已生成本地锚点密钥: ' + $KeyFile) 'warn'
    return $bytes
}

function Get-Hmac([byte[]]$key, [string]$text) {
    $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$key)
    try { return ([System.BitConverter]::ToString($hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text)))).Replace('-', '').ToLowerInvariant() }
    finally { $hmac.Dispose() }
}

function Get-LastAnchor {
    if (-not (Test-Path -LiteralPath $anchorFile)) { return $null }
    $last = Get-Content -LiteralPath $anchorFile -Tail 1 -Encoding UTF8 -ErrorAction SilentlyContinue
    if (-not $last) { return $null }
    try { return ($last | ConvertFrom-Json) } catch { return $null }
}

try {
    $sshArgs = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=accept-new', '-i', $SshKey, $Server,
        ("tail -n 1 '{0}'" -f $RemoteChain))
    $line = (& ssh.exe @sshArgs 2>&1 | Out-String).Trim()
    if (-not $line -or $line -match 'error|denied|No such') {
        Write-Log ('拉取链头失败: ' + $line) 'error'
        exit 1
    }
    $evt = $line | ConvertFrom-Json
    if (-not $evt.hash -or $null -eq $evt.seq) {
        Write-Log '链头缺少 hash/seq 字段' 'error'
        exit 1
    }
    $head = [string]$evt.hash
    $seq = [int64]$evt.seq
    $ts = [string]$evt.ts
    $prev = Get-LastAnchor
    $status = 'ok'
    $reason = ''
    if ($prev) {
        if ($seq -lt [int64]$prev.seq) { $status = 'ALERT'; $reason = 'seq 回退' }
        elseif ($seq -eq [int64]$prev.seq -and $head -ne [string]$prev.chain_head) { $status = 'ALERT'; $reason = '同 seq 链头变化' }
        elseif ($seq -gt [int64]$prev.seq -and $head -eq [string]$prev.chain_head) { $status = 'ALERT'; $reason = 'seq 前进但链头未变' }
    } else {
        $status = 'first'
    }
    $payload = ('{0}|{1}|{2}' -f $seq, $ts, $head)
    $key = Get-OrCreateKey
    $sig = Get-Hmac $key $payload
    $anchor = [ordered]@{
        ts_anchor = (Get-Date).ToString('o')
        source = $RemoteChain
        seq = $seq
        ts_source = $ts
        chain_head = $head
        status = $status
        reason = $reason
        hmac = $sig
    }
    Add-Content -LiteralPath $anchorFile -Value ($anchor | ConvertTo-Json -Compress) -Encoding UTF8
    if ($status -eq 'ALERT') { Write-Log ('ANCHOR_ALERT ' + $reason + ' seq=' + $seq + ' head=' + $head) 'error' }
    else { Write-Log ('anchor ok seq=' + $seq + ' head=' + $head.Substring(0, [Math]::Min(16, $head.Length)) + '…') }
    exit 0
} catch {
    Write-Log ('异常: ' + $_.Exception.Message) 'error'
    exit 1
}
