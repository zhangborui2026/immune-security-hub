# pull_server_scripts.ps1 — 拉取服务器端蜜罐核心脚本/配置到本地 server_audit/（用于 Git 纳管与审计）
# 依赖：WinSCP（scripts\WinSCP）、SSH 私钥（固定路径）、WireGuard 内网。
# 不下载：.env / .env.bak / logs / venv / __pycache__ / pending_approval.json 等敏感或运行时数据。

$ErrorActionPreference = 'Stop'
$Root = 'C:\Ops\server'
$WinSCPcom = Join-Path $Root 'scripts\WinSCP\WinSCP.com'
$KeyFile = 'C:\Users\Administrator\.local\share\oel-honeypot\keys\id_ed25519_winscp.ppk'
$HostKey = 'ssh-ed25519 255 rgjEU1Z2Bd4TUbzlb3TwKwFO97PDS1usoyik12qOEcs='
$SshHost = '10.66.66.1'
$SshUser = 'root'

$AuditDir = Join-Path $Root 'server_audit'
$LogDir = Join-Path $AuditDir 'logs'
$RunLog = Join-Path $LogDir ('audit_pull_{0}.log' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $AuditDir 'scripts') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $AuditDir 'deploy') | Out-Null

function Write-Log([string]$msg) {
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Add-Content -LiteralPath $RunLog -Value $line -Encoding UTF8
    Write-Host $line
}

if (-not (Test-Path -LiteralPath $WinSCPcom)) { Write-Log "ERROR WinSCP not found: $WinSCPcom"; exit 2 }
if (-not (Test-Path -LiteralPath $KeyFile)) { Write-Log "ERROR key not found: $KeyFile"; exit 2 }

$lines = @(
    'option batch continue',
    'option confirm off',
    ('open sftp://{0}@{1}/ -hostkey="{2}" -privatekey="{3}" -timeout=30' -f $SshUser, $SshHost, $HostKey, $KeyFile),
    ('lcd "' + (Join-Path $AuditDir 'scripts') + '"'),
    'get -resume /opt/opencanary/scripts/*.py',
    'get -resume /opt/opencanary/scripts/*.sh',
    ('lcd "' + (Join-Path $AuditDir 'deploy') + '"'),
    'get -resume /opt/open-edu-lab/deploy/*.yml',
    'get -resume /opt/open-edu-lab/deploy/*.conf',
    'exit'
)
$scriptPath = Join-Path $env:TEMP ('audit_pull_{0}.txt' -f ([guid]::NewGuid().ToString('N').Substring(0,8)))
[System.IO.File]::WriteAllLines($scriptPath, $lines, (New-Object System.Text.UTF8Encoding($true)))

$code = 2
try {
    Write-Log ("audit pull start; host={0}" -f $SshHost)
    $out = & $WinSCPcom /ini=nul /script="$scriptPath" 2>&1 | Out-String
    $code = $LASTEXITCODE
    $out -split "`r?`n" | Where-Object { $_ -match '\S' } | ForEach-Object { Write-Log ('winscp: ' + $_.Trim()) }
    Write-Log ("winscp exit code: {0}" -f $code)
} finally {
    Remove-Item -LiteralPath $scriptPath -Force -ErrorAction SilentlyContinue
}

$core = @(Get-ChildItem -LiteralPath (Join-Path $AuditDir 'scripts') -Filter '*.py' -File -ErrorAction SilentlyContinue)
$files = @(Get-ChildItem -LiteralPath $AuditDir -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\logs\\|pull_server_scripts\.ps1' })
Write-Log ("downloaded files: {0}; core scripts: {1}" -f $files.Count, $core.Count)
if ($core.Count -gt 0 -and $code -le 1) { Write-Log 'AUDIT PULL OK'; exit 0 } else { Write-Log 'AUDIT PULL FAILED'; exit $code }