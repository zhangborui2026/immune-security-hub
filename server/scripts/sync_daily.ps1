# sync_daily.ps1 - P4 蜜罐日报 SFTP 单次拉取（WinSCP 命令行 + SSH 密钥）
# 由 sync_daily.bat 调用；本脚本只执行一次连接尝试，退出码透传给 bat 决定是否重试。
# WinSCP 退出码约定：0=全部成功；1=部分文件缺失（历史日期无 docx，可接受）；>=2=连接/认证/网络错误（需重试）
$ErrorActionPreference = 'Stop'

$WinSCPcom = Join-Path $PSScriptRoot 'WinSCP\WinSCP.com'
$KeyFile   = 'C:\Users\Administrator\.local\share\oel-honeypot\keys\id_ed25519_winscp.ppk'   # WinSCP 专用 PuTTY 私钥（NTFS 锁定；勿放 exFAT 的 G 盘或受保护的 ~/.ssh）
$HostKey   = 'ssh-ed25519 255 rgjEU1Z2Bd4TUbzlb3TwKwFO97PDS1usoyik12qOEcs='
$SshHost   = '10.66.66.1'
$SshUser   = 'root'
$RemoteDir = '/opt/opencanary/logs/reports'
$StartDate = [datetime]'2026-10-07'   # 服务器开始生成 docx 日报的日期
$DaysBack  = 7                       # 补拉窗口：最近 7 天（自动补齐关机期间漏掉的日报）

$BaseDir = 'C:\Ops\server\攻击日报'
$LogDir  = Join-Path $PSScriptRoot 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$RunLog = Join-Path $LogDir ('sync_{0}.log' -f (Get-Date -Format 'yyyyMMdd'))

function Write-Log([string]$msg) {
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Add-Content -LiteralPath $RunLog -Value $line -Encoding UTF8
    Write-Host $line
}

if (-not (Test-Path -LiteralPath $WinSCPcom)) {
    Write-Log "ERROR WinSCP.com not found: $WinSCPcom"
    exit 2
}
if (-not (Test-Path -LiteralPath $KeyFile)) {
    Write-Log "ERROR private key not found: $KeyFile"
    exit 2
}

# 日期窗口：max(StartDate, 今天-DaysBack) .. 今天
# 含“今天”以支持手动/补跑；正常凌晨运行时今天的报告可能尚未生成，属于可接受的单文件缺失。
$today        = Get-Date -Hour 0 -Minute 0 -Second 0 -Millisecond 0
$windowStart  = ($today.AddDays(-$DaysBack))
if ($windowStart -lt $StartDate) { $windowStart = $StartDate }
$dates = @()
for ($d = $windowStart; $d -le $today; $d = $d.AddDays(1)) { $dates += $d }

Write-Log ("attempt start; host={0}; dates={1}..{2} ({3} day(s))" -f $SshHost, $windowStart.ToString('yyyy-MM-dd'), $today.ToString('yyyy-MM-dd'), $dates.Count)

# 生成 WinSCP 脚本（UTF-8 BOM，使中文本地路径可被正确识别）
$scriptPath = Join-Path $env:TEMP ('sync_daily_{0}.txt' -f ([guid]::NewGuid().ToString('N').Substring(0, 8)))
$xmlLog     = Join-Path $LogDir ('winscp_{0}.xml' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
$lines = @()
$lines += 'option batch continue'
$lines += 'option confirm off'
$lines += ('open sftp://{0}@{1}/ -hostkey="{2}" -privatekey="{3}" -timeout=30' -f $SshUser, $SshHost, $HostKey, $KeyFile)
foreach ($d in $dates) {
    $ds = $d.ToString('yyyy-MM-dd')
    $localDir = Join-Path $BaseDir $ds
    New-Item -ItemType Directory -Force -Path $localDir | Out-Null
    foreach ($ext in @('docx', 'json')) {
        # 显式目标文件名，避免目录尾随反斜杠转义引号
        $lines += ('get {0}/{1}.{2} "{3}\{1}.{2}"' -f $RemoteDir, $ds, $ext, $localDir)
    }
}
$lines += 'exit'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
[System.IO.File]::WriteAllLines($scriptPath, $lines, $utf8Bom)

try {
    & $WinSCPcom /ini=nul /script="$scriptPath" /xmllog="$xmlLog" |
        ForEach-Object { Write-Log ("winscp: " + $_) }
    $code = $LASTEXITCODE
} finally {
    Remove-Item -LiteralPath $scriptPath -Force -ErrorAction SilentlyContinue
}

# 判定不能只看 WinSCP 退出码：连接/认证失败与“单个文件缺失”都可能返回 1。
# 实测（WinSCP 6.5.7 /xmllog）：任何错误（含单文件缺失）都会产生 <session> 直接
# 子节点 <failure>，无法靠元素位置区分；改按 <failure> 消息内容分类：
#   良性（可容忍）= 远端文件不存在（"Can't get attributes of file"/"No such file"）
#   恶性（需重试）= 认证失败/主机密钥不匹配/网络错误等其余消息
$benignRe = 'No such file|Can''t get attributes of file'
$sessionFailure = $false
$dlOk = 0
$dlTotal = 0
try {
    [xml]$xdoc = Get-Content -LiteralPath $xmlLog -Raw -Encoding UTF8
    $nsm = New-Object System.Xml.XmlNamespaceManager($xdoc.NameTable)
    $nsm.AddNamespace('w', 'http://winscp.net/schema/session/1.0')
    $dlNodes = $xdoc.SelectNodes('//w:download', $nsm)
    if ($dlNodes) {
        $dlTotal = $dlNodes.Count
        $dlOk = ($xdoc.SelectNodes("//w:download/w:result[@success='true']", $nsm)).Count
    }
    foreach ($f in $xdoc.SelectNodes('//w:failure', $nsm)) {
        if ($f.InnerText -notmatch $benignRe) {
            Write-Log ("winscp failure (session-level): " + ($f.InnerText -replace '\s+', ' ').Trim())
            $sessionFailure = $true
        }
    }
    if (-not $sessionFailure -and $dlTotal -eq 0) {
        # 既无下载也无良性缺失记录：日志异常，按可重试处理
        Write-Log "WARN XML log has neither download nor failure entries; treat as retryable"
        $sessionFailure = $true
    }
} catch {
    Write-Log ("WARN cannot parse XML log ({0}); will treat unverifiable run as retryable" -f $_.Exception.Message)
    $sessionFailure = $true
}

if ($sessionFailure) {
    Write-Log ("attempt FAILED: connection/auth/network-level failure; $dlOk/$dlTotal file(s) ok; WinSCP code=$code - retryable")
    exit 2
}
Write-Log ("attempt OK: connected; $dlOk/$dlTotal requested file(s) downloaded (missing dates tolerated); WinSCP code=$code")
exit 0
