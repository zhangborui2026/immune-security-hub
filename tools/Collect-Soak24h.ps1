#Requires -Version 5.1
<#
.SYNOPSIS
    采集 Linux 24h auditd soak 压测结果，生成 docs/platforms/linux-soak-24h.md（结果版）。

.DESCRIPTION
    配套 tools/soak_linux.sh 使用（24h 后台压测跑在服务器 /tmp/soak24）：
      1) 通过 ssh/scp 把服务器 /tmp/soak24 的 summary.txt / soak.csv / env.txt / run.log
         拉到 docs/platforms/linux-soak-24h-evidence/（顺带拉可选证据文件）；
      2) 解析 summary + CSV，判定是否异常中断；
      3) 生成/更新 docs/platforms/linux-soak-24h.md（结果版）。
    结果未就绪（summary.txt 不存在）时只打印进度并给出提示，不覆盖文档、不创建证据目录。

    依赖：Windows OpenSSH（ssh.exe / scp.exe）+ root@10.66.66.1 免密。
    安全：采集阶段对服务器只读（test/ls/wc/tail/systemctl/auditctl），不写服务器任何文件。

.PARAMETER Server
    ssh 目标，默认 root@10.66.66.1（WireGuard 内网地址）。

.PARAMETER RemoteDir
    服务器上的压测产物目录，默认 /tmp/soak24。

.PARAMETER RemoteRunLog
    服务器上的运行日志，默认 /tmp/soak24-run.log。

.PARAMETER EvidenceDir
    本地证据目录，默认 <仓库>/docs/platforms/linux-soak-24h-evidence。

.PARAMETER DocPath
    文档输出路径，默认 <仓库>/docs/platforms/linux-soak-24h.md。

.PARAMETER Status
    只查询服务器上的压测进度（进程 / 采样点 / 预计剩余），不拉文件、不改文档。

.PARAMETER FromLocal
    跳过 ssh/scp，直接用本地证据目录已有文件重新生成文档（离线重算）。

.EXAMPLE
    cd C:\Ops
    powershell -ExecutionPolicy Bypass -File tools\Collect-Soak24h.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\Collect-Soak24h.ps1 -Status

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\Collect-Soak24h.ps1 -FromLocal -EvidenceDir .\docs\platforms\linux-soak-24h-evidence
#>
[CmdletBinding()]
param(
    [string]$Server       = 'root@10.66.66.1',
    [string]$RemoteDir    = '/tmp/soak24',
    [string]$RemoteRunLog = '/tmp/soak24-run.log',
    [string]$EvidenceDir  = '',
    [string]$DocPath      = '',
    [switch]$Status,
    [switch]$FromLocal
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$Inv = [System.Globalization.CultureInfo]::InvariantCulture

# ============================ 路径与常量 =====================================
if (-not $PSScriptRoot) {
    Write-Host '[错误] 无法确定脚本所在目录，请用 -File 方式运行本脚本。' -ForegroundColor Red
    exit 2
}
$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot 'tools\soak_linux.sh'))) {
    Write-Host ("[错误] 无法定位仓库根目录：{0}（期望存在 tools\soak_linux.sh）" -f $RepoRoot) -ForegroundColor Red
    exit 2
}
if ([string]::IsNullOrWhiteSpace($EvidenceDir)) {
    $EvidenceDir = Join-Path $RepoRoot 'docs\platforms\linux-soak-24h-evidence'
}
if ([string]::IsNullOrWhiteSpace($DocPath)) {
    $DocPath = Join-Path $RepoRoot 'docs\platforms\linux-soak-24h.md'
}
$RequiredFiles  = @('summary.txt', 'soak.csv', 'env.txt', 'run.log')
$OptionalFiles  = @('rules-added.txt', 'auditctl-before.txt', 'auditctl-after.txt', 'sample-events.txt')

# ============================ 基础工具 =======================================
function Invoke-Exe {
    param([string]$Exe, [string[]]$Arguments)
    $out  = & $Exe @Arguments 2>&1
    $code = $LASTEXITCODE
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($o in $out) { $lines.Add([string]$o) }
    $r = New-Object psobject -Property @{ ExitCode = $code; Output = $lines }
    return $r
}

function Invoke-Remote {
    param([string]$RemoteCommand, [switch]$AllowFail)
    $r = Invoke-Exe -Exe $script:SshExe -Arguments @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', $script:Server, $RemoteCommand)
    if ($r.ExitCode -ne 0 -and -not $AllowFail) {
        throw ("ssh 执行失败（exit {0}）：{1}`n{2}" -f $r.ExitCode, $RemoteCommand, ($r.Output -join "`n"))
    }
    return $r
}

function Test-RemoteFile {
    param([string]$Path)
    $r = Invoke-Remote -RemoteCommand ('test -f ' + $Path) -AllowFail
    return ($r.ExitCode -eq 0)
}

function Save-RemoteEvidence {
    param([string]$RemotePath, [string]$LocalName)
    if (-not (Test-Path -LiteralPath $script:EvidenceDir)) {
        New-Item -ItemType Directory -Path $script:EvidenceDir -Force | Out-Null
    }
    $local = Join-Path $script:EvidenceDir $LocalName
    $remoteArg = $script:Server + ':' + $RemotePath
    $r = Invoke-Exe -Exe $script:ScpExe -Arguments @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', $remoteArg, $local)
    if ($r.ExitCode -ne 0) {
        throw ("scp 失败（exit {0}）：{1} -> {2}`n{3}" -f $r.ExitCode, $RemotePath, $local, ($r.Output -join "`n"))
    }
    if (-not (Test-Path -LiteralPath $local)) { throw ("scp 后本地文件不存在：{0}" -f $local) }
    $len = (Get-Item -LiteralPath $local).Length
    if ($len -le 0) { throw ("scp 后本地文件为空：{0}" -f $local) }
    return (Get-Item -LiteralPath $local)
}

function Read-Utf8Lines {
    param([string]$Path)
    $enc = New-Object System.Text.UTF8Encoding($false)
    return [System.IO.File]::ReadAllLines($Path, $enc)
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function Read-KvFile {
    param([string]$Path)
    $h = @{}
    foreach ($line in (Read-Utf8Lines -Path $Path)) {
        if ($line -match '^\s*#') {
            # summary.txt 末尾的「口径说明」会重复出现指标名（后面跟的是说明文字而非数字），
            # 必须在此截断，避免覆盖前面的真实数值。
            if ($line -match '口径说明') { break }
            continue
        }
        if ($line -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$') {
            $h[$Matches[1]] = $Matches[2]
        }
    }
    return $h
}

function Get-Kv {
    param($Table, [string]$Key)
    if ($null -eq $Table) { return $null }
    if ($Table.ContainsKey($Key)) { return $Table[$Key] }
    return $null
}

function Get-NumKv {
    param($Table, [string]$Key)
    $v = Get-Kv -Table $Table -Key $Key
    if ($null -eq $v) { return $null }
    if ([string]$v -match '^\s*[-+]?\d+(\.\d+)?\s*$') { return [double]$v }
    return $null
}

function Get-CsvNum {
    param($Row, [string]$Col)
    if ($null -eq $Row) { return $null }
    $v = $Row.$Col
    if ($null -eq $v) { return $null }
    if ([string]$v -match '^\s*[-+]?\d+(\.\d+)?\s*$') { return [double]$v }
    return $null
}

function Max-Of {
    param($Values)
    if ($null -eq $Values -or @($Values).Count -eq 0) { return $null }
    return (@($Values) | Measure-Object -Maximum).Maximum
}

function Min-Of {
    param($Values)
    if ($null -eq $Values -or @($Values).Count -eq 0) { return $null }
    return (@($Values) | Measure-Object -Minimum).Minimum
}

function Mean-Of {
    param($Values)
    if ($null -eq $Values -or @($Values).Count -eq 0) { return $null }
    return (@($Values) | Measure-Object -Average).Average
}

function Format-Number {
    param($Value, [string]$Format = 'N0')
    if ($null -eq $Value) { return 'n/a' }
    try { return ([double]$Value).ToString($Format, $Inv) } catch { return [string]$Value }
}

function Format-Bytes {
    param([double]$Bytes)
    if ($Bytes -ge 1073741824) { return ($Bytes / 1073741824).ToString('N2', $Inv) + ' GiB' }
    if ($Bytes -ge 1048576)    { return ($Bytes / 1048576).ToString('N2', $Inv) + ' MiB' }
    return ($Bytes / 1024).ToString('N1', $Inv) + ' KiB'
}

function Format-Duration {
    param([double]$Seconds)
    if ($Seconds -le 0) { return '0 秒' }
    $s = [double]$Seconds
    $d = [int][math]::Floor($s / 86400)
    $rem = $s - ($d * 86400)
    $h = [int][math]::Floor($rem / 3600)
    $rem = $rem - ($h * 3600)
    $m = [int][math]::Floor($rem / 60)
    $sec = [int][math]::Round($rem - ($m * 60))
    if ($d -gt 0) { return ('{0} 天 {1} 小时 {2} 分' -f $d, $h, $m) }
    if ($h -gt 0) { return ('{0} 小时 {1} 分 {2} 秒' -f $h, $m, $sec) }
    return ('{0} 分 {1} 秒' -f $m, $sec)
}

# ============================ 服务器状态 =====================================
function Get-RemoteStatus {
    $s = New-Object psobject -Property @{
        Available         = $true
        Error             = ''
        RemoteDate        = ''
        ProcessRunning    = $false
        ProcessLine       = ''
        SummaryExists     = $false
        CsvExists         = $false
        CsvLines          = 0
        LastSampleElapsed = $null
        LastSampleTime    = ''
        RunLogExists      = $false
        RunLogLines       = 0
        RunLogFirstLine   = ''
        AuditRules        = @()
        AuditdState       = 'unknown'
        AuditLogBytes     = $null
        RootAvail         = ''
    }

    $r = Invoke-Remote -RemoteCommand 'date -Is' -AllowFail
    if ($r.ExitCode -ne 0) {
        $s.Available = $false
        $s.Error = ($r.Output -join ' ')
        return $s
    }
    $s.RemoteDate = (($r.Output -join ' ')).Trim()

    $r = Invoke-Remote -RemoteCommand 'ps -eo pid,etime,args' -AllowFail
    if ($r.ExitCode -eq 0) {
        foreach ($line in $r.Output) {
            if ($line -match 'soak_linux\.sh' -and $line -notmatch 'ps -eo') {
                $s.ProcessLine = $line.Trim()
                break
            }
        }
        if ($s.ProcessLine -ne '') { $s.ProcessRunning = $true }
    }

    $s.SummaryExists = Test-RemoteFile ($RemoteDir + '/summary.txt')
    $s.CsvExists = Test-RemoteFile ($RemoteDir + '/soak.csv')
    if ($s.CsvExists) {
        $r = Invoke-Remote -RemoteCommand ('wc -l ' + $RemoteDir + '/soak.csv') -AllowFail
        if ($r.ExitCode -eq 0 -and $r.Output.Count -ge 1) {
            $tok = ($r.Output[0] -split '\s+')[0]
            $n = 0
            if ([int]::TryParse($tok, [ref]$n)) { $s.CsvLines = $n }
        }
        $r = Invoke-Remote -RemoteCommand ('tail -n 1 ' + $RemoteDir + '/soak.csv') -AllowFail
        if ($r.ExitCode -eq 0 -and $r.Output.Count -ge 1) {
            $cols = @($r.Output[0] -split ',')
            if ($cols.Count -ge 3) {
                $e = 0.0
                if ([double]::TryParse($cols[1], [ref]$e)) { $s.LastSampleElapsed = $e }
                $s.LastSampleTime = $cols[2]
            }
        }
    }

    $s.RunLogExists = Test-RemoteFile $RemoteRunLog
    if ($s.RunLogExists) {
        $r = Invoke-Remote -RemoteCommand ('wc -l ' + $RemoteRunLog) -AllowFail
        if ($r.ExitCode -eq 0 -and $r.Output.Count -ge 1) {
            $tok = ($r.Output[0] -split '\s+')[0]
            $n = 0
            if ([int]::TryParse($tok, [ref]$n)) { $s.RunLogLines = $n }
        }
        $r = Invoke-Remote -RemoteCommand ('head -n 1 ' + $RemoteRunLog) -AllowFail
        if ($r.ExitCode -eq 0 -and $r.Output.Count -ge 1) { $s.RunLogFirstLine = $r.Output[0] }
    }

    $r = Invoke-Remote -RemoteCommand 'auditctl -l' -AllowFail
    if ($r.ExitCode -eq 0) { $s.AuditRules = @($r.Output | Where-Object { $_ -ne '' }) }

    $r = Invoke-Remote -RemoteCommand 'systemctl is-active auditd' -AllowFail
    if ($r.Output.Count -ge 1 -and -not [string]::IsNullOrWhiteSpace($r.Output[0])) {
        $s.AuditdState = $r.Output[0].Trim()
    }

    $r = Invoke-Remote -RemoteCommand 'ls -l /var/log/audit/audit.log' -AllowFail
    if ($r.ExitCode -eq 0 -and $r.Output.Count -ge 1) {
        $parts = @($r.Output[0] -split '\s+')
        if ($parts.Count -ge 5) {
            $nb = 0L
            if ([long]::TryParse($parts[4], [ref]$nb)) { $s.AuditLogBytes = $nb }
        }
    }

    $r = Invoke-Remote -RemoteCommand 'df -h /' -AllowFail
    if ($r.ExitCode -eq 0 -and $r.Output.Count -ge 2) {
        $parts = @($r.Output[1] -split '\s+')
        if ($parts.Count -ge 4) { $s.RootAvail = $parts[3] }
    }

    return $s
}

function Show-RemoteStatus {
    param($St)
    Write-Host ''
    Write-Host '=== 24h soak 服务器状态（只读） ===' -ForegroundColor Cyan
    Write-Host ('  服务器            : ' + $Server)
    Write-Host ('  服务器时间        : ' + $St.RemoteDate)
    if ($St.ProcessRunning) {
        Write-Host '  压测进程          : 运行中' -ForegroundColor Green
        Write-Host ('                      ' + $St.ProcessLine) -ForegroundColor DarkGray
    } else {
        Write-Host '  压测进程          : 未找到（可能已结束，或从未启动）' -ForegroundColor Yellow
    }
    if ($St.SummaryExists) {
        Write-Host '  汇总文件          : summary.txt 已生成 → 结果已就绪，可收数' -ForegroundColor Green
    } else {
        Write-Host '  汇总文件          : summary.txt 未生成 → 结果未就绪' -ForegroundColor Yellow
    }
    if ($St.CsvExists) {
        $samples = $St.CsvLines - 1
        if ($samples -lt 0) { $samples = 0 }
        Write-Host ('  采样文件          : soak.csv ' + $St.CsvLines + ' 行（含表头），约 ' + $samples + ' 个采样点')
        if ($null -ne $St.LastSampleElapsed) {
            Write-Host ('  最后一个采样点    : t=' + $St.LastSampleElapsed + ' s（' + $St.LastSampleTime + '）')
        }
    }
    $targetS = $null
    if ($St.RunLogFirstLine -match '(\d+)\s*分钟') { $targetS = [double]$Matches[1] * 60 }
    if ($null -ne $targetS -and $targetS -gt 0 -and $null -ne $St.LastSampleElapsed) {
        $pct = [math]::Round(100.0 * $St.LastSampleElapsed / $targetS, 1)
        Write-Host ('  进度              : ' + $pct + '%（目标 ' + $targetS + ' s ≈ ' + ($targetS / 3600) + ' 小时）')
        $remain = $targetS - $St.LastSampleElapsed
        if ($remain -gt 0) {
            Write-Host ('  剩余              : ≈ ' + (Format-Duration $remain))
            try {
                $remoteDt = [datetime]::Parse($St.RemoteDate)
                Write-Host ('  预计结束          : ' + $remoteDt.AddSeconds($remain).ToString('yyyy-MM-dd HH:mm:ss'))
            } catch { }
        }
    }
    if ($St.RunLogExists) {
        Write-Host ('  运行日志          : ' + $RemoteRunLog + '（' + $St.RunLogLines + ' 行）')
    }
    Write-Host '  审计规则（auditctl -l）:'
    if (@($St.AuditRules).Count -eq 0) {
        Write-Host '    (empty)'
    } else {
        foreach ($rule in $St.AuditRules) { Write-Host ('    ' + $rule) }
    }
    Write-Host ('  auditd            : ' + $St.AuditdState)
    if ($null -ne $St.AuditLogBytes) {
        Write-Host ('  audit.log 当前    : ' + (Format-Bytes ([double]$St.AuditLogBytes)))
    }
    Write-Host ('  根分区可用        : ' + $St.RootAvail)
    Write-Host ''
}

# ============================ 参数校验 =======================================
if ($Status -and $FromLocal) {
    Write-Host '[错误] -Status 与 -FromLocal 不能同时使用。-Status 看服务器实时进度，-FromLocal 用本地证据重算。' -ForegroundColor Red
    exit 2
}

$script:Server = $Server

if (-not $FromLocal) {
    $script:SshExe = $null
    $script:ScpExe = $null
    foreach ($name in @('ssh.exe', 'ssh')) {
        $c = Get-Command $name -ErrorAction SilentlyContinue
        if ($null -ne $c) { $script:SshExe = $c.Source; break }
    }
    foreach ($name in @('scp.exe', 'scp')) {
        $c = Get-Command $name -ErrorAction SilentlyContinue
        if ($null -ne $c) { $script:ScpExe = $c.Source; break }
    }
    if ($null -eq $script:SshExe -or $null -eq $script:ScpExe) {
        Write-Host '[错误] 找不到 Windows OpenSSH（ssh.exe / scp.exe）。可在“设置 → 应用 → 可选功能”安装 OpenSSH 客户端。' -ForegroundColor Red
        exit 2
    }

    Write-Host ('=== 连接服务器：' + $Server + ' ===') -ForegroundColor Cyan
    try {
        Invoke-Remote -RemoteCommand 'echo AEGIS_SSH_OK' | Out-Null
    } catch {
        Write-Host '[错误] 无法通过 ssh 连接到服务器。' -ForegroundColor Red
        Write-Host ('       ' + $_.Exception.Message) -ForegroundColor Gray
        Write-Host '       请确认：WireGuard 已连接、root@10.66.66.1 免密可登录、服务器未关机。' -ForegroundColor Gray
        exit 2
    }
}

if (-not $FromLocal -and $Status) {
    $st = Get-RemoteStatus
    if (-not $st.Available) {
        Write-Host ('[错误] 无法读取服务器状态：' + $st.Error) -ForegroundColor Red
        exit 2
    }
    Show-RemoteStatus -St $st
    exit 0
}

# ============================ 结果就绪判定 ===================================
if (-not $FromLocal) {
    $st = Get-RemoteStatus
    if (-not $st.Available) {
        Write-Host ('[错误] 无法读取服务器状态：' + $st.Error) -ForegroundColor Red
        exit 2
    }
    if (-not $st.SummaryExists) {
        Show-RemoteStatus -St $st
        Write-Host '--- 结果尚未就绪 ---' -ForegroundColor Yellow
        if ($st.ProcessRunning) {
            Write-Host '24h 压测仍在运行中，summary.txt 尚未生成（脚本跑满 24h 后才会写 summary）。' -ForegroundColor Yellow
            Write-Host '等它跑满后重新运行本脚本即可收数：' -ForegroundColor Gray
            Write-Host '  cd C:\Ops' -ForegroundColor Gray
            Write-Host '  powershell -ExecutionPolicy Bypass -File tools\Collect-Soak24h.ps1' -ForegroundColor Gray
            Write-Host '（只想看进度：加 -Status，不拉文件、不改文档）' -ForegroundColor DarkGray
            exit 0
        }
        Write-Host '压测进程不存在，且 summary.txt 未生成：可能异常中断，或服务器重启导致 /tmp 被清空。' -ForegroundColor Red
        Write-Host '排查建议（只读命令）：' -ForegroundColor Gray
        Write-Host ('  ssh ' + $Server + ' ''tail -n 50 ' + $RemoteRunLog + '; ls -la ' + $RemoteDir + '''') -ForegroundColor Gray
        Write-Host ('  ssh ' + $Server + ' ''auditctl -l; systemctl is-active auditd; df -h /''') -ForegroundColor Gray
        exit 2
    }
    Write-Host '=== 结果已就绪（summary.txt 已生成），开始拉取证据 ===' -ForegroundColor Green
} else {
    if (-not (Test-Path -LiteralPath $EvidenceDir)) {
        Write-Host ('[错误] 本地证据目录不存在：' + $EvidenceDir) -ForegroundColor Red
        Write-Host '       先运行不带 -FromLocal 的采集，或指定正确的 -EvidenceDir。' -ForegroundColor Gray
        exit 2
    }
    $missing = @()
    foreach ($f in $RequiredFiles) {
        if (-not (Test-Path -LiteralPath (Join-Path $EvidenceDir $f))) { $missing += $f }
    }
    if ($missing.Count -gt 0) {
        Write-Host ('[错误] 本地证据目录缺少必需文件：' + ($missing -join ', ') + '（' + $EvidenceDir + '）') -ForegroundColor Red
        exit 2
    }
    Write-Host ('=== 离线重算（-FromLocal）：' + $EvidenceDir + ' ===') -ForegroundColor Cyan
}

# ============================ 拉取证据 =======================================
if (-not $FromLocal) {
    $pullList = New-Object System.Collections.Generic.List[object]
    $pullList.Add([pscustomobject]@{ Name = 'summary.txt'; Candidates = @($RemoteDir + '/summary.txt') })
    $pullList.Add([pscustomobject]@{ Name = 'soak.csv';    Candidates = @($RemoteDir + '/soak.csv') })
    $pullList.Add([pscustomobject]@{ Name = 'env.txt';     Candidates = @($RemoteDir + '/env.txt') })
    $pullList.Add([pscustomobject]@{ Name = 'run.log';     Candidates = @($RemoteRunLog, $RemoteDir + '/run.log') })

    $idx = 0
    foreach ($item in $pullList) {
        $idx++
        $remotePath = $null
        foreach ($cand in $item.Candidates) {
            if (Test-RemoteFile $cand) { $remotePath = $cand; break }
        }
        if ($null -eq $remotePath) {
            throw ('服务器上找不到必需文件：{0}（候选：{1}）' -f $item.Name, ($item.Candidates -join ', '))
        }
        Write-Host ('  [{0}/{1}] 拉取 {2} ...' -f $idx, $pullList.Count, $item.Name) -ForegroundColor Gray
        Save-RemoteEvidence -RemotePath $remotePath -LocalName $item.Name | Out-Null
    }

    foreach ($name in $OptionalFiles) {
        $remotePath = $RemoteDir + '/' + $name
        if (-not (Test-RemoteFile $remotePath)) { continue }
        try {
            Save-RemoteEvidence -RemotePath $remotePath -LocalName $name | Out-Null
            Write-Host ('  [可选] 已拉取 ' + $name) -ForegroundColor DarkGray
        } catch {
            Write-Host ('  [可选] 拉取失败（忽略）：' + $name + ' — ' + $_.Exception.Message) -ForegroundColor Yellow
        }
    }
}

# ============================ 解析 summary / CSV =============================
$summaryPath = Join-Path $EvidenceDir 'summary.txt'
$csvPath     = Join-Path $EvidenceDir 'soak.csv'
$envPath     = Join-Path $EvidenceDir 'env.txt'
$runLogPath  = Join-Path $EvidenceDir 'run.log'

$sum  = Read-KvFile -Path $summaryPath
$envKv = Read-KvFile -Path $envPath
$runLogLines = @(Read-Utf8Lines -Path $runLogPath)
$runLogText = ($runLogLines -join "`n")

$csvRows = @(Import-Csv -LiteralPath $csvPath)
$csvRowsCount = $csvRows.Count
$lastRow = $null
if ($csvRowsCount -gt 0) { $lastRow = $csvRows[$csvRowsCount - 1] }

$firstTimestamp = $null
$lastTimestamp = $null
if ($csvRowsCount -gt 0) {
    $firstTimestamp = $csvRows[0].timestamp
    $lastTimestamp = $csvRows[$csvRowsCount - 1].timestamp
}

$lastElapsed = Get-CsvNum -Row $lastRow -Col 'elapsed_s'
$derivedCumEvents = Get-CsvNum -Row $lastRow -Col 'key_events_cum'
$derivedCumLines  = Get-CsvNum -Row $lastRow -Col 'key_lines_cum'
$derivedCumBytes  = Get-CsvNum -Row $lastRow -Col 'log_bytes_cum'

$lostVals = @()
$backlogVals = @()
$backlogLimitVals = @()
$rotVals = @()
$sysCpuVals = @()
$audCpuVals = @()
$rssVals = @()
$memAvailVals = @()
$loadVals = @()
$eventsIntVals = @()
foreach ($row in $csvRows) {
    $x = Get-CsvNum -Row $row -Col 'lost';            if ($null -ne $x) { $lostVals += $x }
    $x = Get-CsvNum -Row $row -Col 'backlog';         if ($null -ne $x) { $backlogVals += $x }
    $x = Get-CsvNum -Row $row -Col 'backlog_limit';   if ($null -ne $x) { $backlogLimitVals += $x }
    $x = Get-CsvNum -Row $row -Col 'rotations';       if ($null -ne $x) { $rotVals += $x }
    $x = Get-CsvNum -Row $row -Col 'sys_cpu_pct';     if ($null -ne $x) { $sysCpuVals += $x }
    $x = Get-CsvNum -Row $row -Col 'auditd_cpu_pct';  if ($null -ne $x) { $audCpuVals += $x }
    $x = Get-CsvNum -Row $row -Col 'auditd_rss_kb';   if ($null -ne $x) { $rssVals += $x }
    $x = Get-CsvNum -Row $row -Col 'mem_avail_kb';    if ($null -ne $x -and $x -gt 0) { $memAvailVals += $x }
    $x = Get-CsvNum -Row $row -Col 'load1';           if ($null -ne $x) { $loadVals += $x }
    $x = Get-CsvNum -Row $row -Col 'events_interval'; if ($null -ne $x) { $eventsIntVals += $x }
}

# ---- 以 summary 为主、CSV 推导为兜底 ----
$runStart      = Get-Kv -Table $sum -Key 'run_start'
if ([string]::IsNullOrWhiteSpace($runStart)) { $runStart = Get-Kv -Table $envKv -Key 'run_start' }
if ([string]::IsNullOrWhiteSpace($runStart)) { $runStart = $firstTimestamp }
$runEnd        = Get-Kv -Table $sum -Key 'run_end'
if ([string]::IsNullOrWhiteSpace($runEnd)) { $runEnd = $lastTimestamp }
$minutesArg    = Get-NumKv -Table $sum -Key 'minutes_arg'
$durationTarget= Get-NumKv -Table $sum -Key 'duration_target_s'
$durationActual= Get-NumKv -Table $sum -Key 'duration_actual_s'
if ($null -eq $durationActual) { $durationActual = $lastElapsed }
if ($null -eq $minutesArg -and $null -ne $durationTarget) { $minutesArg = [math]::Round($durationTarget / 60) }
$sampleInterval= Get-NumKv -Table $sum -Key 'sample_interval_s'
$rules         = Get-Kv -Table $sum -Key 'rules'
$auditKey      = Get-Kv -Table $sum -Key 'audit_key'
$driveIters    = Get-NumKv -Table $sum -Key 'drive_iterations'
$driveExpected = Get-NumKv -Table $sum -Key 'drive_expected_execve'
$baseLogBytes  = Get-NumKv -Table $sum -Key 'base_log_bytes'
$baseKeyEvents = Get-NumKv -Table $sum -Key 'base_key_events'
$auditdStateEnd= Get-Kv -Table $sum -Key 'auditd_state_end'
$cleanupResidual = Get-NumKv -Table $sum -Key 'cleanup_residual_key'
if ($null -eq $cleanupResidual) { $cleanupResidual = 0 }

$samplesTotal  = Get-NumKv -Table $sum -Key 'samples'
if ($null -eq $samplesTotal) { if ($csvRowsCount -gt 0) { $samplesTotal = $csvRowsCount } }
$keyEvents = Get-NumKv -Table $sum -Key 'key_events_total'
if ($null -eq $keyEvents) { $keyEvents = $derivedCumEvents }
$keyLines = Get-NumKv -Table $sum -Key 'key_lines_total'
if ($null -eq $keyLines) { $keyLines = $derivedCumLines }
$logBytesTotal = Get-NumKv -Table $sum -Key 'log_bytes_total'
if ($null -eq $logBytesTotal) { $logBytesTotal = $derivedCumBytes }
$logMiB = Get-NumKv -Table $sum -Key 'log_bytes_total_mib'
$eventRate = Get-NumKv -Table $sum -Key 'event_rate_per_s'
if ($null -eq $eventRate -and $null -ne $keyEvents -and $null -ne $durationActual -and $durationActual -gt 0) {
    $eventRate = $keyEvents / $durationActual
}
$eventRateIntervalMean = Get-NumKv -Table $sum -Key 'event_rate_interval_mean'
$maxEventsInterval = Get-NumKv -Table $sum -Key 'max_events_interval'
if ($null -eq $maxEventsInterval) { $maxEventsInterval = Max-Of $eventsIntVals }
$logBytesPerS = Get-NumKv -Table $sum -Key 'log_bytes_per_s'
if ($null -eq $logBytesPerS -and $null -ne $logBytesTotal -and $null -ne $durationActual -and $durationActual -gt 0) {
    $logBytesPerS = $logBytesTotal / $durationActual
}
$logBytesPerEvent = Get-NumKv -Table $sum -Key 'log_bytes_per_event'
if ($null -eq $logBytesPerEvent -and $null -ne $logBytesTotal -and $null -ne $keyEvents -and $keyEvents -gt 0) {
    $logBytesPerEvent = $logBytesTotal / $keyEvents
}
$logLinesPerEvent = Get-NumKv -Table $sum -Key 'log_lines_per_event'
if ($null -eq $logLinesPerEvent -and $null -ne $keyLines -and $null -ne $keyEvents -and $keyEvents -gt 0) {
    $logLinesPerEvent = $keyLines / $keyEvents
}
$rotations = Get-NumKv -Table $sum -Key 'log_rotations'
if ($null -eq $rotations) { $rotations = Max-Of $rotVals }
$lostMax = Max-Of $lostVals
$lostGt0 = @($lostVals | Where-Object { $_ -gt 0 }).Count
$backlogMax = Max-Of $backlogVals
$backlogLimit = Max-Of $backlogLimitVals
$sysCpuMean = Get-NumKv -Table $sum -Key 'sys_cpu_pct_mean'
if ($null -eq $sysCpuMean) { $sysCpuMean = Mean-Of $sysCpuVals }
$sysCpuMax = Get-NumKv -Table $sum -Key 'sys_cpu_pct_max'
if ($null -eq $sysCpuMax) { $sysCpuMax = Max-Of $sysCpuVals }
$auditdCpuMean = Get-NumKv -Table $sum -Key 'auditd_cpu_pct_mean'
if ($null -eq $auditdCpuMean) { $auditdCpuMean = Mean-Of $audCpuVals }
$auditdCpuMax = Get-NumKv -Table $sum -Key 'auditd_cpu_pct_max'
if ($null -eq $auditdCpuMax) { $auditdCpuMax = Max-Of $audCpuVals }
$cpuSamplesUsedText = Get-Kv -Table $sum -Key 'cpu_samples_used'
if ([string]::IsNullOrWhiteSpace($cpuSamplesUsedText)) { $cpuSamplesUsedText = 'n/a' }
$rssMax = Get-NumKv -Table $sum -Key 'auditd_rss_kb_max'
if ($null -eq $rssMax) { $rssMax = Max-Of $rssVals }
$memAvailMin = Get-NumKv -Table $sum -Key 'mem_available_kb_min'
if ($null -eq $memAvailMin) { $memAvailMin = Min-Of $memAvailVals }
$loadMax = Get-NumKv -Table $sum -Key 'loadavg1_max'
if ($null -eq $loadMax) { $loadMax = Max-Of $loadVals }
$lastSampleTime = Get-Kv -Table $sum -Key 'last_sample_time'
if ([string]::IsNullOrWhiteSpace($lastSampleTime)) { $lastSampleTime = $lastTimestamp }

$expectedSamples = $null
if ($null -ne $sampleInterval -and $sampleInterval -gt 0 -and $null -ne $durationTarget) {
    $expectedSamples = [math]::Floor($durationTarget / $sampleInterval) + 1
}

$coveragePct = $null
if ($null -ne $durationTarget -and $durationTarget -gt 0 -and $null -ne $durationActual) {
    $coveragePct = 100.0 * $durationActual / $durationTarget
}

$eventDiffPct = $null
if ($null -ne $driveExpected -and $driveExpected -gt 0 -and $null -ne $keyEvents) {
    $eventDiffPct = 100.0 * ($keyEvents - $driveExpected) / $driveExpected
}

# ============================ 异常判定 =======================================
$maxLogFileCfg = Get-NumKv -Table $envKv -Key 'max_log_file'
$issues = New-Object System.Collections.Generic.List[string]
if ($null -eq $durationActual) {
    $issues.Add('summary.txt 缺少 duration_actual_s，无法确认实际跑满时长。')
} elseif ($null -ne $durationTarget -and $durationTarget -gt 0 -and $durationActual -lt $durationTarget * 0.98) {
    $issues.Add(('实际时长 {0} s 只有目标 {1} s 的 {2}%（<98%），疑似提前中断。' -f (Format-Number $durationActual), (Format-Number $durationTarget), (Format-Number $coveragePct 'N1')))
}
if ($auditdStateEnd -ne 'active') {
    $issues.Add(("结束时 auditd 状态 = '" + $auditdStateEnd + "'（应为 active）。"))
}
if ($cleanupResidual -gt 0) {
    $issues.Add(('结束时仍有 ' + (Format-Number $cleanupResidual) + ' 条 key=' + $auditKey + ' 残留规则。'))
}
if ($null -ne $lostMax -and $lostMax -gt 0) {
    $issues.Add(('lost 最大值 ' + (Format-Number $lostMax) + '（内核侧累计丢事件 > 0）。'))
}
if ($null -ne $expectedSamples -and $csvRowsCount -gt 0 -and $csvRowsCount -lt $expectedSamples * 0.98) {
    $issues.Add(('CSV 采样点 ' + $csvRowsCount + ' 个 < 期望 ' + (Format-Number $expectedSamples) + ' 个（<98%），采样覆盖不足。'))
}
if ($runLogText -notmatch 'SOAK_OK') {
    $issues.Add('run.log 未出现 SOAK_OK，脚本可能未正常退出（被 kill / OOM / 服务器重启等）。')
}
if ($runLogText -match 'ERROR:') {
    $issues.Add('run.log 中出现 ERROR 行（详见证据 run.log）。')
}
if ($null -ne $maxLogFileCfg -and $null -ne $logBytesTotal -and $maxLogFileCfg -gt 0) {
    if ($logBytesTotal -gt ($maxLogFileCfg * 1048576) -and $rotations -eq 0) {
        $issues.Add('日志已有增长但轮转次数为 0，疑似轮转补偿异常（详见 run.log）。')
    }
}
if (-not $FromLocal -and $null -ne $st -and $st.ProcessRunning) {
    if ($st.ProcessLine.Contains('--out ' + $RemoteDir)) {
        $issues.Add('采集时本目录的压测进程仍在运行，summary.txt 可能是上一次运行残留，需人工确认。')
    }
}

$verdict = '正常完成'
$verdictShort = '正常完成，无异常中断'
if ($issues.Count -gt 0) {
    $verdict = '发现异常/需人工确认'
    $verdictShort = ('发现 ' + $issues.Count + ' 项异常/需确认（见第 6 节）')
}

# ============================ 环境与配置解析 =================================
$hostName   = Get-Kv -Table $envKv -Key 'hostname'
$osName     = Get-Kv -Table $envKv -Key 'os'
$kernel     = Get-Kv -Table $envKv -Key 'kernel'
$machine    = Get-Kv -Table $envKv -Key 'machine'
$nprocVal   = Get-Kv -Table $envKv -Key 'nproc'
$memTotalKb = Get-NumKv -Table $envKv -Key 'mem_total_kb'
$cpuModel   = Get-Kv -Table $envKv -Key 'cpu_model'
$auditctlVer= Get-Kv -Table $envKv -Key 'auditctl_version'
$auditEnabled = Get-Kv -Table $envKv -Key 'audit_enabled'
$maxLogFileMb = Get-NumKv -Table $envKv -Key 'max_log_file'
$numLogs     = Get-NumKv -Table $envKv -Key 'num_logs'
$maxLogFileAction = Get-Kv -Table $envKv -Key 'max_log_file_action'
$flushMode   = Get-Kv -Table $envKv -Key 'flush'
$freqVal     = Get-Kv -Table $envKv -Key 'freq'
$qDepth      = Get-Kv -Table $envKv -Key 'q_depth'
$overflowAction = Get-Kv -Table $envKv -Key 'overflow_action'

function Format-EnvText {
    param($Value)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return 'n/a' }
    return ([string]$Value).Trim()
}

$memTotalGiB = $null
if ($null -ne $memTotalKb) { $memTotalGiB = $memTotalKb / 1048576.0 }

$envRows = New-Object System.Collections.Generic.List[string]
$envRows.Add(('| 服务器 / 主机 | `' + (Format-EnvText $Server) + '` · `' + (Format-EnvText $hostName) + '` |'))
$envRows.Add(('| OS / 内核 | ' + (Format-EnvText $osName) + ' / `' + (Format-EnvText $kernel) + '`（' + (Format-EnvText $machine) + '） |'))
$envRows.Add(('| CPU / 内存 | ' + (Format-EnvText $nprocVal) + ' vCPU（' + (Format-EnvText $cpuModel) + '）/ MemTotal ' + (Format-Number $memTotalKb) + ' kB ≈ ' + (Format-Number $memTotalGiB 'N2') + ' GiB |'))
$envRows.Add(('| auditd | ' + (Format-EnvText $auditctlVer) + '；采集时状态 ' + (Format-EnvText $auditdStateEnd) + '；运行前 enabled=' + (Format-EnvText $auditEnabled) + ' |'))
$envRows.Add(('| 产物目录 | `' + (Format-EnvText $RemoteDir) + '`（运行日志 `' + (Format-EnvText $RemoteRunLog) + '`） |'))
$envRows.Add(('| 采样参数 | 间隔 ' + (Format-EnvText $sampleInterval) + ' s；驱动 sleep ' + (Format-EnvText (Get-Kv -Table $sum -Key 'drive_sleep_s')) + ' s；每轮 ' + (Format-EnvText (Get-Kv -Table $sum -Key 'drive_cmds_per_iter')) + ' 次 execve |'))

$confRows = New-Object System.Collections.Generic.List[string]
$confRows.Add(('| `max_log_file` | ' + (Format-EnvText $maxLogFileMb) + ' MiB |'))
$confRows.Add(('| `num_logs` | ' + (Format-EnvText $numLogs) + ' |'))
$confRows.Add(('| `max_log_file_action` | ' + (Format-EnvText $maxLogFileAction) + ' |'))
$confRows.Add(('| `flush` | ' + (Format-EnvText $flushMode) + ' |'))
$confRows.Add(('| `freq` | ' + (Format-EnvText $freqVal) + ' |'))
$confRows.Add(('| `q_depth` | ' + (Format-EnvText $qDepth) + ' |'))
$confRows.Add(('| `overflow_action` | ' + (Format-EnvText $overflowAction) + ' |'))

# 日志保留窗口估算
$retentionSizeText = 'n/a'
$retentionText = 'n/a'
if ($null -ne $maxLogFileMb -and $null -ne $numLogs -and $maxLogFileMb -gt 0 -and $numLogs -gt 0) {
    $retentionBytes = $maxLogFileMb * 1048576 * $numLogs
    $retentionSizeText = ('{0} × {1} MiB = {2}' -f (Format-Number $numLogs), (Format-Number $maxLogFileMb), (Format-Bytes $retentionBytes))
    if ($null -ne $logBytesPerS -and $logBytesPerS -gt 0) {
        $retentionS = $retentionBytes / $logBytesPerS
        $retentionText = ('≈ {0}（按本次 {1} B/s 速率）' -f (Format-Duration $retentionS), (Format-Number $logBytesPerS))
    }
}

# ============================ 与 10 分钟样本对比 =============================
$oldSummaryPath = Join-Path $RepoRoot 'docs\platforms\linux-soak-evidence\summary.txt'
$compareRows = New-Object System.Collections.Generic.List[string]
if (Test-Path -LiteralPath $oldSummaryPath) {
    $old = Read-KvFile -Path $oldSummaryPath

    function OldNumText {
        param([string]$Key, [string]$Format = 'N0')
        $v = Get-NumKv -Table $old -Key $Key
        if ($null -eq $v) { return 'n/a' }
        return (Format-Number $v $Format)
    }
    $compareRows.Add('| 指标 | 10 分钟样本 | 24h 样本 |')
    $compareRows.Add('| :--- | :--- | :--- |')
    $compareRows.Add(('| 样本时长 | ' + (OldNumText 'minutes_arg') + ' 分钟 | ' + (Format-Number $minutesArg) + ' 分钟 |'))
    $compareRows.Add(('| 采样点 | ' + (OldNumText 'samples') + ' | ' + (Format-Number $samplesTotal) + ' |'))
    $compareRows.Add(('| 带 key 事件总数 | ' + (OldNumText 'key_events_total') + ' | ' + (Format-Number $keyEvents) + ' |'))
    $compareRows.Add(('| 事件速率（事件/s） | ' + (OldNumText 'event_rate_per_s' 'N2') + ' | ' + (Format-Number $eventRate 'N2') + ' |'))
    $compareRows.Add(('| lost 最大 | ' + (OldNumText 'lost_max') + ' | ' + (Format-Number $lostMax) + ' |'))
    $compareRows.Add(('| backlog 峰值 / 上限 | ' + (OldNumText 'backlog_max') + ' / ' + (OldNumText 'backlog_limit') + ' | ' + (Format-Number $backlogMax) + ' / ' + (Format-Number $backlogLimit) + ' |'))
    $compareRows.Add(('| 日志增长（MiB） | ' + (OldNumText 'log_bytes_total_mib' 'N2') + ' | ' + (Format-Number $logMiB 'N2') + ' |'))
    $compareRows.Add(('| 日志轮转次数 | ' + (OldNumText 'log_rotations') + ' | ' + (Format-Number $rotations) + ' |'))
    $compareRows.Add(('| 每事件日志字节 | ' + (OldNumText 'log_bytes_per_event') + ' | ' + (Format-Number $logBytesPerEvent) + ' |'))
    $compareRows.Add(('| auditd CPU 均值（%） | ' + (OldNumText 'auditd_cpu_pct_mean' 'N2') + ' | ' + (Format-Number $auditdCpuMean 'N2') + ' |'))
    $compareRows.Add(('| auditd RSS 峰值（kB） | ' + (OldNumText 'auditd_rss_kb_max') + ' | ' + (Format-Number $rssMax) + ' |'))
    $compareRows.Add(('| 整机 CPU 均值（%） | ' + (OldNumText 'sys_cpu_pct_mean' 'N2') + ' | ' + (Format-Number $sysCpuMean 'N2') + ' |'))
} else {
    $compareRows.Add('未找到 10 分钟样本证据（`docs/platforms/linux-soak-evidence/summary.txt`），本节跳过。')
}

# ============================ 证据文件清单 ===================================
$fileNotes = @{
    'summary.txt'          = '脚本生成的汇总指标（本文数字主要来源）'
    'soak.csv'             = '每 30 s 原始采样（本文推导数字的来源）'
    'env.txt'              = '运行环境快照（OS/内核/CPU/内存/auditd.conf/运行前规则）'
    'run.log'              = '运行过程日志（每个采样点、每次轮转补偿、SOAK_OK）'
    'rules-added.txt'      = '临时审计规则添加/清理记录'
    'auditctl-before.txt'  = '运行前 auditctl -l（证明无历史残留规则）'
    'auditctl-after.txt'   = '结束后规则状态（证明已清理）'
    'sample-events.txt'    = '带 aegis_soak key 的事件片段（≤60 行，未导出整份 audit.log）'
}
$evidenceRows = New-Object System.Collections.Generic.List[string]
$evidenceFiles = @(Get-ChildItem -LiteralPath $EvidenceDir -File -ErrorAction SilentlyContinue | Sort-Object Name)
foreach ($f in $evidenceFiles) {
    $note = $fileNotes[$f.Name]
    if ($null -eq $note) { $note = '' }
    $sizeText = Format-Bytes ([double]$f.Length)
    $evidenceRows.Add(('| `' + $f.Name + '` | ' + $sizeText + ' | ' + $note + ' |'))
}
if ($evidenceFiles.Count -eq 0) { $evidenceRows.Add('（证据目录为空）') }

# ============================ 组装文档 =======================================
$collectTime = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
$collectMode = '从服务器实时拉取'
if ($FromLocal) { $collectMode = '由本地证据目录重算（-FromLocal）' }

$DiskFreeText = 'n/a（离线重算）'
if (-not $FromLocal -and $null -ne $st) {
    if (-not [string]::IsNullOrWhiteSpace($st.RootAvail)) { $DiskFreeText = $st.RootAvail }
}

$titleScope = '24 小时长稳'
if ($null -ne $minutesArg -and [math]::Round($minutesArg) -ne 1440) {
    $titleScope = (Format-Number $minutesArg) + ' 分钟样本'
}

$interruptText = '否（正常跑满并正常退出）'
if ($issues.Count -gt 0) { $interruptText = '是（或需确认，见第 6 节）' }

$rotationIntervalMin = $null
if ($null -ne $rotations -and $rotations -gt 0 -and $null -ne $durationActual -and $durationActual -gt 0) {
    $rotationIntervalMin = $durationActual / $rotations / 60.0
}

$peakRate = $null
if ($null -ne $maxEventsInterval -and $null -ne $sampleInterval -and $sampleInterval -gt 0) {
    $peakRate = $maxEventsInterval / $sampleInterval
}

$logMiBPerHour = $null
if ($null -ne $logBytesPerS) { $logMiBPerHour = $logBytesPerS * 3600.0 / 1048576.0 }
if ($null -eq $logMiB -and $null -ne $logBytesTotal) { $logMiB = $logBytesTotal / 1048576.0 }

$anomalyText = ''
if ($issues.Count -eq 0) {
    $anomalyText = ('未发现异常中断。判定依据：' + "`n" +
        '- `summary.txt` 完整，`duration_actual_s` = ' + (Format-Number $durationActual) + ' s，达到目标 ' + (Format-Number $durationTarget) + ' s；' + "`n" +
        '- `run.log` 末尾出现 `SOAK_OK`，脚本正常退出；' + "`n" +
        '- 结束时 auditd = ' + (Format-EnvText $auditdStateEnd) + '，`auditctl -l` 无 `' + (Format-EnvText $auditKey) + '` 残留规则（残留 = ' + (Format-Number $cleanupResidual) + '）；' + "`n" +
        '- `lost` 最大 ' + (Format-Number $lostMax) + '，`backlog` 峰值 ' + (Format-Number $backlogMax) + ' / 上限 ' + (Format-Number $backlogLimit) + '。')
} else {
    $anomalyText = ("**发现 " + $issues.Count + " 项异常/需人工确认**：`n`n" +
        ((($issues | ForEach-Object { '- ' + $_ }) -join "`n")) + "`n`n" +
        "排查建议（只读命令）：`n`n" +
        ('```bash' + "`n") +
        "ssh " + $Server + " 'tail -n 80 " + $RemoteRunLog + "'`n" +
        "ssh " + $Server + " 'ls -la " + $RemoteDir + "; auditctl -l; systemctl is-active auditd; df -h /'`n" +
        ('```' + "`n"))
}

$docMap = [ordered]@{
    'SERVER'                = (Format-EnvText $Server)
    'HOSTNAME'              = (Format-EnvText $hostName)
    'COLLECT_TIME'          = $collectTime
    'COLLECT_MODE'          = $collectMode
    'TITLE_SCOPE'           = $titleScope
    'VERDICT'               = $verdict
    'VERDICT_SHORT'         = $verdictShort
    'RUN_START'             = (Format-EnvText $runStart)
    'RUN_END'               = (Format-EnvText $runEnd)
    'MINUTES_ARG'           = (Format-Number $minutesArg)
    'DURATION_TARGET_S'     = (Format-Number $durationTarget)
    'DURATION_ACTUAL_S'     = (Format-Number $durationActual)
    'DURATION_TEXT'         = (Format-Duration $durationActual)
    'COVERAGE_PCT'          = (Format-Number $coveragePct 'N1')
    'SAMPLES'               = (Format-Number $samplesTotal)
    'CSV_ROWS'              = (Format-Number $csvRowsCount)
    'EXPECTED_SAMPLES'      = (Format-Number $expectedSamples)
    'SAMPLE_INTERVAL'       = (Format-Number $sampleInterval)
    'RULES'                 = (Format-EnvText $rules)
    'AUDIT_KEY'             = (Format-EnvText $auditKey)
    'DRIVE_ITERATIONS'      = (Format-Number $driveIters)
    'DRIVE_EXPECTED'        = (Format-Number $driveExpected)
    'AUDITD_STATE_END'      = (Format-EnvText $auditdStateEnd)
    'CLEANUP_RESIDUAL'      = (Format-Number $cleanupResidual)
    'INTERRUPT_TEXT'        = $interruptText
    'KEY_EVENTS'            = (Format-Number $keyEvents)
    'EVENT_RATE'            = (Format-Number $eventRate 'N2')
    'EVENT_RATE_INTERVAL_MEAN' = (Format-Number $eventRateIntervalMean 'N2')
    'MAX_EVENTS_INTERVAL'   = (Format-Number $maxEventsInterval)
    'PEAK_RATE'             = (Format-Number $peakRate 'N1')
    'EVENT_DIFF_PCT'        = (Format-Number $eventDiffPct 'N2')
    'LOST_MAX'              = (Format-Number $lostMax)
    'LOST_GT0'              = (Format-Number $lostGt0)
    'BACKLOG_MAX'           = (Format-Number $backlogMax)
    'BACKLOG_LIMIT'         = (Format-Number $backlogLimit)
    'LOG_BYTES'             = (Format-Number $logBytesTotal)
    'LOG_MIB'               = (Format-Number $logMiB 'N2')
    'LOG_BYTES_PER_S'       = (Format-Number $logBytesPerS)
    'LOG_MIB_PER_H'         = (Format-Number $logMiBPerHour 'N2')
    'LOG_BYTES_PER_EVENT'   = (Format-Number $logBytesPerEvent)
    'LOG_LINES_PER_EVENT'   = (Format-Number $logLinesPerEvent 'N1')
    'ROTATIONS'             = (Format-Number $rotations)
    'ROTATION_INTERVAL_MIN' = (Format-Number $rotationIntervalMin 'N1')
    'MAX_LOG_FILE'          = (Format-EnvText $maxLogFileMb)
    'NUM_LOGS'              = (Format-EnvText $numLogs)
    'RETENTION_SIZE'        = $retentionSizeText
    'RETENTION_TEXT'        = $retentionText
    'SYS_CPU_MEAN'          = (Format-Number $sysCpuMean 'N2')
    'SYS_CPU_MAX'           = (Format-Number $sysCpuMax 'N2')
    'CPU_SAMPLES_USED'      = $cpuSamplesUsedText
    'AUDITD_CPU_MEAN'       = (Format-Number $auditdCpuMean 'N2')
    'AUDITD_CPU_MAX'        = (Format-Number $auditdCpuMax 'N2')
    'RSS_MAX'               = (Format-Number $rssMax)
    'MEM_AVAIL_MIN'         = (Format-Number $memAvailMin)
    'LOAD_MAX'              = (Format-Number $loadMax 'N2')
    'DISK_FREE'             = (Format-EnvText $DiskFreeText)
    'ANOMALY_TEXT'          = $anomalyText
    'ENV_ROWS'              = (($envRows) -join "`n")
    'CONF_ROWS'             = (($confRows) -join "`n")
    'COMPARE_ROWS'          = (($compareRows) -join "`n")
    'EVIDENCE_ROWS'         = (($evidenceRows) -join "`n")
    'LAST_SAMPLE_TIME'      = (Format-EnvText $lastSampleTime)
    'BASE_LOG_BYTES'        = (Format-Number $baseLogBytes)
    'BASE_KEY_EVENTS'       = (Format-Number $baseKeyEvents)
}

$docTemplate = @'
# Linux 采集压测（auditd soak）：{{TITLE_SCOPE}}

> 数据来源：阿里云 ECS `{{SERVER}}`（WireGuard 内网）· 主机 `{{HOSTNAME}}`
> 采集时间：{{COLLECT_TIME}}（{{COLLECT_MODE}}）
> 采集脚本：`tools/Collect-Soak24h.ps1` → 证据目录 `docs/platforms/linux-soak-24h-evidence/`
>
> **判定：{{VERDICT}}**

## 1. 结论摘要

- **运行窗口**：{{RUN_START}} → {{RUN_END}}，实际 {{DURATION_TEXT}}（目标 {{DURATION_TARGET_S}} s，覆盖率 {{COVERAGE_PCT}}%）
- **事件**：{{KEY_EVENTS}} 条带 key 事件，平均 **{{EVENT_RATE}} 事件/s**；30 s 区间峰值 {{MAX_EVENTS_INTERVAL}} 条（≈{{PEAK_RATE}} 事件/s）
- **丢事件**：`lost` 最大 **{{LOST_MAX}}**，`backlog` 峰值 **{{BACKLOG_MAX}}**（上限 {{BACKLOG_LIMIT}}）
- **日志**：增长 **{{LOG_MIB}} MiB**（{{LOG_BYTES_PER_S}} B/s），轮转 **{{ROTATIONS}}** 次
- **开销**：整机 CPU 均值 {{SYS_CPU_MEAN}}%（峰值 {{SYS_CPU_MAX}}%），auditd 进程 CPU 均值 {{AUDITD_CPU_MEAN}}%（峰值 {{AUDITD_CPU_MAX}}%），auditd RSS 峰值 {{RSS_MAX}} kB
- **判定**：{{VERDICT_SHORT}}

## 2. 运行概况

| 项 | 值 |
| :--- | :--- |
| 启动（run_start） | {{RUN_START}} |
| 结束（run_end） | {{RUN_END}} |
| 目标时长 | {{DURATION_TARGET_S}} s（{{MINUTES_ARG}} 分钟） |
| 实际时长 | {{DURATION_TEXT}}（{{DURATION_ACTUAL_S}} s） |
| 时长覆盖率 | {{COVERAGE_PCT}}% |
| 采样点 | {{SAMPLES}} 个（CSV 数据行 {{CSV_ROWS}} 行）；期望 {{EXPECTED_SAMPLES}} 个 |
| 采样间隔 | {{SAMPLE_INTERVAL}} s |
| 审计规则 | `{{RULES}}`（key = `{{AUDIT_KEY}}`） |
| 驱动器轮次 | {{DRIVE_ITERATIONS}} 轮（期望 execve {{DRIVE_EXPECTED}}） |
| 结束时 auditd 状态 | {{AUDITD_STATE_END}} |
| 清理后残留 key 规则 | {{CLEANUP_RESIDUAL}} |
| 是否异常中断 | {{INTERRUPT_TEXT}} |

> 口径说明：`summary.txt` 是 `tools/soak_linux.sh` 的自动产物；其中固定文案「这是 N 分钟样本，不是 24h 长稳测试」是脚本为 10 分钟场景写的提示。本次以 `minutes_arg = {{MINUTES_ARG}}`、`duration_target_s = {{DURATION_TARGET_S}}` 为准判断样本时长。

## 3. 事件与队列

| 指标 | 值 |
| :--- | :--- |
| 带 key 事件总数（SYSCALL 计数，滚动已补偿） | {{KEY_EVENTS}} |
| 事件速率（总量 / 实际时长） | {{EVENT_RATE}} 事件/s |
| 区间均值速率 | {{EVENT_RATE_INTERVAL_MEAN}} 事件/s |
| 30 s 区间峰值 | {{MAX_EVENTS_INTERVAL}} 条（≈{{PEAK_RATE}} 事件/s） |
| 驱动器期望 execve | {{DRIVE_EXPECTED}} |
| 实测 / 期望偏差 | {{EVENT_DIFF_PCT}}%（采样器与系统其它 execve 造成） |
| `lost` 最大值 | {{LOST_MAX}} |
| `lost > 0` 的采样点 | {{LOST_GT0}} / {{SAMPLES}} |
| `backlog` 峰值 | {{BACKLOG_MAX}} |
| `backlog_limit` | {{BACKLOG_LIMIT}} |

## 4. 日志增长与轮转

| 指标 | 值 |
| :--- | :--- |
| 日志增长总量 | {{LOG_BYTES}} B = {{LOG_MIB}} MiB |
| 平均写入速率 | {{LOG_BYTES_PER_S}} B/s（≈ {{LOG_MIB_PER_H}} MiB/小时） |
| 每事件日志成本 | {{LOG_BYTES_PER_EVENT}} B / {{LOG_LINES_PER_EVENT}} 行 |
| 日志轮转次数 | {{ROTATIONS}} 次（约每 {{ROTATION_INTERVAL_MIN}} 分钟一次） |
| 轮转补偿 | 每次轮转用 `audit.log.1` 补齐缺口（详见 `run.log`） |
| auditd 保留窗口 | `max_log_file={{MAX_LOG_FILE}}` × `num_logs={{NUM_LOGS}}` = {{RETENTION_SIZE}} |
| 按本次速率可回看 | {{RETENTION_TEXT}} |

> 说明：`log_bytes_total` 是规则生效后 audit.log 的净增长（滚动已补偿），不含历史日志；因此它反映 24h 的日志体量，而磁盘占用受 `num_logs × max_log_file` 限流。

## 5. 资源开销

| 指标 | 值 |
| :--- | :--- |
| 整机 CPU 均值 / 峰值 | {{SYS_CPU_MEAN}}% / {{SYS_CPU_MAX}}%（{{CPU_SAMPLES_USED}} 个有效区间） |
| auditd 进程 CPU 均值 / 峰值 | {{AUDITD_CPU_MEAN}}% / {{AUDITD_CPU_MAX}}% |
| auditd RSS 峰值 | {{RSS_MAX}} kB |
| 可用内存最低 | {{MEM_AVAIL_MIN}} kB |
| load1 峰值 | {{LOAD_MAX}} |
| 采集时根分区可用 | {{DISK_FREE}} |

> 整机 CPU 包含压测驱动器与采样器自身开销；auditd 的开销只看独立列，两者不要混用。

## 6. 是否异常中断（判定细节）

{{ANOMALY_TEXT}}

## 7. 环境与配置

| 项 | 值 |
| :--- | :--- |
{{ENV_ROWS}}

`/etc/audit/auditd.conf` 关键项（来自 `env.txt` 快照）：

| 配置项 | 值 |
| :--- | :--- |
{{CONF_ROWS}}

> 本次压测未修改 `/etc` 下任何配置、未安装软件；审计规则由脚本 trap 在结束时清理，auditd 保持运行。

## 8. 与 10 分钟样本对比

{{COMPARE_ROWS}}

> 仅作量级对照：10 分钟样本见 `docs/platforms/linux-soak.md`。24h 数字受采样点数量、日志轮转次数与系统其它活动影响，不要求两者严格一致。

## 9. 复现命令

服务器侧（bash；在仓库根目录 Windows 侧先 scp 上传脚本）：

```bash
# 1) 上传脚本
scp tools/soak_linux.sh root@10.66.66.1:/tmp/

# 2) 后台启动 24h（nohup + setsid，断开 SSH 不影响；脚本自己负责加/清规则）
ssh root@10.66.66.1 'nohup setsid bash /tmp/soak_linux.sh --minutes 1440 --out /tmp/soak24 > /tmp/soak24-run.log 2>&1 &'

# 3) 确认在跑（进程 / 采样 / 规则 / auditd）
ssh root@10.66.66.1 'ps -eo pid,etime,args | grep soak_linux; ls -la /tmp/soak24; tail -3 /tmp/soak24-run.log; auditctl -l; systemctl is-active auditd'
```

Windows 侧（24h 之后收数，仓库根目录）：

```powershell
# 收数 + 生成/更新本文
powershell -ExecutionPolicy Bypass -File tools\Collect-Soak24h.ps1

# 只看服务器进度（不拉文件、不改文档）
powershell -ExecutionPolicy Bypass -File tools\Collect-Soak24h.ps1 -Status
```

## 10. 证据文件（`docs/platforms/linux-soak-24h-evidence/`）

| 文件 | 大小 | 内容 |
| :--- | :--- | :--- |
{{EVIDENCE_ROWS}}

## 11. 已知限制（不要过度解读）

1. **24h 是单场景压测**：只压了 `execve` 一个 syscall，驱动是 echo/ls/回环 curl 的固定节奏；没有真实业务负载、网络/文件密集 I/O、多进程并发，也不代表生产环境不同内核/`auditd.conf` 下的表现。
2. **`lost`/`backlog` 是 30 s 瞬时采样**：可能漏掉短时尖峰；`lost` 是内核侧累计计数，我们只读采样时刻的值。
3. **整机 CPU 不能当作 auditd 开销**：{{SYS_CPU_MEAN}}% 里包含压测驱动器与采样器自身；auditd 单独只占 {{AUDITD_CPU_MEAN}}%，两个数字要分开看。
4. **采样本身也产生事件**：实测事件数比驱动器期望多 {{EVENT_DIFF_PCT}}%，其中一部分是 `ausearch`/`wc`/`date`/`sleep` 等采样命令自己的 `execve`。
5. **轮转补偿的边界**：实现假设一个采样间隔内最多发生一次轮转；本次约每 {{ROTATION_INTERVAL_MIN}} 分钟一次，远大于 30 s 采样间隔，成立。
6. **`summary.txt` 的固定文案**：脚本原本为 10 分钟场景编写，其中「不是 24h 长稳测试」一行只是固定提示；本次样本时长以 `minutes_arg`/`duration_target_s` 为准。
7. **未验证**：日志外发（syslog/SIEM）链路、journald 回退、多规则叠加（execve+connect+文件 watch）的长时间表现。
8. **环境局限**：单机 2 vCPU / 1.5 GiB / ext4 / auditd 3.0.7 / kernel 5.15；且 `/tmp` 若遇服务器重启会被清空，24h 结果依赖服务器不重启。
9. **root 权限**：全程 root 操作；本项目不承诺对抗 root 级对手，压测只说明采集链路的稳定性与代价。
'@

$docText = $docTemplate
foreach ($key in $docMap.Keys) {
    $docText = $docText.Replace('{{' + $key + '}}', [string]$docMap[$key])
}
if ($docText -match '\{\{[A-Z0-9_]+\}\}') {
    Write-Host ('[警告] 文档中仍有未替换的占位符：' + $Matches[0]) -ForegroundColor Yellow
}
$docText = $docText -replace "`r`n", "`n"
if (-not $docText.EndsWith("`n")) { $docText += "`n" }

Write-Utf8NoBom -Path $DocPath -Text $docText

# ============================ 完成输出 =======================================
Write-Host ''
Write-Host '=== 采集完成 ===' -ForegroundColor Green
Write-Host ('  证据目录 : ' + $EvidenceDir)
Write-Host ('  文档     : ' + $DocPath)
Write-Host ('  运行窗口 : ' + (Format-EnvText $runStart) + ' → ' + (Format-EnvText $runEnd))
Write-Host ('  事件     : ' + (Format-Number $keyEvents) + ' 条，平均 ' + (Format-Number $eventRate 'N2') + ' 事件/s')
Write-Host ('  lost最大 : ' + (Format-Number $lostMax) + '；backlog 峰值 ' + (Format-Number $backlogMax) + ' / ' + (Format-Number $backlogLimit))
Write-Host ('  日志     : ' + (Format-Number $logMiB 'N2') + ' MiB，轮转 ' + (Format-Number $rotations) + ' 次')
if ($issues.Count -eq 0) {
    Write-Host '  判定     : 正常完成（无异常中断）' -ForegroundColor Green
} else {
    Write-Host ('  判定     : 发现 ' + $issues.Count + ' 项异常/需确认（见文档第 6 节）') -ForegroundColor Yellow
}
exit 0
