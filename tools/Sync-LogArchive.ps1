#Requires -Version 5.1
<#
.SYNOPSIS
    P0-A：把蜜罐服务器日志增量归档到本地 Windows（7 天），不改 auditd/采集进程。
.DESCRIPTION
    - 增量：按 offset 拉取 audit.log / security_events.jsonl，不重复传输；
    - 压缩：每个增量块 gzip 后追加到本地每日 .gz（gzip 连接流）；
    - 轮转：audit.log 变化/重置时从 0 开始；轮转出的 audit.log.N 首次出现时完整归档；
    - 保留：本地按日期保留 7 天，生成 manifest；
    - 不改服务器 auditd 配置、不重启采集、不执行远程写操作。
.NOTES
    Task: AegisLogArchive（每小时，SYSTEM）。
#>
[CmdletBinding()]
param(
    [string]$Server = 'root@10.66.66.1',
    [string]$ArchiveRoot = 'C:\Logs\archive\aegis',
    [string]$StateFile = 'C:\Logs\archive\aegis\state.json',
    [string]$SshKey = 'C:\Users\Administrator\.ssh\id_ed25519',
    [int]$RetentionDays = 7
)
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$sshExe = 'C:\Windows\System32\OpenSSH\ssh.exe'
New-Item -ItemType Directory -Path $ArchiveRoot -Force | Out-Null
$log = Join-Path $ArchiveRoot 'archive-sync.log'
$mutex = New-Object System.Threading.Mutex($false, 'Global\AegisLogArchive')
if (-not $mutex.WaitOne(0)) { exit 0 }

function Write-Log([string]$msg, [string]$level = 'info') {
    $line = '{0}  [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $level, $msg
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
    Write-Host $line
}

function Invoke-Remote([string]$cmd) {
    $sshArgs = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=accept-new', '-i', $SshKey, $Server, $cmd)
    return ((& $sshExe @sshArgs 2>&1) | Out-String).Trim()
}

function Get-RemoteStat([string]$path) {
    $out = Invoke-Remote ("stat -c '%s %i' '{0}'" -f $path)
    if ($out -match '^(\d+)\s+(\d+)') { return @{ size = [int64]$Matches[1]; inode = [string]$Matches[2] } }
    return $null
}

function Add-GzipChunk([string]$archive, [string]$chunk) {
    $fs = [System.IO.File]::Open($archive, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write)
    try {
        $inStream = [System.IO.File]::Open($chunk, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read)
        try { $inStream.CopyTo($fs) } finally { $inStream.Dispose() }
    } finally { $fs.Dispose() }
}

function Get-DailyArchive([string]$prefix) {
    return (Join-Path $ArchiveRoot ('{0}-{1}.gz' -f $prefix, (Get-Date -Format 'yyyyMMdd')))
}

function Save-State($state) {
    $tmp = $StateFile + '.tmp'
    $state | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $tmp -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination $StateFile -Force
}

$state = @{ files = @{}; rotated = @{} }
if (Test-Path -LiteralPath $StateFile) {
    try {
        $raw = Get-Content -LiteralPath $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in @($raw.files.PSObject.Properties)) {
            $state.files[$p.Name] = @{ inode = [string]$p.Value.inode; offset = [int64]$p.Value.offset }
        }
        foreach ($p in @($raw.rotated.PSObject.Properties)) {
            $state.rotated[$p.Name] = [string]$p.Value
        }
    } catch {
        $state = @{ files = @{}; rotated = @{} }
    }
}

$targets = @(
    @{ name = 'opencanary'; remote = '/opt/opencanary/logs/security_events.jsonl'; prefix = 'opencanary' },
    @{ name = 'audit'; remote = '/var/log/audit/audit.log'; prefix = 'audit' }
)

try {
    foreach ($t in $targets) {
        $st = Get-RemoteStat $t.remote
        if (-not $st) { Write-Log ('文件不存在/无权限: ' + $t.remote) 'warn'; continue }
        $key = $t.name
        $old = $state.files[$key]
        $offset = 0
        if ($old -and $old.inode -eq $st.inode -and $st.size -ge [int64]$old.offset) {
            $offset = [int64]$old.offset
        } elseif (-not $old) {
            # 首次运行从当前末尾开始（避免一次拉取历史全量）；之后的 7 天由增量覆盖
            $offset = $st.size
            Write-Log ('baseline ' + $key + ' offset=' + $offset)
        } else {
            $offset = 0
            Write-Log ('detected rotation/reset ' + $key + ' -> 0') 'warn'
        }

        if ($st.size -gt $offset) {
            $tmp = Join-Path $env:TEMP ('aegis-archive-' + [guid]::NewGuid().ToString('N') + '.gz')
            $cmd = ("tail -c +{0} '{1}' | gzip -c" -f ($offset + 1), $t.remote)
            $sshArgs = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', '-o', 'StrictHostKeyChecking=accept-new', '-i', $SshKey, $Server, $cmd)
            $p = Start-Process -FilePath $sshExe -ArgumentList $sshArgs -RedirectStandardOutput $tmp -Wait -PassThru -ErrorAction Stop
            if ($p.ExitCode -ne 0 -or -not (Test-Path $tmp)) { Write-Log ('拉取失败 ' + $key + ' exit=' + $p.ExitCode) 'error'; Remove-Item $tmp -ErrorAction SilentlyContinue; continue }
            $daily = Get-DailyArchive $t.prefix
            Add-GzipChunk $daily $tmp
            Remove-Item $tmp -ErrorAction SilentlyContinue
            $state.files[$key] = [ordered]@{ inode = $st.inode; offset = $st.size; updated = (Get-Date).ToString('o') }
            Write-Log ('archived ' + $key + ' bytes=' + ($st.size - $offset) + ' -> ' + (Split-Path $daily -Leaf))
        }

        # 即使本次没有新数据，也要把 baseline/当前 offset 落盘，否则每次都会重新 baseline
        if (-not $state.files.ContainsKey($key)) {
            $state.files[$key] = [ordered]@{ inode = $st.inode; offset = $offset; updated = (Get-Date).ToString('o') }
        }

        # audit 轮转文件：首次出现时完整归档
        if ($t.name -eq 'audit') {
            $list = Invoke-Remote "ls -1 /var/log/audit/audit.log.* 2>/dev/null"
            foreach ($rf in @($list -split "`n" | Where-Object { $_ -match '/var/log/audit/audit\.log\.' })) {
                if (-not $rf -or $state.rotated.ContainsKey($rf)) { continue }
                $tmp = Join-Path $env:TEMP ('aegis-rot-' + [guid]::NewGuid().ToString('N') + '.gz')
                $cmd = ("gzip -c '{0}'" -f $rf)
                $sshArgs = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', '-o', 'StrictHostKeyChecking=accept-new', '-i', $SshKey, $Server, $cmd)
                $p = Start-Process -FilePath $sshExe -ArgumentList $sshArgs -RedirectStandardOutput $tmp -Wait -PassThru -ErrorAction SilentlyContinue
                if ($p.ExitCode -eq 0 -and (Test-Path $tmp)) {
                    Add-GzipChunk (Get-DailyArchive 'audit') $tmp
                    $state.rotated[$rf] = (Get-Date).ToString('o')
                    Write-Log ('archived rotated ' + $rf)
                }
                Remove-Item $tmp -ErrorAction SilentlyContinue
            }
        }
    }
    Save-State $state

    # 保留 7 天，生成 manifest
    $cut = (Get-Date).Date.AddDays(-$RetentionDays)
    Get-ChildItem $ArchiveRoot -File -Filter '*.gz' | Where-Object {
        if ($_.BaseName -match '(\d{8})$') { try { [datetime]::ParseExact($Matches[1], 'yyyyMMdd', $null) -lt $cut } catch { $false } } else { $false }
    } | ForEach-Object { Remove-Item $_.FullName -Force; Write-Log ('retention removed ' + $_.Name) }
    $manifest = Join-Path $ArchiveRoot ('manifest-' + (Get-Date -Format 'yyyyMMdd') + '.txt')
    $rows = Get-ChildItem $ArchiveRoot -File -Filter '*.gz' | Sort-Object Name | ForEach-Object {
        '{0}  {1}  {2}' -f $_.Name, $_.Length, (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    }
    $rows | Set-Content -LiteralPath $manifest -Encoding UTF8
    Write-Log 'done'
    exit 0
} catch {
    Write-Log ('异常: ' + $_.Exception.Message) 'error'
    exit 1
} finally {
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}
