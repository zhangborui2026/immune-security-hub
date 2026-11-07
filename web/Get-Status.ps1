# Get-Status.ps1 -- Aegis-Immune status collector v2 (ASCII only)
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File Get-Status.ps1 -OpsRoot C:\Ops [-OutFile path]
param([string]$OpsRoot = 'C:\Ops', [string]$OutFile = '')

$ErrorActionPreference = 'SilentlyContinue'

$opsFound = Test-Path (Join-Path $OpsRoot 'computer')

# ---------------- metrics ----------------
$cpuPct = $null
try {
    $cpu = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop
    if ($cpu) { $cpuPct = [int]$cpu.PercentProcessorTime }
} catch { }

$os = Get-CimInstance Win32_OperatingSystem
$memTotalMB = [int]($os.TotalVisibleMemorySize / 1024)
$memFreeMB = [int]($os.FreePhysicalMemory / 1024)
$memUsedMB = $memTotalMB - $memFreeMB
$memPct = if ($memTotalMB -gt 0) { [int]($memUsedMB * 100 / $memTotalMB) } else { 0 }

$disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
$diskTotalGB = 0; $diskFreeGB = 0; $diskPct = 0
if ($disk) {
    $diskTotalGB = [math]::Round($disk.Size / 1GB, 1)
    $diskFreeGB = [math]::Round($disk.FreeSpace / 1GB, 1)
    if ($disk.Size -gt 0) { $diskPct = [int](($disk.Size - $disk.FreeSpace) * 100 / $disk.Size) }
}

$allProcs = @(Get-Process)
$procCount = $allProcs.Count

$topProcs = @()
foreach ($p in ($allProcs | Sort-Object WorkingSet64 -Descending | Select-Object -First 12)) {
    $path = ''
    try { $path = $p.Path } catch { }
    $topProcs += [pscustomobject]@{
        name = $p.ProcessName
        pid  = $p.Id
        wsMB = [math]::Round($p.WorkingSet64 / 1MB, 1)
        path = $path
    }
}

# ---------------- scheduled tasks ----------------
$taskNames = @('Guardian','PopupBlocker','Monitor','Cleaner','RotateCanaries','MonthlyDeepClean','HoneypotSync','HoneypotAudit')
# 优化（2026-11-07）：逐个 Get-ScheduledTask -TaskName 在 8 个任务上要约 4.5s；
# 改为一次枚举 + 本地过滤（约 1.4s），再用 Get-ScheduledTaskInfo 取运行信息。
$taskMap = @{}
try { foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) { $taskMap[[string]$t.TaskName] = $t } } catch { }
$tasks = @()
foreach ($n in $taskNames) {
    $t = $taskMap[$n]
    if (-not $t) {
        $tasks += [pscustomobject]@{ name = $n; exists = $false; state = 'missing'; last = ''; next = ''; lastResult = $null }
        continue
    }
    $i = $t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
    $last = ''; $next = ''; $res = $null
    if ($i) {
        if ($i.LastRunTime -and $i.LastRunTime.Year -gt 1990) { $last = $i.LastRunTime.ToString('yyyy-MM-dd HH:mm:ss') }
        if ($i.NextRunTime) { $next = $i.NextRunTime.ToString('yyyy-MM-dd HH:mm:ss') }
        $res = $i.LastTaskResult
    }
    $tasks += [pscustomobject]@{ name = $n; exists = $true; state = [string]$t.State; last = $last; next = $next; lastResult = $res }
}

# ---------------- services / daemons ----------------
$services = @()
$svc = Get-Service -Name 'WatchdogSvc' -ErrorAction SilentlyContinue
if ($svc) { $services += [pscustomobject]@{ name = 'WatchdogSvc'; status = [string]$svc.Status; exists = $true } }
else { $services += [pscustomobject]@{ name = 'WatchdogSvc'; status = 'missing'; exists = $false } }

$psProcs = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'")
$specs = @(
    @{ name = 'Guardian';     pattern = '-File.*Guardian\.ps1' },
    @{ name = 'PopupBlocker'; pattern = '-File.*PopupBlocker\.ps1' },
    @{ name = 'Monitor';      pattern = '-File.*Monitor\.ps1' },
    @{ name = 'WatchdogSvc';  pattern = '-File.*WatchdogService\.ps1' }
)
$daemons = @()
foreach ($s in $specs) {
    $hit = @($psProcs | Where-Object { $_.CommandLine -and $_.CommandLine -match $s.pattern })
    $pids = @(); foreach ($h in $hit) { $pids += [int]$h.ProcessId }
    $daemons += [pscustomobject]@{ name = $s.name; alive = ($hit.Count -gt 0); pids = $pids }
}

# ---------------- immune tolerance ----------------
$jp = Join-Path $OpsRoot 'computer\immune-tolerance.json'
$immune = [pscustomobject]@{
    exists = (Test-Path $jp); version = 0; categories = @()
    processNames = 0; hardPaths = 0; pathPrefixes = 0; cmdlinePatterns = 0; forbidden = 0
    forbiddenList = @()
}
if (Test-Path $jp) {
    $j = Get-Content -LiteralPath $jp -Raw -Encoding UTF8 | ConvertFrom-Json
    $names = @(); $hard = @(); $pre = @(); $cmd = @(); $cats = @()
    foreach ($c in $j.categories.PSObject.Properties) {
        $cats += [string]$c.Name
        $names += @($c.Value.processNames); $hard += @($c.Value.hardPaths)
        $pre += @($c.Value.pathPrefixes); $cmd += @($c.Value.cmdlinePatterns)
    }
    $immune.version = $j.version
    $immune.categories = $cats
    $immune.processNames = @($names | Where-Object { $_ } | Sort-Object -Unique).Count
    $immune.hardPaths = @($hard | Where-Object { $_ } | Sort-Object -Unique).Count
    $immune.pathPrefixes = @($pre | Where-Object { $_ } | Sort-Object -Unique).Count
    $immune.cmdlinePatterns = @($cmd | Where-Object { $_ } | Sort-Object -Unique).Count
    $immune.forbidden = @($j.forbiddenTargets).Count
    $immune.forbiddenList = @($j.forbiddenTargets)
}

# ---------------- FIM ----------------
$fim = @()
$fl = 'C:\Logs\ImmuneToleranceFIM.log'
# Get-Content 返回 PSObject 包装字符串；必须 [string] 转换，否则 ConvertTo-Json 会序列化整个 .NET
# 类型图（PSDrive/Provider/...），单条可达 2 MB → /api/status 曾达 13–22 MB（2026-11-07 修复）。
if (Test-Path $fl) { $fim = @(Get-Content -LiteralPath $fl -Tail 6 -Encoding UTF8 | ForEach-Object { [string]$_ }) }
$fimOk = $false
if ($fim.Count -gt 0) { $fimOk = ([string]$fim[-1]).Contains('pass') -or ([string]$fim[-1]).Contains('OK') }

# ---------------- events (from logs) ----------------
$eventSources = @(
    @{ file = 'C:\Logs\Guardian.log';          tag = 'Guardian';  kw = '已强杀|跳过' },
    @{ file = 'C:\Logs\Watchdog.log';          tag = 'Watchdog';  kw = '自愈|缺失|重启' },
    @{ file = 'C:\Logs\ImmuneToleranceFIM.log';tag = 'FIM';       kw = '告警|篡改|恢复' },
    @{ file = 'C:\Logs\Aegis-Guerrilla.log';   tag = 'Guerrilla'; kw = '挂起|隔离|诱饵|上传' },
    @{ file = 'C:\Logs\DeepCleaner.log';       tag = 'Cleaner';   kw = '完成|开始' }
)
$events = @()
foreach ($es in $eventSources) {
    if (-not (Test-Path $es.file)) { continue }
    $tail = @(Get-Content -LiteralPath $es.file -Tail 40 -Encoding UTF8)
    foreach ($line in $tail) {
        if ($line -match $es.kw) {
            $events += [pscustomobject]@{ source = $es.tag; text = [string]$line }
        }
    }
}
# keep last 14 (files read in order, so tail of the combined list is fine)
if ($events.Count -gt 14) { $events = @($events | Select-Object -Last 14) }
$events = @($events | Sort-Object { $_.text } -Descending)

# ---------------- logs meta ----------------
$logFiles = @(
    'C:\Logs\Guardian.log', 'C:\Logs\Watchdog.log', 'C:\Logs\DeepCleaner.log',
    'C:\Logs\ImmuneToleranceFIM.log', 'C:\Logs\Aegis-Guerrilla.log'
)
$logs = @()
foreach ($f in $logFiles) {
    $leaf = Split-Path -Leaf $f
    if (Test-Path $f) {
        $it = Get-Item -LiteralPath $f
        $logs += [pscustomobject]@{ name = $leaf; size = [int64]$it.Length; mtime = $it.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss') }
    } else {
        $logs += [pscustomobject]@{ name = $leaf; size = 0; mtime = '' }
    }
}

$out = [pscustomobject]@{
    time     = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    host     = $env:COMPUTERNAME
    opsRoot  = $OpsRoot
    opsFound = [bool]$opsFound
    metrics  = [pscustomobject]@{
        cpuPct = $cpuPct; memTotalMB = $memTotalMB; memUsedMB = $memUsedMB; memPct = $memPct
        diskTotalGB = $diskTotalGB; diskFreeGB = $diskFreeGB; diskPct = $diskPct
        procs = $procCount
    }
    processes = @($topProcs)
    events    = @($events)
    tasks     = @($tasks)
    services  = @($services)
    daemons   = @($daemons)
    immune    = $immune
    fim       = @($fim)
    fimOk     = $fimOk
    logs      = @($logs)
}

$json = $out | ConvertTo-Json -Depth 6
if ($OutFile) {
    $dir = Split-Path -Parent $OutFile
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllText($OutFile, $json, (New-Object System.Text.UTF8Encoding($false)))
} else {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    Write-Output $json
}
