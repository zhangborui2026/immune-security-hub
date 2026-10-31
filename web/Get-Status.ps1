# Get-Status.ps1 -- collect Aegis-Immune runtime status as JSON (ASCII only)
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File Get-Status.ps1 [-OutFile path]
param([string]$OutFile = '')

$ErrorActionPreference = 'SilentlyContinue'

$taskNames = @('Guardian','PopupBlocker','Monitor','Cleaner','RotateCanaries','MonthlyDeepClean','HoneypotSync','HoneypotAudit')
$tasks = @()
foreach ($n in $taskNames) {
    $t = Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue
    if (-not $t) {
        $tasks += [pscustomobject]@{ name = $n; exists = $false; state = 'missing'; last = ''; next = ''; lastResult = $null }
        continue
    }
    $i = $t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
    $last = ''
    $next = ''
    $res = $null
    if ($i) {
        if ($i.LastRunTime) { $last = $i.LastRunTime.ToString('yyyy-MM-dd HH:mm:ss') }
        if ($i.NextRunTime) { $next = $i.NextRunTime.ToString('yyyy-MM-dd HH:mm:ss') }
        $res = $i.LastTaskResult
    }
    $tasks += [pscustomobject]@{
        name = $n; exists = $true; state = [string]$t.State
        last = $last; next = $next; lastResult = $res
    }
}

# ---- services ----
$services = @()
$svc = Get-Service -Name 'WatchdogSvc' -ErrorAction SilentlyContinue
if ($svc) {
    $services += [pscustomobject]@{ name = 'WatchdogSvc'; status = [string]$svc.Status; exists = $true }
} else {
    $services += [pscustomobject]@{ name = 'WatchdogSvc'; status = 'missing'; exists = $false }
}

# ---- daemons (powershell.exe -File xxx.ps1) ----
$procs = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue)
$specs = @(
    @{ name = 'Guardian';     pattern = '-File.*Guardian\.ps1' },
    @{ name = 'PopupBlocker'; pattern = '-File.*PopupBlocker\.ps1' },
    @{ name = 'Monitor';      pattern = '-File.*Monitor\.ps1' },
    @{ name = 'WatchdogSvc';  pattern = '-File.*WatchdogService\.ps1' }
)
$daemons = @()
foreach ($s in $specs) {
    $hit = @($procs | Where-Object { $_.CommandLine -and $_.CommandLine -match $s.pattern })
    $pids = @()
    foreach ($h in $hit) { $pids += [int]$h.ProcessId }
    $daemons += [pscustomobject]@{ name = $s.name; alive = ($hit.Count -gt 0); pids = $pids }
}

# ---- immune tolerance ----
$jp = 'C:\Ops\computer\immune-tolerance.json'
$immune = [pscustomobject]@{
    exists = (Test-Path $jp); version = 0; categories = @()
    processNames = 0; hardPaths = 0; pathPrefixes = 0; cmdlinePatterns = 0; forbidden = 0
}
if (Test-Path $jp) {
    $j = Get-Content -LiteralPath $jp -Raw -Encoding UTF8 | ConvertFrom-Json
    $names = @(); $hard = @(); $pre = @(); $cmd = @(); $cats = @()
    foreach ($c in $j.categories.PSObject.Properties) {
        $cats += [string]$c.Name
        $names += @($c.Value.processNames)
        $hard  += @($c.Value.hardPaths)
        $pre   += @($c.Value.pathPrefixes)
        $cmd   += @($c.Value.cmdlinePatterns)
    }
    $immune.version = $j.version
    $immune.categories = $cats
    $immune.processNames   = @($names | Where-Object { $_ } | Sort-Object -Unique).Count
    $immune.hardPaths      = @($hard  | Where-Object { $_ } | Sort-Object -Unique).Count
    $immune.pathPrefixes   = @($pre   | Where-Object { $_ } | Sort-Object -Unique).Count
    $immune.cmdlinePatterns= @($cmd   | Where-Object { $_ } | Sort-Object -Unique).Count
    $immune.forbidden      = @($j.forbiddenTargets).Count
}

# ---- FIM tail ----
$fim = @()
$fl = 'C:\Logs\ImmuneToleranceFIM.log'
if (Test-Path $fl) { $fim = @(Get-Content -LiteralPath $fl -Tail 6 -Encoding UTF8) }
$fimOk = $false
if ($fim.Count -gt 0) { $fimOk = ([string]$fim[-1]).Contains('pass') -or ([string]$fim[-1]).Contains('OK') }

# ---- log files ----
$logFiles = @(
    'C:\Logs\Guardian.log', 'C:\Logs\Watchdog.log', 'C:\Logs\DeepCleaner.log',
    'C:\Logs\ImmuneToleranceFIM.log', 'C:\Logs\Aegis-Guerrilla.log', 'C:\Ops\web\console.log'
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
    tasks    = @($tasks)
    services = @($services)
    daemons  = @($daemons)
    immune   = $immune
    fim      = @($fim)
    fimOk    = $fimOk
    logs     = @($logs)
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
