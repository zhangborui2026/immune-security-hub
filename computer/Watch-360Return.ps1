#Requires -Version 5.1
<#
.SYNOPSIS
    360 回归哨兵：检测 360 组件是否重新出现，并（可选）自动软禁。
.DESCRIPTION
    背景：2026-11-01 19:34，360 安全卫士在清理后约 8 小时被重新安装（来源未能确认），
    之后它依靠自更新反复恢复服务与自启。本哨兵每 15 分钟检查一次下列标记：

      ① 安装目录 C:\Program Files (x86)\360（或其 360Safe 子目录）
      ② 驱动文件 System32\drivers\360*.sys、IOMap64.sys
      ③ 服务（ZhuDongFangYu / Q360AMPPL / 含 360 的服务）
      ④ 自启动项 Run\360Safetray
      ⑤ 进程（360Tray / ZhuDongFangYu / safesvr / 360UDiskPro）
      ⑥ 计划任务（Qihoo*）

    检测到后：写告警日志；-AutoConfine 时执行软禁（停服务、禁自启、结束托盘、断网），
    但不卸载驱动、不删文件（保持可逆）。

.PARAMETER AutoConfine
    检测到即自动软禁（默认关闭；由计划任务传入 -AutoConfine）。
.PARAMETER Quiet
    无发现时不输出。
>
.EXAMPLE
    .\Watch-360Return.ps1
    .\Watch-360Return.ps1 -AutoConfine
#>
[CmdletBinding()]
param(
    [switch]$AutoConfine,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$LogDir = 'C:\Logs'
$LogFile = Join-Path $LogDir 'Aegis-360Sentinel.log'
$AlertFile = Join-Path $LogDir 'Sysmon-Alerts.jsonl'
$StateFile = Join-Path $LogDir 'Aegis-360SentinelState.json'
$Quarantine = 'C:\Ops\quarantine\360-return'

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }

function Write-SLog([string]$m, [string]$level = 'info') {
    $line = ('[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $level, $m)
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    if (-not $Quiet) { Write-Host $line }
}

$findings = [ordered]@{}

# ---------- ① 目录 ----------
$dirs = @('C:\Program Files (x86)\360', 'C:\Program Files\360')
# ProgramData\360safe 需要区分"卸载残留缓存"与"重新安装"：只有 ScanCache 视为残留，不算回归
$pd = 'C:\ProgramData\360safe'
if (Test-Path $pd) {
    $pdReal = @(Get-ChildItem -LiteralPath $pd -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'ScanCache' })
    if ($pdReal.Count -gt 0) { $dirs += $pd }
}
$findings.dirs = @($dirs | Where-Object { Test-Path $_ })

# ---------- ② 驱动文件 ----------
$drvFiles = @()
$drvFiles += @(Get-ChildItem 'C:\Windows\System32\drivers' -Filter '360*.sys' -File -ErrorAction SilentlyContinue)
# IOMap64.sys：ASUS 签名（ASUSTeK）也会用同名驱动；只有签名者为 360/奇虎 才视为 360 组件
$iomap = Get-ChildItem 'C:\Windows\System32\drivers' -Filter 'IOMap64.sys' -File -ErrorAction SilentlyContinue
foreach ($drv in @($iomap)) {
    $sig = Get-AuthenticodeSignature -LiteralPath $drv.FullName -ErrorAction SilentlyContinue
    $subject = if ($sig -and $sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { '' }
    if ($subject -match '(?i)qihoo|360') { $drvFiles += $drv }
    else { Write-SLog ('忽略 IOMap64.sys：签名者非 360（' + $subject + '）') 'info' }
}
$findings.driverFiles = @($drvFiles | ForEach-Object { $_.Name })

# ---------- ③ 服务 ----------
$svcs = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '360|ZhuDong|QHSafe' -or $_.PathName -match '\\360\\' })
$findings.services = @($svcs | ForEach-Object { $_.Name + '=' + $_.State })

# ---------- ④ 自启动 ----------
$runKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
)
$runHits = @()
foreach ($rk in $runKeys) {
    $props = Get-ItemProperty $rk -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -match '^PS') { continue }
        if (($p.Name + ' ' + $p.Value) -match '(?i)360') { $runHits += ($rk + '|' + $p.Name + '=' + $p.Value) }
    }
}
$findings.autoRun = $runHits

# ---------- ⑤ 进程 ----------
$procs = @(Get-Process -ErrorAction SilentlyContinue |
    Where-Object { $_.ProcessName -ne 'Aegis360Sentinel' -and $_.ProcessName -match '360|ZhuDongFangYu|safesvr|QHSafe' })
$findings.processes = @($procs | ForEach-Object { $_.ProcessName + '#' + $_.Id })

# ---------- ⑥ 计划任务 ----------
$tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue |
    Where-Object {
        $_.TaskName -notmatch '^Aegis' -and (          # 排除本项目自身任务（Aegis360Sentinel 含 "360"）
            $_.TaskName -match '(?i)qihoo|360' -or
            (($_.Actions | ForEach-Object { $_.Execute }) -join ' ') -match '(?i)\\360\\|360Safe'
        )
    })
$findings.tasks = @($tasks | ForEach-Object { $_.TaskPath + $_.TaskName })

# ---------- 汇总 ----------
$total = 0
foreach ($k in $findings.Keys) { $total += @($findings[$k]).Count }

# ---------- 状态签名：仅"变化"才告警，避免同一静态组合每 15 分钟刷屏 ----------
$signature = (($findings.Keys | Sort-Object | ForEach-Object {
    $_ + '=' + ((@($findings[$_]) | Sort-Object) -join ',')
}) -join ';')
$prevState = $null
if (Test-Path -LiteralPath $StateFile) {
    try { $prevState = Get-Content -LiteralPath $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $prevState = $null }
}
$changed = (-not $prevState) -or ([string]$prevState.signature -ne $signature)
$firstSeen = if ($changed -or -not $prevState.firstSeen) { (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss') } else { [string]$prevState.firstSeen }

$state = [pscustomobject]@{
    ts        = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    total     = $total
    signature = $signature
    firstSeen = $firstSeen
    findings  = $findings
}
[System.IO.File]::WriteAllText($StateFile, ($state | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))

if ($total -eq 0) {
    Write-SLog '360 未出现（全部标记为空）'
    exit 0
}
if ($prevState -and -not $changed) {
    Write-SLog ('360 状态未变化（同一组合 self-signature=' + $signature + '，不重复告警；首次=' + $firstSeen + '）') 'info'
    exit 0
}

# 有发现 → 记告警
$summary = ($findings.Keys | Where-Object { @($findings[$_]).Count -gt 0 } | ForEach-Object { $_ + '=' + (@($findings[$_]).Count) }) -join ' / '
Write-SLog ('检测到 360 组件回归：' + $summary) 'warning'

$alert = [pscustomobject]@{
    ts        = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    rule      = 'R-360'
    ruleName  = '360 组件回归'
    level     = 'high'
    technique = 'T1543.003 / T1547.001'
    image     = (@($findings.processes) -join ',')
    parent    = 'sentinel'
    cmdline   = ''
    target    = (@($findings.dirs) -join ',')
    dest      = ''
    detail    = '360 组件回归：' + $summary
    pid       = ''
    parentPid = ''
    attribution = 'sentinel：检测器不采集父进程/命令行，无法归因到具体安装器'
    evidence    = ('signature=' + $signature + '; firstSeen=' + $firstSeen)
}
try { Add-Content -LiteralPath $AlertFile -Value ($alert | ConvertTo-Json -Compress) -Encoding UTF8 } catch { }

if (-not $AutoConfine) {
    Write-SLog '未指定 -AutoConfine，仅告警' 'info'
    exit 1
}

# ---------- 软禁 ----------
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$bk = Join-Path $Quarantine $stamp
New-Item -ItemType Directory -Path $bk -Force | Out-Null
Write-SLog ('开始软禁，备份：' + $bk) 'info'

# 1) 停服务（可逆：记录原启动类型）
foreach ($s in $svcs) {
    try {
        & sc.exe stop $s.Name | Out-Null
        & sc.exe config $s.Name start= demand | Out-Null
        Write-SLog ('已停止并改为手动：' + $s.Name)
    } catch { Write-SLog ('停服务失败：' + $s.Name + ' ' + $_.Exception.Message) 'error' }
}

# 2) 备份并删除自启项
foreach ($h in $runHits) {
    $parts = $h -split '\|', 2
    $rk = $parts[0]; $name = ($parts[1] -split '=')[0]
    try {
        & reg.exe export ($rk -replace '^HKLM:', 'HKLM' -replace '^HKCU:', 'HKCU') (Join-Path $bk 'run.reg') /y | Out-Null
        Remove-ItemProperty -Path $rk -Name $name -Force -ErrorAction Stop
        Write-SLog ('已移除自启：' + $name)
    } catch { Write-SLog ('移除自启失败：' + $name + ' ' + $_.Exception.Message) 'error' }
}

# 3) 结束托盘/常驻进程
foreach ($p in $procs) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction Stop; Write-SLog ('已结束进程：' + $p.ProcessName + '#' + $p.Id) }
    catch { Write-SLog ('结束进程失败：' + $p.ProcessName + ' ' + $_.Exception.Message) 'error' }
}

# 4) 断网（限制自更新与推广）
$exes = @(
    'C:\Program Files (x86)\360\360Safe\safemon\360Tray.exe',
    'C:\Program Files (x86)\360\360Safe\deepscan\zhudongfangyu.exe',
    'C:\Program Files (x86)\360\360Safe\LiveUpdate360.exe',
    'C:\Program Files (x86)\360\360Safe\SoftMgr\safesvr.exe',
    'C:\Program Files (x86)\360\360Safe\safemon\360UDiskPro.exe'
)
$rules = 0
foreach ($e in $exes) {
    if (-not (Test-Path -LiteralPath $e)) { continue }
    $tag = 'Aegis-Confine360-' + [IO.Path]::GetFileNameWithoutExtension($e)
    & netsh advfirewall firewall delete rule name="$tag-out" | Out-Null
    & netsh advfirewall firewall delete rule name="$tag-in" | Out-Null
    & netsh advfirewall firewall add rule name="$tag-out" dir=out "program=$e" action=block enable=yes | Out-Null
    & netsh advfirewall firewall add rule name="$tag-in" dir=in "program=$e" action=block enable=yes | Out-Null
    $rules++
}
Write-SLog ('已建立 ' + $rules + ' 组联网阻断规则') 'info'

# 5) 禁用 360 计划任务（可逆）
foreach ($t in $tasks) {
    try { Disable-ScheduledTask -TaskPath $t.TaskPath -TaskName $t.TaskName -ErrorAction Stop | Out-Null; Write-SLog ('已禁用任务：' + $t.TaskName) }
    catch { Write-SLog ('禁用任务失败：' + $t.TaskName) 'error' }
}

Write-SLog '软禁完成（驱动与文件保留，保持可逆；卸载请走官方卸载器）' 'info'
exit 2
