<#
.SYNOPSIS
    流氓进程静默查杀守护（后台常驻，无黑框）。
.DESCRIPTION
    - 死循环，每 30 秒扫描一次黑名单进程，发现即强制结束。
    - 多个进程互相拉起时，按进程名一次性结束，防止互相守护。
    - 防误杀：终止前交叉验证「可执行文件路径」与「数字签名」。
    - 免疫耐受：白名单优先从 immune-tolerance.json 读取（Load-Immunity.ps1），不再硬编码。
    - 查杀记录写入 C:\Logs\Guardian.log（超过 5MB 滚动覆盖）。
#>

# ==================== 可配置项 ====================
$Blacklist = @(
    'wpscenter',
    'ThunderPush',
    '360tray',
    '360se',
    '360chrome',
    'DesktopRestSa'   # 护眼精灵的 360 推广/安装组件

)

$ScanIntervalSeconds = 30
$LogFile     = 'C:\Logs\Guardian.log'
$LogMaxBytes = 5MB

# ==================== 免疫耐受（公共白名单）====================
# 优先从 C:\Ops\computer\immune-tolerance.json 读取；读取失败才回退到内置最小保护名
$ImmunityLoader = Join-Path $PSScriptRoot 'Load-Immunity.ps1'
if (Test-Path -LiteralPath $ImmunityLoader) { . $ImmunityLoader }
$Tolerance = $null
if (Get-Command Get-ImmunityTolerance -ErrorAction SilentlyContinue) {
    $Tolerance = Get-ImmunityTolerance -Path (Join-Path $PSScriptRoot 'immune-tolerance.json')
}
if ($Tolerance -and @($Tolerance.ProcessNames).Count -gt 0) {
    $ProtectedNames = @($Tolerance.ProcessNames)
} else {
    $ProtectedNames = @('explorer','taskmgr','winlogon','csrss','services','lsass','smss','dwm','conhost','wininit','spoolsv','svchost','cmd','powershell','pwsh')
}
# ==================================================

# ---------- 日志写入（5MB 滚动覆盖） ----------
function Write-GuardianLog {
    param([string]$Message)
    $dir = Split-Path -Parent $LogFile
    try {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        if ((Test-Path -LiteralPath $LogFile) -and ((Get-Item -LiteralPath $LogFile).Length -gt $LogMaxBytes)) {
            $old = "$LogFile.old"
            Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
            Move-Item -LiteralPath $LogFile -Destination $old -Force -ErrorAction SilentlyContinue
        }
        $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
        Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    } catch {
        Add-Content -LiteralPath (Join-Path $env:TEMP 'Guardian.log') -Value ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) -Encoding UTF8
    }
}

# ---------- 获取进程可执行文件路径 ----------
function Get-ProcessPath {
    param($Process)
    try { return $Process.MainModule.FileName }
    catch {
        try { return (Get-CimInstance Win32_Process -Filter "ProcessId=$($Process.Id)" -ErrorAction Stop).ExecutablePath }
        catch { return $null }
    }
}

# ---------- 是否高风险目录（直接强杀） ----------
function Test-HighRiskPath {
    param([string]$Path)
    if (-not $Path) { return $false }
    $p = $Path.TrimEnd('\').ToLowerInvariant()
    $dirs = @()
    if ($env:TEMP)        { $dirs += $env:TEMP.TrimEnd('\').ToLowerInvariant() }
    if ($env:LOCALAPPDATA) {
        $dirs += $env:LOCALAPPDATA.TrimEnd('\').ToLowerInvariant()
        $dirs += (Join-Path $env:LOCALAPPDATA 'Temp').TrimEnd('\').ToLowerInvariant()
    }
    if ($env:APPDATA)     { $dirs += $env:APPDATA.TrimEnd('\').ToLowerInvariant() }
    if ($env:WINDIR)      { $dirs += (Join-Path $env:WINDIR 'Temp').TrimEnd('\').ToLowerInvariant() }
    foreach ($d in @($dirs | Where-Object { $_ })) {
        if ($p -eq $d -or $p.StartsWith($d + '\')) { return $true }
    }
    return $false
}

# ---------- 是否系统关键目录（跳过） ----------
function Test-SystemPath {
    param([string]$Path)
    if (-not $Path) { return $false }
    $p = $Path.ToLowerInvariant()
    $sys = @(
        (Join-Path $env:WINDIR 'System32').ToLowerInvariant(),
        (Join-Path $env:WINDIR 'SysWOW64').ToLowerInvariant()
    )
    foreach ($s in $sys) { if ($p -eq $s -or $p.StartsWith($s + '\')) { return $true } }
    return $false
}

# ---------- 交叉验证：返回是否强杀及原因 ----------
function Test-ShouldKill {
    param([string]$Path, [string]$ProcessName, [string]$CommandLine)
    if (-not $Path) { return @{ Kill = $false; Reason = '无法获取路径' } }

    # 免疫耐受：白名单内的"自己人"一律不杀
    if ($Tolerance -and (Get-Command Test-ImmuneTolerance -ErrorAction SilentlyContinue)) {
        if (Test-ImmuneTolerance -ProcessName $ProcessName -Path $Path -CommandLine $CommandLine -Tolerance $Tolerance) {
            return @{ Kill = $false; Reason = '免疫耐受(白名单)' }
        }
    }
    # 绝对禁区：系统核心进程永不可杀
    if ($Tolerance -and (Get-Command Test-ForbiddenTarget -ErrorAction SilentlyContinue)) {
        if (Test-ForbiddenTarget -ProcessName $ProcessName -Path $Path -Tolerance $Tolerance) {
            return @{ Kill = $false; Reason = '禁区(系统核心)' }
        }
    }

    if (Test-HighRiskPath $Path) { return @{ Kill = $true;  Reason = '高风险目录(Temp/AppData)' } }
    if (Test-SystemPath $Path)    { return @{ Kill = $false; Reason = '系统目录(System32/SysWOW64)' } }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($sig -and $sig.Status -eq 'Valid' -and $sig.SignerCertificate -and $sig.SignerCertificate.Subject -match 'Microsoft') {
        return @{ Kill = $false; Reason = 'Microsoft 有效签名' }
    }
    return @{ Kill = $true; Reason = '非可信签名或未签名' }
}

# ---------- 主循环 ----------
Write-GuardianLog '守护启动。'
$loopCount = 0
while ($true) {
    $loopCount++
    $namesToKill = @()
    $pidsToKill  = @()
    $killRecords = @()

    foreach ($name in $Blacklist) {
        if ($ProtectedNames -contains $name.ToLowerInvariant()) { continue }
        $procs = @(Get-Process -Name $name -ErrorAction SilentlyContinue)
        if ($procs.Count -eq 0) { continue }

        $killablePids = @()
        $hasProtected = $false
        foreach ($p in $procs) {
            $path = Get-ProcessPath -Process $p
            $v    = Test-ShouldKill -Path $path -ProcessName $name
            if ($v.Kill) {
                $killablePids += $p.Id
                $killRecords  += [pscustomobject]@{ Name = $name; PID = $p.Id; Path = $path; Reason = $v.Reason }
            } else {
                if ($v.Reason -match '系统目录|Microsoft|免疫耐受|禁区') { $hasProtected = $true }
                Write-GuardianLog ("跳过  {0} (PID={1}) 原因={2} 路径={3}" -f $name, $p.Id, $v.Reason, $path)
            }
        }

        if ($killablePids.Count -eq 0) { continue }
        if ($hasProtected) { $pidsToKill  += $killablePids }
        else               { $namesToKill += $name }
    }

    if ($namesToKill.Count -gt 0) {
        Stop-Process -Name $namesToKill -Force -ErrorAction SilentlyContinue
    }
    if ($pidsToKill.Count -gt 0) {
        Stop-Process -Id @($pidsToKill | Sort-Object -Unique) -Force -ErrorAction SilentlyContinue
    }

    foreach ($r in $killRecords) {
        Write-GuardianLog ("已强杀 名称={0} PID={1} 路径={2} 原因={3}" -f $r.Name, $r.PID, $r.Path, $r.Reason)
    }

    # 被守护的守护者：检查 Watchdog 服务（NSSM），缺失/停止则拉起
    if ($loopCount -gt 0 -and ($loopCount % 10) -eq 0) {
        $svc = Get-Service -Name 'WatchdogSvc' -ErrorAction SilentlyContinue
        if (-not $svc) {
            $nssm = 'C:\Ops\tools\nssm.exe'
            if (Test-Path -LiteralPath $nssm) {
                & $nssm install WatchdogSvc 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\Ops\computer\WatchdogService.ps1' 2>&1 | Out-Null
                & $nssm set WatchdogSvc AppExit Default Restart 2>&1 | Out-Null
                & $nssm set WatchdogSvc AppRestartDelay 60000 2>&1 | Out-Null
                & $nssm set WatchdogSvc Start SERVICE_AUTO_START 2>&1 | Out-Null
                Start-Service -Name 'WatchdogSvc' -ErrorAction SilentlyContinue
                Write-GuardianLog '[自愈] Watchdog 服务缺失，已重建'
            }
        } elseif ($svc.Status -ne 'Running') {
            Start-Service -Name 'WatchdogSvc' -ErrorAction SilentlyContinue
            Write-GuardianLog ('[自愈] Watchdog 服务未运行（' + $svc.Status + '），已尝试启动')
        }
    }
    Start-Sleep -Seconds $ScanIntervalSeconds
}
