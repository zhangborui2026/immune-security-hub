<#
.SYNOPSIS
    系统健康监控：CPU、内存、C 盘空间，超阈值弹出 Windows 原生通知。
.DESCRIPTION
    - Get-Counter 监控 \Processor(_Total)\% Processor Time 与 \Memory\Available MBytes。
    - 每分钟采样一次；C 盘剩余 < 15GB，或内存占用连续 5 分钟 > 90%，弹原生通知。
    - 通知优先用 BurntToast（若已安装），否则用托盘气泡（原生、无需模块）。
    - 采样与告警写入 C:\Logs\Monitor.log。
#>

# ==================== 可配置项 ====================
$MemThresholdPercent   = 90      # 内存占用阈值（%）
$MemConsecutiveMinutes = 5       # 连续超过阈值的分钟数
$DiskMinFreeGB         = 15      # C 盘剩余空间阈值（GB）
$SampleIntervalSeconds = 60      # 采样间隔（秒）
$LogFile     = 'C:\Logs\Monitor.log'
$LogMaxBytes = 5MB
# ==================================================

function Write-MonitorLog {
    param([string]$Message)
    try {
        if (-not (Test-Path -LiteralPath 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
        if ((Test-Path -LiteralPath $LogFile) -and ((Get-Item -LiteralPath $LogFile).Length -gt $LogMaxBytes)) {
            Remove-Item -LiteralPath "$LogFile.old" -Force -ErrorAction SilentlyContinue
            Move-Item -LiteralPath $LogFile -Destination "$LogFile.old" -Force -ErrorAction SilentlyContinue
        }
        Add-Content -LiteralPath $LogFile -Value ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) -Encoding UTF8
    } catch {
        Add-Content -LiteralPath (Join-Path $env:TEMP 'Monitor.log') -Value ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) -Encoding UTF8
    }
}

function Show-Notification {
    param([string]$Title, [string]$Message)
    if (Get-Command New-BurntToastNotification -ErrorAction SilentlyContinue) {
        try { New-BurntToastNotification -Text $Title, $Message -ErrorAction Stop; return } catch { }
    }
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        Add-Type -AssemblyName System.Drawing -ErrorAction Stop
        $n = New-Object System.Windows.Forms.NotifyIcon
        $n.Icon             = [System.Drawing.SystemIcons]::Warning
        $n.BalloonTipTitle  = $Title
        $n.BalloonTipText   = $Message
        $n.Visible = $true
        $n.ShowBalloonTip(10000)
        Start-Sleep -Seconds 12
        $n.Dispose()
    } catch { }
}

function Get-CpuPercent {
    try { return (Get-Counter '\Processor(_Total)\% Processor Time' -ErrorAction Stop).CounterSamples[0].CookedValue }
    catch { return $null }
}
function Get-MemoryUsagePercent {
    try {
        $totalMB = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).TotalPhysicalMemory / 1MB
        $availMB = (Get-Counter '\Memory\Available MBytes' -ErrorAction Stop).CounterSamples[0].CookedValue
        if ($totalMB -gt 0) { return [math]::Round(($totalMB - $availMB) / $totalMB * 100, 1) }
    } catch { }
    return $null
}
function Get-CFreeGB {
    try { return [math]::Round((Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction Stop).FreeSpace / 1GB, 1) }
    catch { return $null }
}

$highMemStreak = 0
$memAlerted    = $false
$lastDiskAlert = [datetime]::MinValue

Write-MonitorLog '监控启动。'
while ($true) {
    try {
        $cpu    = Get-CpuPercent
        $mem    = Get-MemoryUsagePercent
        $freeGB = Get-CFreeGB

        Write-MonitorLog ("采样 CPU={0}% 内存占用={1}% C盘剩余={2}GB" -f $cpu, $mem, $freeGB)

        $alerts = @()

        if ($null -ne $mem -and $mem -gt $MemThresholdPercent) { $highMemStreak++ }
        else { $highMemStreak = 0; $memAlerted = $false }
        if ($highMemStreak -ge $MemConsecutiveMinutes -and -not $memAlerted) {
            $alerts += ("内存占用已连续 {0} 分钟超过 {1}%（当前 {2}%）" -f $highMemStreak, $MemThresholdPercent, $mem)
            $memAlerted = $true
        }

        if ($null -ne $freeGB -and $freeGB -lt $DiskMinFreeGB) {
            if (((Get-Date) - $lastDiskAlert).TotalMinutes -ge 30) {
                $alerts += ("C 盘剩余空间仅 {0} GB（低于 {1} GB）" -f $freeGB, $DiskMinFreeGB)
                $lastDiskAlert = Get-Date
            }
        }

        if ($alerts.Count -gt 0) {
            Show-Notification -Title '系统健康预警' -Message ($alerts -join "`n")
            Write-MonitorLog ("告警：{0}" -f ($alerts -join '；'))
        }
    }
    catch {
        Write-MonitorLog ("[防崩] 本轮采样异常（已捕获，5 秒后继续）：{0}" -f $_.Exception.Message)
        Start-Sleep -Seconds 5
        continue
    }

    Start-Sleep -Seconds $SampleIntervalSeconds
}
