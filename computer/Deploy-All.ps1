<#
.SYNOPSIS
    一键部署「电脑 + 服务器」双沙箱防御体系：
    Guardian（流氓进程查杀）+ PopupBlocker（弹窗拦截）+ Monitor（健康监控）+ Cleaner（定时清理）。
.DESCRIPTION
    全流程：管理员检查 -> 建目录 -> 写 9 个文件 -> 注册 7 个计划任务 -> 修正电源设置 -> 打印任务状态表。
    用法（管理员 PowerShell）：
        powershell -ExecutionPolicy Bypass -File C:\Ops\computer\Deploy-All.ps1
    非管理员运行时会自动请求提权（UAC）后重跑。
    脚本幂等：可重复运行，会覆盖同名文件与同名计划任务。
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$OpsDir = 'C:\Ops\computer'
$ServerDir = 'C:\Ops\server'
$LogDir = 'C:\Logs'

# ==================== 0. 管理员检查（非管理员自动提权重跑） ====================
function Test-IsAdministrator {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal -ArgumentList $identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-IsAdministrator)) {
    Write-Host '未检测到管理员权限，正在请求提权（将弹出 UAC）…' -ForegroundColor Yellow
    $exe = (Get-Process -Id $PID).Path
    Start-Process -FilePath $exe -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $PSCommandPath) -Verb RunAs
    exit 0
}

# ==================== 1. 创建目录 ====================
Write-Host '[1/5] 创建目录 C:\Ops\computer、C:\Ops\server 与 C:\Logs ...' -ForegroundColor Cyan
New-Item -ItemType Directory -Path $OpsDir, $ServerDir, $LogDir -Force | Out-Null
foreach ($sd in 'scripts','server_audit','docs','攻击日报') { New-Item -ItemType Directory -Path (Join-Path $ServerDir $sd) -Force | Out-Null }

# ==================== 2. 写入 6 个文件 ====================
Write-Host '[2/5] 写入 6 个文件（.ps1 用 UTF-8 带 BOM，.vbs 无 BOM）...' -ForegroundColor Cyan
$bom = [System.Text.UTF8Encoding]::new($true)    # 中文注释/关键词不乱码
$asc = [System.Text.UTF8Encoding]::new($false)   # 纯 ASCII

function Write-File([string]$Path, [string]$Content, $Encoding) {
    [System.IO.File]::WriteAllText($Path, $Content, $Encoding)
    Write-Host ('    已写入 {0}  ({1} B)' -f $Path, (Get-Item -LiteralPath $Path).Length)
}

function Resolve-ComponentContent {
    <# 内嵌副本只作"全新机器兜底"：同目录已有同名组件时以文件为准，避免把仓库新版降级成旧内嵌版。 #>
    param([string]$Name, [string]$Embedded)
    $p = Join-Path $PSScriptRoot $Name
    if (Test-Path -LiteralPath $p) {
        try {
            $t = Get-Content -LiteralPath $p -Raw -Encoding UTF8
            if ($t -and $t.Trim().Length -gt 0) { return $t }
        } catch { }
    }
    return $Embedded
}

# ---------- Guardian.ps1 ----------
$Guardian = @'
<#
.SYNOPSIS
    流氓进程静默查杀守护（后台常驻，无黑框）。
.DESCRIPTION
    - 死循环，每 30 秒扫描一次黑名单进程，发现即强制结束。
    - 多个进程互相拉起时，按进程名一次性结束（Stop-Process -Name 多个名 -Force），防止互相守护。
    - 防误杀：终止前交叉验证「可执行文件路径」与「数字签名」。
        · 路径位于 %TEMP% / AppData\Local 等高风险目录 -> 直接强杀；
        · 路径位于 System32 / SysWOW64（系统目录）-> 跳过；
        · 其它目录 -> 校验 Authenticode 签名，仅 Microsoft 有效签名才跳过。
    - 查杀记录写入 C:\Logs\Guardian.log（超过 5MB 滚动覆盖）。
#>

# ==================== 可配置项 ====================
$Blacklist = @(
    'wpscenter',     # WPS 广告推送中心
    'ThunderPush',   # 迅雷推送
    '360tray',       # 360 安全卫士托盘（残留）
    '360se',         # 360 安全浏览器（残留）
    '360chrome'      # 360 极速浏览器（残留）
    # ★ 按需增删：只放确定是“流氓/推送/残留”的进程名，不带 .exe，不区分大小写
)

$ScanIntervalSeconds = 30
$LogFile     = 'C:\Logs\Guardian.log'
$LogMaxBytes = 5MB

# 硬保护名单：无论黑名单如何配置，这些进程名一律不杀（防止误杀系统核心进程）
$ProtectedNames = @(
    'explorer','taskmgr','winlogon','csrss','services','lsass','smss','dwm',
    'conhost','wininit','spoolsv','svchost','cmd','powershell','pwsh'
)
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
    param([string]$Path)
    if (-not $Path) { return @{ Kill = $false; Reason = '无法获取路径' } }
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
while ($true) {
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
            $v    = Test-ShouldKill -Path $path
            if ($v.Kill) {
                $killablePids += $p.Id
                $killRecords  += [pscustomobject]@{ Name = $name; PID = $p.Id; Path = $path; Reason = $v.Reason }
            } else {
                if ($v.Reason -match '系统目录|Microsoft') { $hasProtected = $true }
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

    Start-Sleep -Seconds $ScanIntervalSeconds
}
'@
Write-File (Join-Path $OpsDir 'Guardian.ps1') (Resolve-ComponentContent 'Guardian.ps1' $Guardian) $bom

# ---------- PopupBlocker.ps1（C# 用 @"..."@，避免与 Deploy 脚本的 @'...'@ 嵌套冲突） ----------
$PopupBlocker = @'
<#
.SYNOPSIS
    无感弹窗拦截：枚举所有可见窗口，标题命中广告关键词则隐藏或关闭。
.DESCRIPTION
    - Add-Type 引入 C#，调用 EnumWindows / GetWindowText 枚举可见窗口标题。
    - 命中关键词（广告、热点资讯、今日推荐、会员中心 等）后：
        · Hide  = ShowWindow(SW_HIDE) 隐藏窗口；
        · Close = PostMessage(WM_CLOSE) 关闭窗口。
    - 安全：跳过系统核心窗口（explorer、taskmgr、dwm 等）及无标题窗口；
      仅按“标题关键词”匹配，绝不触碰任务管理器/资源管理器等系统窗口。
    - 拦截记录写入 C:\Logs\PopupBlocker.log（5MB 滚动）。
#>

# ==================== 可配置项 ====================
$Keywords = @(
    '广告', '热点资讯', '今日推荐', '会员中心',
    '热门推荐', '限时特惠', '弹窗'
)
$Action   = 'Hide'     # 'Hide' = 隐藏窗口；'Close' = 发送 WM_CLOSE 关闭窗口
$ScanIntervalSeconds = 5
$LogFile     = 'C:\Logs\PopupBlocker.log'
$LogMaxBytes = 5MB

# 受保护进程名：这些进程的窗口一律不处理（防误伤系统核心窗口）
$ProtectedProcesses = @('explorer','taskmgr','progman','dwm','shell')
# ==================================================

# ---------- 引入 Win32 API（仅首次加载） ----------
if (-not ('Win32Window' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public class WindowInfo {
    public IntPtr Handle;
    public string Title;
    public uint PID;
}

public class Win32Window {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc proc, IntPtr lParam);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern int GetWindowTextLength(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int cmd);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);

    // 一次性枚举所有“可见且有标题”的顶层窗口，返回句柄/标题/进程ID
    public static List<WindowInfo> GetVisibleWindows() {
        var list = new List<WindowInfo>();
        EnumWindows(delegate(IntPtr h, IntPtr l) {
            if (IsWindowVisible(h)) {
                int len = GetWindowTextLength(h);
                if (len > 0) {
                    var sb = new StringBuilder(len + 1);
                    GetWindowText(h, sb, sb.Capacity);
                    uint pid = 0;
                    GetWindowThreadProcessId(h, out pid);
                    list.Add(new WindowInfo { Handle = h, Title = sb.ToString(), PID = pid });
                }
            }
            return true;
        }, IntPtr.Zero);
        return list;
    }
}
"@
}

# ---------- 日志写入（5MB 滚动覆盖） ----------
function Write-PopupLog {
    param([string]$Message)
    $dir = Split-Path -Parent $LogFile
    try {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        if ((Test-Path -LiteralPath $LogFile) -and ((Get-Item -LiteralPath $LogFile).Length -gt $LogMaxBytes)) {
            $old = "$LogFile.old"
            Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
            Move-Item -LiteralPath $LogFile -Destination $old -Force -ErrorAction SilentlyContinue
        }
        Add-Content -LiteralPath $LogFile -Value ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) -Encoding UTF8
    } catch {
        Add-Content -LiteralPath (Join-Path $env:TEMP 'PopupBlocker.log') -Value ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) -Encoding UTF8
    }
}

# ---------- 主循环 ----------
$recentlyHandled = @{}   # 句柄 -> 处理时间，避免对同一顽固窗口重复拦截刷日志
Write-PopupLog '弹窗拦截启动。'

while ($true) {
    $wins = [Win32Window]::GetVisibleWindows()
    foreach ($w in $wins) {
        # 1. 关键词匹配
        $matched = $false
        foreach ($k in $Keywords) { if ($w.Title -like "*$k*") { $matched = $true; break } }
        if (-not $matched) { continue }

        # 2. 取得进程名，跳过受保护进程（防止误伤系统核心窗口）
        $procName = ''
        try { $procName = (Get-Process -Id $w.PID -ErrorAction Stop).ProcessName } catch { $procName = '' }
        if ($ProtectedProcesses -contains $procName.ToLowerInvariant()) {
            Write-PopupLog ("跳过受保护窗口 标题='{0}' 进程={1}" -f $w.Title, $procName)
            continue
        }

        # 3. 去重：同一窗口 60 秒内只处理一次，避免刷日志
        $key = $w.Handle.ToInt64()
        if ($recentlyHandled.ContainsKey($key) -and ((Get-Date) - $recentlyHandled[$key]).TotalSeconds -lt 60) { continue }
        $recentlyHandled[$key] = Get-Date

        # 4. 隐藏或关闭
        if ($Action -eq 'Close') {
            [void][Win32Window]::PostMessage($w.Handle, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)   # WM_CLOSE
        } else {
            [void][Win32Window]::ShowWindow($w.Handle, 0)                                          # SW_HIDE
        }
        Write-PopupLog ("已拦截 动作={0} 标题='{1}' PID={2} 进程={3}" -f $Action, $w.Title, $w.PID, $procName)
    }

    # 定期清理已过期句柄，防止哈希表无限增长
    if ($recentlyHandled.Count -gt 500) {
        $cutoff = (Get-Date).AddSeconds(-120)
        $new = @{}
        foreach ($kv in $recentlyHandled.GetEnumerator()) {
            if ($kv.Value -gt $cutoff) { $new[$kv.Key] = $kv.Value }
        }
        $recentlyHandled = $new
    }

    Start-Sleep -Seconds $ScanIntervalSeconds
}
'@
Write-File (Join-Path $OpsDir 'PopupBlocker.ps1') (Resolve-ComponentContent 'PopupBlocker.ps1' $PopupBlocker) $bom

# ---------- Monitor.ps1 ----------
$Monitor = @'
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
'@
Write-File (Join-Path $OpsDir 'Monitor.ps1') (Resolve-ComponentContent 'Monitor.ps1' $Monitor) $bom

# ---------- Cleaner.ps1 ----------
$Cleaner = @'
<#
.SYNOPSIS
    每周自动清理（模板）：系统/用户临时文件、Windows 更新缓存、回收站。
.DESCRIPTION
    供 schtasks 每周日凌晨 3 点调度。
    注意：以 SYSTEM 运行时 $env:TEMP 指向 C:\Windows\Temp；用户临时目录可自行追加。
#>
$ErrorActionPreference = 'SilentlyContinue'
$log = 'C:\Logs\Cleaner.log'
if (-not (Test-Path 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }

$targets = @(
    'C:\Windows\Temp',
    $env:TEMP,
    'C:\Windows\SoftwareDistribution\Download'
)

foreach ($t in $targets | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) {
    Get-ChildItem -LiteralPath $t -Force -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Add-Content -LiteralPath $log -Value ('[{0}] 已清理 {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $t) -Encoding UTF8
}

Clear-RecycleBin -Force -ErrorAction SilentlyContinue
'@
Write-File (Join-Path $OpsDir 'Cleaner.ps1') (Resolve-ComponentContent 'Cleaner.ps1' $Cleaner) $bom

# ---------- Guardian.vbs ----------
$GuardianVbs = @'
' Guardian.vbs - launch Guardian.ps1 hidden (no console window)
Option Explicit
Dim WshShell, ps1, cmd
Set WshShell = CreateObject("WScript.Shell")
ps1 = "C:\Ops\computer\Guardian.ps1"
cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & ps1 & """"
WshShell.Run cmd, 0, False
'@
Write-File (Join-Path $OpsDir 'Guardian.vbs') $GuardianVbs $asc

# ---------- PopupBlocker.vbs ----------
$PopupBlockerVbs = @'
' PopupBlocker.vbs - launch PopupBlocker.ps1 hidden (no console window)
Option Explicit
Dim WshShell, ps1, cmd
Set WshShell = CreateObject("WScript.Shell")
ps1 = "C:\Ops\computer\PopupBlocker.ps1"
cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & ps1 & """"
WshShell.Run cmd, 0, False
'@
Write-File (Join-Path $OpsDir 'PopupBlocker.vbs') $PopupBlockerVbs $asc

# ---------- Watchdog.ps1 ----------
$Watchdog = @'
<#
.SYNOPSIS
    看门狗：守护 Guardian / Monitor 进程，意外死亡则自动拉起并记日志。
.DESCRIPTION
    由 Watchdog 计划任务每 5 分钟运行一次；只做"检查 + 拉起"，不杀任何进程。
#>
$ErrorActionPreference = 'Continue'
$LogFile = 'C:\Logs\Watchdog.log'

function Write-WLog {
    param([string]$Message)
    try {
        if (-not (Test-Path -LiteralPath 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
        Add-Content -LiteralPath $LogFile -Value ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) -Encoding UTF8
    } catch { }
}

$targets = @(
    [pscustomobject]@{ Name = 'Guardian'; Path = 'C:\Ops\computer\Guardian.ps1'; Task = 'Guardian' },
    [pscustomobject]@{ Name = 'Monitor';  Path = 'C:\Ops\computer\Monitor.ps1';  Task = 'Monitor'  }
)

$restarted = 0
foreach ($t in $targets) {
    $alive = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'powershell.exe' -and $_.CommandLine -and $_.CommandLine -match '-File' -and $_.CommandLine.Contains($t.Path) })
    if ($alive.Count -eq 0) {
        & schtasks.exe /Run /TN $t.Task 2>&1 | Out-Null
        Write-WLog ("[自愈] {0} 进程未运行，已重新拉起（{1}）" -f $t.Name, $t.Task)
        $restarted++
    }
}
if ($restarted -eq 0) { Write-WLog '巡检完成：Guardian / Monitor 均在线。' }
exit 0
'@
# 如果同目录存在仓库权威版 Watchdog.ps1（含自保护巡检），以它为准，
# 避免嵌入版把"任务/服务掉线自愈"能力覆盖回旧版
Write-File (Join-Path $OpsDir 'Watchdog.ps1') (Resolve-ComponentContent 'Watchdog.ps1' $Watchdog) $bom

# ---------- immune-tolerance.json（免疫耐受清单）----------
$ImmuneToleranceJson = @'
{
    "version":  1,
    "updated":  "2026-10-31",
    "description":  "免疫耐受清单（self-tolerance）：系统必须先认得自己人，否则必然过敏/自身免疫。由 Load-Immunity.ps1 读取。",
    "categories":  {
                       "systemBaseline":  {
                                              "label":  "系统基线",
                                              "processNames":  [
                                                                   "explorer",
                                                                   "taskmgr",
                                                                   "winlogon",
                                                                   "csrss",
                                                                   "services",
                                                                   "lsass",
                                                                   "smss",
                                                                   "dwm",
                                                                   "conhost",
                                                                   "wininit",
                                                                   "spoolsv",
                                                                   "svchost",
                                                                   "cmd",
                                                                   "powershell",
                                                                   "pwsh",
                                                                   "SearchIndexer",
                                                                   "SearchProtocolHost",
                                                                   "SearchFilterHost",
                                                                   "robocopy",
                                                                   "xcopy",
                                                                   "msiexec",
                                                                   "VSSVC",
                                                                   "taskhostw",
                                                                   "dllhost",
                                                                   "RuntimeBroker",
                                                                   "ShellExperienceHost",
                                                                   "StartMenuExperienceHost",
                                                                   "ctfmon",
                                                                   "sihost",
                                                                   "fontdrvhost",
                                                                   "System"
                                                               ],
                                              "hardPaths":  [
                                                                "C:\\Windows\\explorer.exe",
                                                                "C:\\Windows\\System32\\svchost.exe",
                                                                "C:\\Windows\\System32\\conhost.exe",
                                                                "C:\\Windows\\System32\\csrss.exe",
                                                                "C:\\Windows\\System32\\smss.exe",
                                                                "C:\\Windows\\System32\\wininit.exe",
                                                                "C:\\Windows\\System32\\SearchIndexer.exe",
                                                                "C:\\Windows\\System32\\SearchProtocolHost.exe",
                                                                "C:\\Windows\\System32\\SearchFilterHost.exe",
                                                                "C:\\Windows\\System32\\robocopy.exe",
                                                                "C:\\Windows\\System32\\xcopy.exe",
                                                                "C:\\Windows\\System32\\msiexec.exe",
                                                                "C:\\Windows\\System32\\VSSVC.exe",
                                                                "C:\\Windows\\System32\\taskhostw.exe"
                                                            ],
                                              "pathPrefixes":  [

                                                               ],
                                              "cmdlinePatterns":  [

                                                                  ]
                                          },
                       "edrSelf":  {
                                       "label":  "EDR 自身",
                                       "processNames":  [
                                                            "powershell",
                                                            "pwsh",
                                                            "wscript",
                                                            "cscript"
                                                        ],
                                       "hardPaths":  [

                                                     ],
                                       "pathPrefixes":  [

                                                        ],
                                       "cmdlinePatterns":  [
                                                               "*Guardian.ps1*",
                                                               "*Monitor.ps1*",
                                                               "*PopupBlocker.ps1*",
                                                               "*Cleaner.ps1*",
                                                               "*Watchdog.ps1*",
                                                               "*immunity-guard.ps1*",
                                                               "*net-radar.ps1*",
                                                               "*Deploy-All.ps1*"
                                                           ]
                                   },
                       "dshHost":  {
                                       "label":  "DSH 宿主环境",
                                       "processNames":  [

                                                        ],
                                       "hardPaths":  [

                                                     ],
                                       "pathPrefixes":  [
                                                            "C:\\Users\\Administrator\\.workbuddy\\",
                                                            "C:\\Users\\Administrator\\.dsh\\"
                                                        ],
                                       "cmdlinePatterns":  [
                                                               "*app.asar*",
                                                               "*workbuddy*",
                                                               "*DeepSeek Harness*",
                                                               "*node.exe*"
                                                           ]
                                   },
                       "networkComponents":  {
                                                 "label":  "网络组件",
                                                 "processNames":  [

                                                                  ],
                                                 "hardPaths":  [
                                                                   "C:\\Program Files\\WireGuard\\wireguard.exe"
                                                               ],
                                                 "pathPrefixes":  [
                                                                      "C:\\Ops\\server\\scripts\\WinSCP\\",
                                                                      "C:\\Ops\\server\\server_audit\\"
                                                                  ],
                                                 "cmdlinePatterns":  [
                                                                         "*WinSCP*",
                                                                         "*wireguard*"
                                                                     ]
                                             },
                       "devTools":  {
                                        "label":  "开发工具",
                                        "processNames":  [
                                                             "Code",
                                                             "devenv",
                                                             "pycharm64",
                                                             "idea64",
                                                             "webstorm64",
                                                             "rider64",
                                                             "goland64"
                                                         ],
                                        "hardPaths":  [

                                                      ],
                                        "pathPrefixes":  [

                                                         ],
                                        "cmdlinePatterns":  [
                                                                "*Code.exe*",
                                                                "*VSCode*",
                                                                "*PyCharm*",
                                                                "*IntelliJ*"
                                                            ]
                                    },
                       "inputMethodBrowser":  {
                                                  "label":  "输入法/浏览器",
                                                  "processNames":  [
                                                                       "SogouCloud",
                                                                       "SGTool",
                                                                       "sogoucloud",
                                                                       "chrome",
                                                                       "msedge",
                                                                       "firefox"
                                                                   ],
                                                  "hardPaths":  [

                                                                ],
                                                  "pathPrefixes":  [

                                                                   ],
                                                  "cmdlinePatterns":  [
                                                                          "*sogoupinyin*",
                                                                          "*chrome.exe*",
                                                                          "*msedge.exe*",
                                                                          "*firefox.exe*"
                                                                      ]
                                              }
                   },
    "forbiddenTargets":  [
                             "System",
                             "Idle",
                             "smss",
                             "csrss",
                             "wininit",
                             "winlogon",
                             "lsass",
                             "services"
                         ]
}
'@
Write-File (Join-Path $OpsDir 'immune-tolerance.json') $ImmuneToleranceJson $asc

# ---------- Load-Immunity.ps1（免疫耐受读取模块）----------
$LoadImmunity = @'
<#
.SYNOPSIS
    免疫耐受公共读取模块（Load-Immunity）。
.DESCRIPTION
    读取 immune-tolerance.json，提供：
      Get-ImmunityTolerance    —— 加载并扁平化白名单
      Test-ImmuneTolerance     —— 判断某进程是否属于"自己人"（白名单）
      Test-ForbiddenTarget     —— 判断某进程是否为"绝对禁区"（永不可杀）
    各脚本只需 dot-source 本文件，不再各自硬编码白名单。
.EXAMPLE
    . C:\Ops\computer\Load-Immunity.ps1
    $tol = Get-ImmunityTolerance
    if (Test-ImmuneTolerance -ProcessName 'explorer' -Tolerance $tol) { '自己人' }
#>

$script:ImmuneTolerancePath = Join-Path $PSScriptRoot 'immune-tolerance.json'

function Get-ImmunityTolerance {
    param([string]$Path = $script:ImmuneTolerancePath)
    $empty = [ordered]@{ Version = 0; HardPaths = @(); PathPrefixes = @(); CmdlinePatterns = @(); ProcessNames = @(); ForbiddenTargets = @(); Source = 'default(empty)' }
    if (-not (Test-Path -LiteralPath $Path)) { return [pscustomobject]$empty }
    try { $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return [pscustomobject]$empty }

    $hard = @(); $prefix = @(); $cmd = @(); $names = @()
    if ($json.categories) {
        foreach ($cat in $json.categories.PSObject.Properties) {
            $c = $cat.Value
            if ($c.hardPaths)       { $hard   += @($c.hardPaths) }
            if ($c.pathPrefixes)    { $prefix += @($c.pathPrefixes) }
            if ($c.cmdlinePatterns) { $cmd    += @($c.cmdlinePatterns) }
            if ($c.processNames)    { $names  += @($c.processNames) }
        }
    }
    $empty.Version = $json.version
    $empty.HardPaths = @($hard | Sort-Object -Unique)
    $empty.PathPrefixes = @($prefix | Sort-Object -Unique)
    $empty.CmdlinePatterns = @($cmd | Sort-Object -Unique)
    $empty.ProcessNames = @($names | Sort-Object -Unique)
    if ($json.forbiddenTargets) { $empty.ForbiddenTargets = @($json.forbiddenTargets) }
    $empty.Source = $Path
    return [pscustomobject]$empty
}

function Test-ImmuneTolerance {
    param([string]$ProcessName, [string]$Path, [string]$CommandLine, $Tolerance)
    if (-not $Tolerance) { $Tolerance = Get-ImmunityTolerance }
    $name = if ($ProcessName) { $ProcessName.ToLowerInvariant() } else { '' }
    if ($name) {
        foreach ($n in $Tolerance.ProcessNames) { if ($n -and ($n.ToLowerInvariant() -eq $name)) { return $true } }
    }
    if ($Path) {
        foreach ($h in $Tolerance.HardPaths) { if ($h -and ($Path -ieq $h)) { return $true } }
        foreach ($pre in $Tolerance.PathPrefixes) { if ($pre -and $Path.StartsWith($pre, [System.StringComparison]::OrdinalIgnoreCase)) { return $true } }
    }
    if ($CommandLine) {
        foreach ($pat in $Tolerance.CmdlinePatterns) { if ($pat -and ($CommandLine -like $pat)) { return $true } }
    }
    return $false
}

function Test-ForbiddenTarget {
    param([string]$ProcessName, [string]$Path, $Tolerance)
    if (-not $Tolerance) { $Tolerance = Get-ImmunityTolerance }
    $name = if ($ProcessName) { $ProcessName.ToLowerInvariant() } else { '' }
    foreach ($f in $Tolerance.ForbiddenTargets) { if ($f -and ($f.ToLowerInvariant() -eq $name)) { return $true } }
    if ($Path -and ($Path -match '\\System32\\(lsass|csrss|winlogon|wininit|services)\.exe$')) { return $true }
    return $false
}
'@
Write-File (Join-Path $OpsDir 'Load-Immunity.ps1') (Resolve-ComponentContent 'Load-Immunity.ps1' $LoadImmunity) $bom
# ---------- 确保 NSSM 服务包装器就绪（服务级 Watchdog 依赖）----------
$toolsDir = 'C:\Ops\tools'
$nssmExe = Join-Path $toolsDir 'nssm.exe'
if (-not (Test-Path -LiteralPath $nssmExe)) {
    New-Item -ItemType Directory -Path $toolsDir -Force | Out-Null
    $nssmUrl = 'https://nssm.cc/release/nssm-2.24.zip'
    $zip = Join-Path $toolsDir 'nssm.zip'
    Write-Host '  [依赖] 正在下载 NSSM（服务级 Watchdog 需要）...'
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $nssmUrl -OutFile $zip -UseBasicParsing -TimeoutSec 90 -ErrorAction Stop
        Expand-Archive -Path $zip -DestinationPath $toolsDir -Force
        $exe = Get-ChildItem $toolsDir -Recurse -Filter 'nssm.exe' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match 'win64' } | Select-Object -First 1
        if ($exe) { Copy-Item $exe.FullName $nssmExe -Force; Write-Host '  [依赖] NSSM 就绪' }
        else { Write-Host '  [警告] NSSM 解压后未找到 win64 版本' -ForegroundColor Yellow }
        Remove-Item $zip -Force -ErrorAction SilentlyContinue
    } catch {
        Write-Host ('  [警告] NSSM 下载失败（服务级 Watchdog 不可用）: ' + $_.Exception.Message) -ForegroundColor Yellow
    }
} else {
    Write-Host '  [依赖] NSSM 已存在'
}

# ---------- 注册 WatchdogSvc 服务（服务级自愈；NSSM 优先，sc.exe 回退）----------
$wdSvcScript = Join-Path $OpsDir 'WatchdogService.ps1'
if (Test-Path -LiteralPath $wdSvcScript) {
    if (Get-Service WatchdogSvc -ErrorAction SilentlyContinue) {
        Write-Host '  [服务] WatchdogSvc 已存在'
    } else {
        $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $registered = $false
        if (Test-Path -LiteralPath $nssmExe) {
            & $nssmExe install WatchdogSvc $psExe 2>&1 | Out-Null
            & $nssmExe set WatchdogSvc AppParameters ('-NoProfile -ExecutionPolicy Bypass -File "' + $wdSvcScript + '"') 2>&1 | Out-Null
            & $nssmExe set WatchdogSvc Start SERVICE_AUTO_START 2>&1 | Out-Null
            & $nssmExe set WatchdogSvc AppStdout 'C:\Logs\WatchdogSvc.out.log' 2>&1 | Out-Null
            & $nssmExe set WatchdogSvc AppStderr 'C:\Logs\WatchdogSvc.err.log' 2>&1 | Out-Null
            $registered = [bool](Get-Service WatchdogSvc -ErrorAction SilentlyContinue)
            if ($registered) { Write-Host '  [服务] WatchdogSvc 已通过 NSSM 注册' }
        }
        if (-not $registered) {
            $binPath = '"{0}" -NoProfile -ExecutionPolicy Bypass -File "{1}"' -f $psExe, $wdSvcScript
            $scArgs = @('create', 'WatchdogSvc', ('binPath= ' + $binPath), 'start= auto', 'DisplayName= Aegis Watchdog Service')
            & sc.exe @scArgs 2>&1 | Out-Null
            $registered = [bool](Get-Service WatchdogSvc -ErrorAction SilentlyContinue)
            if ($registered) { Write-Host '  [服务] WatchdogSvc 已通过 sc.exe 注册（NSSM 回退）' }
        }
        if ($registered) {
            & sc.exe description WatchdogSvc 'Aegis-Immune 服务级自愈：守护 Guardian/Monitor 进程' 2>&1 | Out-Null
            Start-Service WatchdogSvc -ErrorAction SilentlyContinue
            Write-Host '  [服务] WatchdogSvc 已启动'
        } else {
            Write-Host '  [警告] WatchdogSvc 注册失败（进程级 Watchdog 计划任务仍提供等效自愈）' -ForegroundColor Yellow
        }
    }
} else {
    Write-Host '  [服务] 未找到 WatchdogService.ps1，跳过服务注册' -ForegroundColor Yellow
}

# ---------- 维护 Defender 排除项（AMSI 会误判规则脚本为攻击载荷）----------
$excl = Join-Path $OpsDir 'Maintain-DefenderExclusion.ps1'
if (Test-Path -LiteralPath $excl) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $excl -Apply -ExcludePath 'C:\Ops' 2>&1 |
        Select-Object -Last 5 | ForEach-Object { Write-Host ('    ' + $_) }
} else {
    Write-Host '  [警告] 未找到 Maintain-DefenderExclusion.ps1，AMSI 可能拦截检测脚本' -ForegroundColor Yellow
}

# ==================== 3. 注册 7 个计划任务 ====================
Write-Host '[3/5] 注册 7 个计划任务...' -ForegroundColor Cyan
schtasks /Create /TN "Guardian" /TR "wscript.exe C:\Ops\computer\Guardian.vbs" /SC ONSTART /RU SYSTEM /RL HIGHEST /F | Out-Null
schtasks /Create /TN "PopupBlocker" /TR "wscript.exe C:\Ops\computer\PopupBlocker.vbs" /SC ONLOGON /IT /RL HIGHEST /F | Out-Null
schtasks /Create /TN "Cleaner" /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Ops\computer\Cleaner.ps1" /SC WEEKLY /D SUN /ST 03:00 /RU SYSTEM /RL HIGHEST /F | Out-Null
schtasks /Create /TN "Monitor" /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\Ops\computer\Monitor.ps1" /SC ONLOGON /IT /RL HIGHEST /F | Out-Null
schtasks /Create /TN "Watchdog" /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Ops\computer\Watchdog.ps1" /SC MINUTE /MO 5 /RU SYSTEM /RL HIGHEST /F | Out-Null
$syncBat  = Join-Path $ServerDir 'scripts\sync_daily.bat'
$auditPs1 = Join-Path $ServerDir 'server_audit\pull_server_scripts.ps1'
if ((Test-Path -LiteralPath $syncBat) -and (Test-Path -LiteralPath $auditPs1)) {
    schtasks /Create /TN "HoneypotSync"  /TR "$syncBat" /SC DAILY /ST 03:00 /RU SYSTEM /RL HIGHEST /F | Out-Null
    schtasks /Create /TN "HoneypotAudit" /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $auditPs1" /SC WEEKLY /D SAT /ST 04:00 /RU SYSTEM /RL HIGHEST /F | Out-Null
    $script:serverTasksReady = $true
} else {
    $script:serverTasksReady = $false
    Write-Host '[!] 未找到 C:\Ops\server 下的蜜罐脚本，跳过 HoneypotSync/HoneypotAudit（恢复 server\ 后重跑本脚本即可）' -ForegroundColor Yellow
}

# ==================== 4. 修正电源设置（电池模式可运行） ====================
Write-Host '[4/5] 修正电源设置（电池模式下允许启动、不停止）...' -ForegroundColor Cyan
$batteryTasks = @('Guardian','PopupBlocker','Cleaner','Monitor','Watchdog')
if ($script:serverTasksReady) { $batteryTasks += 'HoneypotSync','HoneypotAudit' }
foreach ($t in $batteryTasks) {
    $xmlPath = Join-Path $OpsDir ("_" + $t + ".xml")
    $xml = (& schtasks /Query /TN $t /XML) -join "`r`n"
    $xml = $xml -replace '<DisallowStartIfOnBatteries>(true|false)</DisallowStartIfOnBatteries>', '<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>'
    $xml = $xml -replace '<StopIfGoingOnBatteries>(true|false)</StopIfGoingOnBatteries>', '<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>'
    [System.IO.File]::WriteAllText($xmlPath, $xml, [System.Text.UTF8Encoding]::new($false))
    schtasks /Create /TN $t /XML $xmlPath /F | Out-Null
}
Remove-Item -Path (Join-Path $OpsDir '_*.xml') -Force -ErrorAction SilentlyContinue

# ==================== 5. 打印最终任务状态表 ====================
function Get-TaskField([string]$QueryText, [string]$Label) {
    $line = ($QueryText -split "`n" | Where-Object { $_ -match ('^' + [regex]::Escape($Label)) }) -join ''
    return ($line -replace '^[^:]+:\s*', '').Trim()
}

Write-Host ''
Write-Host '[5/5] 最终任务状态：' -ForegroundColor Cyan
Write-Host ''
Write-Host ('{0,-14} {1,-26} {2,-16} {3,-8} {4}' -f '任务', '调度类型', '运行身份', '状态', '电源(电池)')
Write-Host ('{0,-14} {1,-26} {2,-16} {3,-8} {4}' -f '--------', '--------', '--------', '--------', '--------')
$batteryTasks = @('Guardian','PopupBlocker','Cleaner','Monitor','Watchdog')
if ($script:serverTasksReady) { $batteryTasks += 'HoneypotSync','HoneypotAudit' }
foreach ($t in $batteryTasks) {
    $q  = (& schtasks /Query /TN $t /V /FO LIST) -join "`n"
    $sch = Get-TaskField $q 'Schedule Type'
    $ru  = Get-TaskField $q 'Run As User'
    $st  = Get-TaskField $q 'Status'
    $pm  = Get-TaskField $q 'Power Management'
    $battery = if ($pm -match 'Batteries') { '受电池限制' } else { '电池可运行' }
    Write-Host ('{0,-14} {1,-26} {2,-16} {3,-8} {4}' -f $t, $sch, $ru, $st, $battery)
}
Write-Host ''
Write-Host '部署完成。日志目录：C:\Logs' -ForegroundColor Green
