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