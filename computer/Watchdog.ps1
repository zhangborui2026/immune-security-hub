<#
.SYNOPSIS
    看门狗：守护 Guardian / Monitor 进程，意外死亡则自动拉起并记日志。
.DESCRIPTION
    由 Watchdog 计划任务每 5 分钟运行一次。检查指定脚本进程是否存在；
    不存在则通过 schtasks /Run 重新拉起对应任务，并写入 C:\Logs\Watchdog.log。
    本脚本自身无危害：只做"检查 + 拉起"，不杀任何进程。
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