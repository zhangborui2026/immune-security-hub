# WatchdogService.ps1 —— 服务级 Watchdog：每 5 分钟执行一次巡检（由 NSSM 包装为 Windows 服务）。
$ErrorActionPreference = 'Continue'
while ($true) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Ops\computer\Watchdog.ps1' 2>&1 | Out-Null
    Start-Sleep -Seconds 300
}