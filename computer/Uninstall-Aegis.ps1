#Requires -Version 5.1
<#
.SYNOPSIS
    卸载 Aegis-Immune：停止并移除计划任务/服务/自启，默认只预览不执行。
.DESCRIPTION
    设计原则（与项目其它脚本一致）：
      · **默认预览**：不加 -Confirm 时只打印将执行的动作，不改任何东西；
      · 先备份：计划任务导出 XML 到 quarantine，回滚命令随日志输出；
      · 不删代码与数据：C:\Ops 与 C:\Logs 默认保留（-RemoveFiles 才删）；
      · 可回滚：移除后可用 Deploy-All.ps1 重新部署。

    动作顺序：
      1. 备份并在确认后注销 Aegis* 计划任务（含 Aegis360Sentinel）
      2. 停止并删除 WatchdogSvc 服务（NSSM）
      3. 结束 4 个守护进程（Guardian / PopupBlocker / Monitor / Watchdog）
      4. 清理本体系写入的 HKCU/HKLM Run 项（仅 Aegis 相关）
      5. 撤销 SRP「拒绝 360 安装」策略（调用 Deny-360Install.ps1 -Revert）
      6. 可选：删除 C:\Ops 与 C:\Logs（-RemoveFiles）

.PARAMETER Confirm
    真正执行（不加时仅预览）。
.PARAMETER RemoveFiles
    同时删除 C:\Ops 与 C:\Logs（不可逆，需与 -Confirm 同用）。
.PARAMETER KeepBackup
    保留 quarantine 备份（默认保留）。
.EXAMPLE
    .\Uninstall-Aegis.ps1                      # 预览
    .\Uninstall-Aegis.ps1 -Confirm             # 执行（保留文件）
    .\Uninstall-Aegis.ps1 -Confirm -RemoveFiles # 彻底删除
#>
[CmdletBinding()]
param(
    [switch]$Confirm,
    [switch]$RemoveFiles,
    [switch]$KeepBackup
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$OpsDir = 'C:\Ops'
$LogDir = 'C:\Logs'
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$backup = Join-Path $OpsDir ("quarantine\uninstall\$stamp")
$logFile = Join-Path $LogDir ('uninstall-aegis_' + $stamp + '.log')

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
function Log([string]$m) {
    Write-Host ('  ' + $m)
    Add-Content -LiteralPath $logFile -Value ('[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $m) -Encoding UTF8
}

$isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host ''
Write-Host '=== Aegis-Immune 卸载 ===' -ForegroundColor Cyan
if (-not $Confirm) { Write-Host '  [预览模式] 不加 -Confirm 不会修改任何东西' -ForegroundColor Yellow }
if (-not $isAdmin) { Write-Host '  ⚠ 未以管理员运行：计划任务/服务操作可能失败' -ForegroundColor Yellow }
Write-Host ('  日志: ' + $logFile)
Write-Host ''

# ---------- 0. 清点 ----------
$tasks = @(Get-ScheduledTask -TaskName 'Aegis*' -ErrorAction SilentlyContinue)
$svc = Get-Service WatchdogSvc -ErrorAction SilentlyContinue
$daemons = @('Guardian.ps1', 'PopupBlocker.ps1', 'Monitor.ps1', 'Watchdog.ps1')
$running = @()
$runningIds = @()
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
    $cmd = [string]$_.CommandLine
    foreach ($d in $daemons) { if ($cmd -match [regex]::Escape($d)) { $running += $d; $runningIds += $_.ProcessId } }
}

Write-Host '  当前状态：' -ForegroundColor Gray
Write-Host ('    计划任务: ' + $tasks.Count + ' 个' + $(if ($tasks.Count) { '（' + (($tasks | ForEach-Object { $_.TaskName }) -join ', ') + '）' } else { '' }))
Write-Host ('    WatchdogSvc 服务: ' + $(if ($svc) { $svc.Status.ToString() } else { '不存在' }))
Write-Host ('    守护进程: ' + $(if ($running.Count) { ($running | Select-Object -Unique) -join ', ' } else { '无' }))
Write-Host ''

if (-not $Confirm) {
    Write-Host '  将执行（预览）：' -ForegroundColor Gray
    Write-Host '    1) 备份并注销 Aegis* 计划任务'
    Write-Host '    2) 停止并删除 WatchdogSvc 服务'
    Write-Host '    3) 结束 Guardian / PopupBlocker / Monitor / Watchdog'
    Write-Host '    4) 清理 Aegis 写入的 Run 自启项'
    Write-Host '    5) 撤销 SRP「拒绝 360 安装」规则'
    Write-Host ('    6) ' + $(if ($RemoveFiles) { '删除 C:\Ops 与 C:\Logs（不可逆）' } else { '保留 C:\Ops 与 C:\Logs（默认）' }))
    Write-Host ''
    Write-Host '  确认执行请加 -Confirm' -ForegroundColor Yellow
    exit 0
}

# ---------- 1. 计划任务 ----------
if ($tasks.Count) {
    New-Item -ItemType Directory -Path $backup -Force | Out-Null
    foreach ($t in $tasks) {
        try {
            $xml = Export-ScheduledTask -TaskName $t.TaskName -ErrorAction Stop
            $f = Join-Path $backup ($t.TaskName + '.xml')
            [System.IO.File]::WriteAllText($f, $xml, (New-Object System.Text.UTF8Encoding($false)))
            Log ('已备份任务: ' + $t.TaskName + ' → ' + $f)
            Unregister-ScheduledTask -TaskName $t.TaskName -Confirm:$false -ErrorAction Stop
            Log ('已注销任务: ' + $t.TaskName)
        } catch { Log ('任务处理失败: ' + $t.TaskName + ' — ' + $_.Exception.Message) }
    }
} else { Log '无 Aegis 计划任务' }

# ---------- 2. 服务 ----------
if ($svc) {
    try {
        if (Get-Command nssm.exe -ErrorAction SilentlyContinue) {
            & nssm.exe stop WatchdogSvc 2>&1 | Out-Null
            & nssm.exe remove WatchdogSvc confirm 2>&1 | Out-Null
        } else {
            & sc.exe stop WatchdogSvc 2>&1 | Out-Null
            & sc.exe delete WatchdogSvc 2>&1 | Out-Null
        }
        Log '已删除服务 WatchdogSvc'
    } catch { Log ('删除服务失败: ' + $_.Exception.Message) }
} else { Log '无 WatchdogSvc 服务' }

# ---------- 3. 守护进程 ----------
foreach ($pidv in ($runningIds | Select-Object -Unique)) {
    try { Stop-Process -Id $pidv -Force -ErrorAction Stop; Log ('已结束进程 PID=' + $pidv) }
    catch { Log ('结束进程失败 PID=' + $pidv + ' — ' + $_.Exception.Message) }
}

# ---------- 4. 自启项 ----------
$runKeys = @(
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)
foreach ($rk in $runKeys) {
    $props = Get-ItemProperty $rk -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -match '^PS') { continue }
        if (($p.Name + ' ' + $p.Value) -match 'Aegis|Ops\\computer') {
            try {
                if (-not (Test-Path $backup)) { New-Item -ItemType Directory -Path $backup -Force | Out-Null }
                & reg.exe export ($rk -replace '^HKLM:', 'HKLM' -replace '^HKCU:', 'HKCU') (Join-Path $backup 'run_backup.reg') /y 2>&1 | Out-Null
                Remove-ItemProperty -Path $rk -Name $p.Name -Force -ErrorAction Stop
                Log ('已移除自启: ' + $p.Name)
            } catch { Log ('移除自启失败: ' + $p.Name) }
        }
    }
}

# ---------- 5. 撤销 SRP ----------
$deny = Join-Path $OpsDir 'computer\Deny-360Install.ps1'
if (Test-Path $deny) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $deny -Revert 2>&1 | ForEach-Object { Log ('SRP: ' + $_) }
} else { Log '未找到 Deny-360Install.ps1，跳过 SRP 撤销' }

# ---------- 6. 可选删除文件 ----------
if ($RemoveFiles) {
    Log '⚠ 正在删除 C:\Ops 与 C:\Logs（不可逆）'
    foreach ($d in $LogDir, $OpsDir) {
        if (Test-Path $d) {
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
            Log ('已删除: ' + $d + ' → ' + $(if (Test-Path $d) { '失败（占用中）' } else { 'OK' }))
        }
    }
} else {
    Log '已保留 C:\Ops 与 C:\Logs（如需删除：-Confirm -RemoveFiles）'
}

Write-Host ''
Write-Host '=== 卸载完成 ===' -ForegroundColor Cyan
Write-Host ('  备份目录: ' + $backup)
Write-Host '  回滚方式:'
Write-Host ('    1) 重新部署：powershell -ExecutionPolicy Bypass -File C:\Ops\computer\Deploy-All.ps1')
Write-Host ('    2) 恢复任务：Register-ScheduledTask -Xml (Get-Content <备份XML> -Raw) -TaskName <名称>')
Write-Host '  日志: ' + $logFile
Write-Host ''
