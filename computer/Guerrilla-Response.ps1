<#
.SYNOPSIS
    Aegis-Guerrilla —— 游击战响应引擎（敌进我退 / 敌驻我扰 / 敌疲我打 / 敌退我追）。
.DESCRIPTION
    针对强大对手的不对称作战：不硬刚、不恋战、保存自己、消耗对手。
.PARAMETER Phase
    Retreat  敌进我退：快照现场，不硬刚，保存证据。
    Harass   敌驻我扰：扫描持久化位置（任务/Run/启动/服务），揪出可疑项。
    Strike   敌疲我打：击杀指定进程 + 阻断其外联 IP。
    Pursue   敌退我追：打包取证，形成攻击链证据。
.EXAMPLE
    .\Guerrilla-Response.ps1 -Phase Retreat
    .\Guerrilla-Response.ps1 -Phase Harass
    .\Guerrilla-Response.ps1 -Phase Strike -Target evil.exe
    .\Guerrilla-Response.ps1 -Phase Pursue
#>
param(
    [ValidateSet('Retreat', 'Harass', 'Strike', 'Pursue')][string]$Phase = 'Harass',
    [string]$Target,
    [string]$OutDir = 'C:\Ops\forensics'
)
$ErrorActionPreference = 'Continue'
$LogFile = 'C:\Logs\Aegis-Guerrilla.log'
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
function Write-GLog([string]$m) {
    try {
        if (-not (Test-Path 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
        Add-Content -LiteralPath $LogFile -Value ('[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Phase, $m) -Encoding UTF8
    } catch { }
}

switch ($Phase) {
    'Retreat' {
        # === 敌进我退：快照现场，不硬刚 ===
        $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $dir = Join-Path $OutDir ('snapshot_' + $stamp)
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine | Export-Csv (Join-Path $dir 'processes.csv') -NoTypeInformation -Encoding UTF8
        Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess | Export-Csv (Join-Path $dir 'net-tcp.csv') -NoTypeInformation -Encoding UTF8
        Get-ChildItem 'C:\Users\Administrator' -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddHours(-1) } | Select-Object FullName, Length, LastWriteTime | Export-Csv (Join-Path $dir 'recent-files.csv') -NoTypeInformation -Encoding UTF8
        Write-Host ('[敌进我退] 现场已快照: ' + $dir)
        Write-GLog ('现场快照: ' + $dir)
    }
    'Harass' {
        # === 敌驻我扰：扫描持久化位置 ===
        $trusted = @('Guardian','PopupBlocker','Monitor','Cleaner','WatchdogSvc','RotateCanaries','MonthlyDeepClean','HoneypotSync','HoneypotAudit')
        $suspects = @()
        foreach ($t in (Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            if ($t.TaskPath -match '^\\Microsoft') { continue }
            if ($trusted -contains $t.TaskName) { continue }
            $act = (($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ';')
            if ($act -match 'C:\\Ops\\') { continue }
            if ($act -match '\\Temp\\|\\AppData\\.*\\Temp|-EncodedCommand|wscript.*\.vbs') { $suspects += ('[任务] ' + $t.TaskPath + $t.TaskName + ' -> ' + $act) }
        }
        foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
            $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
            if ($p) { $p.PSObject.Properties | Where-Object { $_.Value -match '\\Temp\\|\\AppData\\Local\\Temp|-EncodedCommand' } | ForEach-Object { $suspects += ('[Run] ' + $k + ' :: ' + $_.Name + ' = ' + $_.Value) } }
        }
        foreach ($sf in "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup') {
            Get-ChildItem $sf -ErrorAction SilentlyContinue | ForEach-Object { $suspects += ('[启动] ' + $_.FullName) }
        }
        if ($suspects.Count) {
            Write-Host ('[敌驻我扰] 发现 ' + $suspects.Count + ' 个可疑持久化项：') -ForegroundColor Yellow
            $suspects | ForEach-Object { Write-Host ('  ' + $_) -ForegroundColor Yellow }
        } else { Write-Host '[敌驻我扰] 未发现可疑持久化项' }
        Write-GLog ('可疑持久化项: ' + $suspects.Count)
    }
    'Strike' {
        # === 敌疲我打：击杀目标 + 阻断 IP ===
        if (-not $Target) { Write-Host 'Strike 需要 -Target <进程名|IP>'; exit 2 }
        if ($Target -match '^(\d{1,3}\.){3}\d{1,3}$') {
            New-NetFirewallRule -DisplayName ('Aegis-Block-' + $Target) -Direction Outbound -RemoteAddress $Target -Action Block -ErrorAction SilentlyContinue | Out-Null
            Write-Host ('[敌疲我打] 已阻断外联 IP: ' + $Target)
            Write-GLog ('阻断 IP: ' + $Target)
        } else {
            $procs = @(Get-Process -Name ($Target -replace '\.exe$', '') -ErrorAction SilentlyContinue)
            foreach ($p in $procs) { & taskkill.exe /F /PID $p.Id 2>&1 | Out-Null }
            Write-Host ('[敌疲我打] 已击杀 ' + $Target + '（' + $procs.Count + ' 个进程）')
            Write-GLog ('击杀: ' + $Target)
        }
    }
    'Pursue' {
        # === 敌退我追：打包取证 ===
        $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $zip = Join-Path $OutDir ('evidence_' + $stamp + '.zip')
        $tmp = Join-Path $OutDir ('evidence_' + $stamp)
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $tmp 'logs') -Force | Out-Null
        Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine | Export-Csv (Join-Path $tmp 'processes.csv') -NoTypeInformation -Encoding UTF8
        Copy-Item 'C:\Logs\*.log' (Join-Path $tmp 'logs') -Force -ErrorAction SilentlyContinue
        Compress-Archive -Path (Join-Path $tmp '*') -DestinationPath $zip -Force -ErrorAction SilentlyContinue
        Write-Host ('[敌退我追] 取证包: ' + $zip)
        Write-GLog ('取证包: ' + $zip)
    }
}