<#
.SYNOPSIS
    Aegis-Guerrilla —— 游击战响应引擎（终极战术版）。
.DESCRIPTION
    敌进我退，敌驻我扰，敌疲我打，敌退我追。
    —— 十六字诀的赛博演绎

    「战争的伟力之最深厚的根源，存在于民众之中。」
    「战争的目的不是别的，就是'保存自己，消灭敌人'。」
                                       —— 《论持久战》

    面对 APT / 内核级勒索等强大对手，绝不打阵地战：
      Retreat  敌进我退：NtSuspendProcess 挂起（不硬杀）+ netsh 阻断出站，让其变瞎
      Harass   敌驻我扰：Temp/AppData 撒几十个同名损坏文件（认知欺骗），破坏自动更新
      Strike   敌疲我打：独占锁 + SHA256 + 移入 C:\Ops\quarantine\ + 原路径留不可执行占位符
      Pursue   敌退我追：内存 Dump + 哈希入黑名单 + 证据包经 WinSCP 上传云端蜜罐
.PARAMETER Phase
    Retreat | Harass | Strike | Pursue
.PARAMETER Target
    进程名或 PID（Retreat/Strike/Pursue 需要；Harass 可选作诱饵基名）。
.PARAMETER Upload
    Pursue 时自动上传证据包到云端。
.EXAMPLE
    .\Guerrilla-Response.ps1 -Phase Retreat -Target evil.exe
    .\Guerrilla-Response.ps1 -Phase Strike -Target evil.exe
    .\Guerrilla-Response.ps1 -Phase Pursue -Target evil.exe -Upload
#>
[CmdletBinding()]
param(
    [ValidateSet('Retreat', 'Harass', 'Strike', 'Pursue')][string]$Phase = 'Harass',
    [string]$Target,
    [switch]$Upload,
    [string]$OutDir = 'C:\Ops\forensics',
    [string]$QuarantineDir = 'C:\Ops\quarantine',
    [int]$DecoyCount = 40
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
function Resolve-TargetProcess([string]$T) {
    if (-not $T) { return @() }
    if ($T -match '^\d+$') { return @(Get-CimInstance Win32_Process -Filter "ProcessId=$T" -ErrorAction SilentlyContinue) }
    $name = $T -replace '\.exe$', ''
    return @(Get-CimInstance Win32_Process -Filter "Name='$name.exe'" -ErrorAction SilentlyContinue)
}
function Suspend-ProcessById([int]$procId) {
    if (-not ('AegisNtApi' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class AegisNtApi {
    [DllImport("ntdll.dll")]
    public static extern uint NtSuspendProcess(IntPtr hProcess);
    [DllImport("ntdll.dll")]
    public static extern uint NtResumeProcess(IntPtr hProcess);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);
}
'@
    }
    $h = [AegisNtApi]::OpenProcess(0x0800, $false, $procId)
    if ($h -eq [IntPtr]::Zero) { return $false }
    try { return ([AegisNtApi]::NtSuspendProcess($h) -eq 0) } finally { [AegisNtApi]::CloseHandle($h) | Out-Null }
}
function Block-ProcessNetwork([string]$procPath) {
    $name = 'Aegis-Guerrilla-Block-' + [IO.Path]::GetFileNameWithoutExtension($procPath)
    & netsh advfirewall firewall delete rule name="$name" 2>&1 | Out-Null
    & netsh advfirewall firewall add rule name="$name" dir=out "program=$procPath" action=block enable=yes 2>&1 | Out-Null
    & netsh advfirewall firewall add rule name="$name-IN" dir=in "program=$procPath" action=block enable=yes 2>&1 | Out-Null
}
function Deploy-Decoys([string]$baseName, [int]$count) {
    $dirs = @($env:TEMP, (Join-Path $env:LOCALAPPDATA 'Temp'), $env:APPDATA, $env:LOCALAPPDATA) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
    if (-not $baseName) { $baseName = 'aegis_svc' }
    $made = @()
    foreach ($d in $dirs) {
        foreach ($ext in '.exe', '.dll') {
            $p = Join-Path $d ($baseName + $ext)
            if (-not (Test-Path -LiteralPath $p)) { [IO.File]::WriteAllBytes($p, @()); $made += $p }
        }
        $perDir = [math]::Ceiling($count / [math]::Max(1, $dirs.Count))
        for ($i = 0; $i -lt $perDir; $i++) {
            $rand = -join ((48..57)+(97..102) | Get-Random -Count 6 | ForEach-Object { [char]$_ })
            $ext = @('.dll', '.exe')[$i % 2]
            $p = Join-Path $d ($baseName + '_' + $rand + $ext)
            $bytes = New-Object byte[] 64
            (New-Object Random).NextBytes($bytes)
            [IO.File]::WriteAllBytes($p, $bytes)
            $made += $p
        }
    }
    return $made
}
function Quarantine-ProcessById([int]$procId) {
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
    if (-not $proc) { return $null }
    $path = $proc.ExecutablePath
    if (-not $path -or -not (Test-Path -LiteralPath $path)) { return $null }
    $sha = $null
    try {
        $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        try { $sha = (Get-FileHash -InputStream $fs -Algorithm SHA256).Hash } finally { $fs.Close() }
    } catch { $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash }
    if (-not (Test-Path $QuarantineDir)) { New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null }
    $qPath = Join-Path $QuarantineDir (([IO.Path]::GetFileNameWithoutExtension($path)) + '_' + (Get-Date -Format 'yyyyMMddHHmmss') + [IO.Path]::GetExtension($path))
    Move-Item -LiteralPath $path -Destination $qPath -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $path)) { [IO.File]::WriteAllBytes($path, @()) }
    Set-Content -LiteralPath ($path + '.quarantined.txt') -Value ('Quarantined by Aegis-Guerrilla at ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ; sha256=' + $sha) -Encoding UTF8
    return [pscustomobject]@{ OriginalPath = $path; QuarantinePath = $qPath; Sha256 = $sha; Name = $proc.Name }
}
function Dump-Memory([int]$procId, [string]$outFile) {
    if (-not ('AegisDumpApi' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class AegisDumpApi {
    [DllImport("dbghelp.dll", SetLastError = true)]
    public static extern bool MiniDumpWriteDump(IntPtr hProcess, int processId, IntPtr hFile, int dumpType, IntPtr exceptionParam, IntPtr userStreamParam, IntPtr callbackParam);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);
}
'@
    }
    $h = [AegisDumpApi]::OpenProcess(0x1F0FFF, $false, $procId)
    if ($h -eq [IntPtr]::Zero) { return $false }
    $fs = [IO.File]::Create($outFile)
    try { return [AegisDumpApi]::MiniDumpWriteDump($h, $procId, $fs.SafeFileHandle.DangerousGetHandle(), 2, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero) }
    finally { $fs.Close(); [AegisDumpApi]::CloseHandle($h) | Out-Null }
}
function Add-ThreatIntel([string]$name, [string]$sha, [string]$path) {
    $intelFile = 'C:\Ops\computer\threat-intel.json'
    $list = @()
    if (Test-Path $intelFile) { try { $list = @(Get-Content -LiteralPath $intelFile -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { } }
    $list += [pscustomobject]@{ name = $name; sha256 = $sha; path = $path; time = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); source = 'Guerrilla' }
    $list | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $intelFile -Encoding UTF8
}
function Upload-Evidence([string]$localZip) {
    $winscp = 'C:\Ops\server\scripts\WinSCP\WinSCP.com'
    $key = 'C:\Users\Administrator\.local\share\oel-honeypot\keys\id_ed25519_winscp.ppk'
    $hostKey = 'ssh-ed25519 255 rgjEU1Z2Bd4TUbzlb3TwKwFO97PDS1usoyik12qOEcs='
    $host = '10.66.66.1'; $user = 'root'
    if (-not (Test-Path $winscp) -or -not (Test-Path $key)) { return $false }
    $sp = Join-Path $env:TEMP 'guerrilla_winscp.txt'
    $lines = @(
        'option batch off',
        ('open sftp://' + $user + '@' + $host + '/ -hostkey="' + $hostKey + '" -privatekey="' + $key + '" -timeout=30'),
        'mkdir /opt/opencanary/forensics',
        'cd /opt/opencanary/forensics',
        ('put "' + $localZip + '"'),
        'exit'
    )
    [IO.File]::WriteAllLines($sp, $lines, [Text.UTF8Encoding]::new($true))
    & $winscp /ini=nul /script="$sp" 2>&1 | Out-Null
    $code = $LASTEXITCODE
    Remove-Item $sp -Force -ErrorAction SilentlyContinue
    return ($code -eq 0)
}
Write-Host ('=== Aegis-Guerrilla [' + $Phase + '] ===')
Write-GLog '启动'
switch ($Phase) {
    'Retreat' {
        $procs = @(Resolve-TargetProcess $Target)
        if ($procs.Count -eq 0) { Write-Host '未找到目标进程'; break }
        foreach ($p in $procs) {
            $ok = Suspend-ProcessById $p.ProcessId
            if ($p.ExecutablePath) { Block-ProcessNetwork $p.ExecutablePath }
            Write-Host ('  [挂起] ' + $p.Name + ' PID=' + $p.ProcessId + ' ok=' + $ok + ' | [断网]')
            Write-GLog ('挂起 ' + $p.Name + ' PID=' + $p.ProcessId + ' ok=' + $ok)
        }
        $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $dir = Join-Path $OutDir ('snapshot_' + $stamp)
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine | Export-Csv (Join-Path $dir 'processes.csv') -NoTypeInformation -Encoding UTF8
        Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess | Export-Csv (Join-Path $dir 'net-tcp.csv') -NoTypeInformation -Encoding UTF8
        Write-Host ('  快照: ' + $dir)
    }
    'Harass' {
        $base = if ($Target) { [IO.Path]::GetFileNameWithoutExtension($Target) } else { 'aegis_svc' }
        $made = @(Deploy-Decoys $base $DecoyCount)
        Write-Host ('  [认知欺骗] 已生成 ' + $made.Count + ' 个同名/乱码破损文件（基名=' + $base + '）')
        $made | Select-Object -First 5 | ForEach-Object { Write-Host ('    ' + $_) }
        Write-GLog ('生成诱饵 ' + $made.Count + ' 个')
    }
    'Strike' {
        $procs = @(Resolve-TargetProcess $Target)
        if ($procs.Count -eq 0) { Write-Host '未找到目标进程'; break }
        foreach ($p in $procs) {
            $r = Quarantine-ProcessById $p.ProcessId
            if ($r) {
                Write-Host ('  [隔离] ' + $r.Name + ' -> ' + $r.QuarantinePath)
                Write-Host ('    SHA256=' + $r.Sha256)
                Write-GLog ('隔离 ' + $r.Name + ' sha256=' + $r.Sha256)
            } else { Write-Host ('  [跳过] ' + $p.Name) }
        }
    }
    'Pursue' {
        $procs = @(Resolve-TargetProcess $Target)
        if ($procs.Count -eq 0) { Write-Host '未找到目标进程'; break }
        $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $dir = Join-Path $OutDir ('evidence_' + $stamp)
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $dir 'logs') -Force | Out-Null
        foreach ($p in $procs) {
            $dump = Join-Path $dir ('dump_' + $p.ProcessId + '.dmp')
            $ok = Dump-Memory $p.ProcessId $dump
            $sha = $null
            if ($p.ExecutablePath -and (Test-Path -LiteralPath $p.ExecutablePath)) { $sha = (Get-FileHash -LiteralPath $p.ExecutablePath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash }
            Write-Host ('  [Dump] ' + $p.Name + ' -> ' + $(if ($ok) { $dump } else { '失败' }))
            Add-ThreatIntel $p.Name $sha $p.ExecutablePath
            Write-GLog ('Dump ' + $p.Name + ' ok=' + $ok + ' sha256=' + $sha)
        }
        Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine | Export-Csv (Join-Path $dir 'processes.csv') -NoTypeInformation -Encoding UTF8
        Copy-Item 'C:\Logs\*.log' (Join-Path $dir 'logs') -Force -ErrorAction SilentlyContinue
        $zip = Join-Path $OutDir ('evidence_' + $stamp + '.zip')
        Compress-Archive -Path (Join-Path $dir '*') -DestinationPath $zip -Force -ErrorAction SilentlyContinue
        Write-Host ('  证据包: ' + $zip)
        if ($Upload) {
            $up = Upload-Evidence $zip
            Write-Host ('  [WinSCP] 上传: ' + $(if ($up) { '成功' } else { '失败（检查密钥/网络）' }))
            Write-GLog ('上传 ' + $zip + ' ok=' + $up)
        } else { Write-Host '  （未指定 -Upload）' }
    }
}
Write-Host '=== 完成 ==='