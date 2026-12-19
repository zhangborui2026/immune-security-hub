#Requires -Version 5.1
<#
.SYNOPSIS
    Generate safe, real Sysmon telemetry for rule evaluation.

.DESCRIPTION
    This runs harmless red-team-equivalent technique simulations on the local
    workstation (no malware, no destructive techniques). Every simulation uses
    a unique marker so the capture script can label only the relevant events.
    Artifacts created in HKCU Run, Task Scheduler and %TEMP% are removed in
    finally blocks.

    Deliberately NOT simulated here (destructive / credential-theft risk):
    R8 (disable protection), R9 (clear logs), R10 (delete shadow copies),
    R12 (credential dumping), R18 (lsass access). Those need a dedicated
    isolated VM and appropriate authorization.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools\Invoke-SafeDatasetScenarios.ps1 `
        -DatasetDir G:\05_Development\datasets\aegis-lab-20261219
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$DatasetDir,
    [string]$Python = 'G:\05_Development\Miniconda3\python.exe'
)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$capture = Join-Path $root 'tools\capture_sysmon_dataset.py'
$state = Join-Path $DatasetDir 'scenario.state.json'
New-Item -ItemType Directory -Path $DatasetDir -Force | Out-Null
$env:PYTHONUTF8 = '1'
$manifest = @()

function Get-Marker([string]$name) {
    return ('AEGIS-DS-' + $name + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 10)))
}

function Invoke-Scenario {
    param(
        [string]$Name,
        [string]$Marker,
        [string]$Technique,
        [string]$ExpectedRule,
        [int[]]$EventId = @(),
        [string[]]$Field = @(),
        [scriptblock]$Action
    )
    $out = Join-Path $DatasetDir ($Name + '.jsonl')
    Write-Host ('[scenario] ' + $Name + ' marker=' + $Marker) -ForegroundColor Cyan
    & $Python $capture start --state $state | Out-Host
    Start-Sleep -Milliseconds 700
    try {
        & $Action
    } catch {
        Write-Warning ('scenario action failed: ' + $_.Exception.Message)
    }
    Start-Sleep -Seconds 4
    $args = @($capture, 'stop', '--state', $state, '--out', $out,
        '--label', 'malicious', '--scenario', $Name,
        '--marker', $Marker, '--expected-rule', $ExpectedRule)
    if ($Technique) { $args += @('--technique', $Technique) }
    foreach ($id in $EventId) { $args += @('--event-id', [string]$id) }
    foreach ($spec in $Field) { $args += @('--field', $spec) }
    & $Python @args | Out-Host
    $count = 0
    if (Test-Path -LiteralPath $out) {
        $count = @(Get-Content -LiteralPath $out -ErrorAction SilentlyContinue).Count
    }
    $script:manifest += [pscustomobject]@{
        scenario = $Name; marker = $Marker; technique = $Technique
        expected_rule = $ExpectedRule; records = $count
    }
}

# --- R1: Office-like parent spawns PowerShell --------------------------------
$m = Get-Marker 'R1'; $dir = Join-Path $env:TEMP $m; New-Item -ItemType Directory -Path $dir -Force | Out-Null
Invoke-Scenario -Name 'ttp-r1-office-spawn-powershell' -Marker $m -Technique 'T1059.001 / T1566' -ExpectedRule 'R1' -EventId 1 -Field @('ParentImage=WINWORD.EXE','Image=powershell.exe') -Action {
    $fake = Join-Path $dir 'WINWORD.EXE'
    Copy-Item 'C:\Windows\System32\cmd.exe' $fake -Force
    Start-Process -FilePath $fake -ArgumentList @('/c', ('powershell.exe -NoProfile -Command "Write-Output ''{0}''"' -f $m)) -Wait -WindowStyle Hidden
}
Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue

# --- R2: PowerShell -EncodedCommand (control) -------------------------------
$m = Get-Marker 'R2'; $plain = "Write-Output '$m'"; $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plain))
Invoke-Scenario -Name 'ttp-r2-powershell-encoded' -Marker $m -Technique 'T1059.001 / T1027' -ExpectedRule 'R2' -EventId 1 -Field @('CommandLine=-EncodedCommand','Image=powershell.exe') -Action {
    Start-Process 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -ArgumentList @('-NoProfile','-EncodedCommand',$b64) -Wait -WindowStyle Hidden
}

# --- R2 variant: -e alias (known bypass) ------------------------------------
$m = Get-Marker 'R2E'; $plain = "Write-Output '$m'"; $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plain))
Invoke-Scenario -Name 'ttp-r2e-powershell-alias' -Marker $m -Technique 'T1059.001 / T1027' -ExpectedRule 'R2' -EventId 1 -Field 'Image=powershell.exe' -Action {
    Start-Process 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -ArgumentList @('-NoProfile','-e',$b64) -Wait -WindowStyle Hidden
}

# --- R3: curl download attempt (control) ------------------------------------
$m = Get-Marker 'R3'; $file = Join-Path $env:TEMP ($m + '.txt')
Invoke-Scenario -Name 'ttp-r3-curl-download' -Marker $m -Technique 'T1105 / T1071' -ExpectedRule 'R3' -EventId 1 -Field 'Image=curl.exe' -Action {
    Start-Process 'C:\Windows\System32\curl.exe' -ArgumentList @('-s','-o',$file,'http://127.0.0.1:1/') -Wait -WindowStyle Hidden -ErrorAction SilentlyContinue
}
Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue

# --- R3 variant: Invoke-RestMethod (known bypass) ---------------------------
$m = Get-Marker 'R3V'; $file = Join-Path $env:TEMP ($m + '.txt')
$cmd = "Invoke-RestMethod http://127.0.0.1:1/x -OutFile '$file' -ErrorAction SilentlyContinue; Write-Output '$m'"
Invoke-Scenario -Name 'ttp-r3v-invoke-restmethod' -Marker $m -Technique 'T1105 / T1071' -ExpectedRule 'R3' -EventId 1 -Field 'CommandLine=Invoke-RestMethod' -Action {
    Start-Process 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -ArgumentList @('-NoProfile','-Command',$cmd) -Wait -WindowStyle Hidden
}
Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue

# --- R4: scheduled task (control) -------------------------------------------
$m = Get-Marker 'R4'
Invoke-Scenario -Name 'ttp-r4-schtasks-create' -Marker $m -Technique 'T1053.005' -ExpectedRule 'R4' -EventId 1 -Field 'CommandLine=/Create' -Action {
    try {
        Start-Process 'C:\Windows\System32\schtasks.exe' -ArgumentList @('/Create','/TN',$m,'/TR',('cmd.exe /c echo ' + $m),'/SC','ONCE','/ST','23:59','/F') -Wait -WindowStyle Hidden
    } finally {
        Start-Process 'C:\Windows\System32\schtasks.exe' -ArgumentList @('/Delete','/TN',$m,'/F') -Wait -WindowStyle Hidden -ErrorAction SilentlyContinue
    }
}

# --- R4 variant: reg.exe Run key (also a real R16 input) --------------------
$m = Get-Marker 'R4R'
Invoke-Scenario -Name 'ttp-r4r-reg-exe-runkey' -Marker $m -Technique 'T1547.001' -ExpectedRule 'R4' -EventId 1 -Field @('Image=reg.exe','CommandLine= add ') -Action {
    try {
        Start-Process 'C:\Windows\System32\reg.exe' -ArgumentList @('add','HKCU\Software\Microsoft\Windows\CurrentVersion\Run','/v',$m,'/t','REG_SZ','/d',('cmd.exe /c echo ' + $m),'/f') -Wait -WindowStyle Hidden
    } finally {
        Start-Process 'C:\Windows\System32\reg.exe' -ArgumentList @('delete','HKCU\Software\Microsoft\Windows\CurrentVersion\Run','/v',$m,'/f') -Wait -WindowStyle Hidden -ErrorAction SilentlyContinue
    }
}

# --- R5: executable written to Temp -----------------------------------------
$m = Get-Marker 'R5'; $file = Join-Path $env:TEMP ($m + '.exe')
Invoke-Scenario -Name 'ttp-r5-executable-in-temp' -Marker $m -Technique 'T1547.001 / T1055' -ExpectedRule 'R5' -EventId 11 -Action {
    Copy-Item 'C:\Windows\System32\notepad.exe' $file -Force
}
Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue

# --- R6: non-standard network connection ------------------------------------
$m = Get-Marker 'R6'; $exe = Join-Path $env:TEMP ($m + '.exe'); $scriptFile = Join-Path $env:TEMP ($m + '.ps1')
$netScript = @'
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 4444)
$listener.Start()
try {
    $client = [System.Net.Sockets.TcpClient]::new()
    $client.Connect('127.0.0.1', 4444)
    $server = $listener.AcceptTcpClient()
    $server.Close(); $client.Close()
} finally { $listener.Stop() }
'@
Set-Content -LiteralPath $scriptFile -Value $netScript -Encoding UTF8
Invoke-Scenario -Name 'ttp-r6-nonstandard-port' -Marker $m -Technique 'T1041 / T1571' -ExpectedRule 'R6' -EventId 3 -Action {
    Copy-Item 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' $exe -Force
    Start-Process -FilePath $exe -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$scriptFile) -Wait -WindowStyle Hidden
}
Remove-Item -LiteralPath $exe,$scriptFile -Force -ErrorAction SilentlyContinue

# --- R7: ImageLoad from Temp (control) --------------------------------------
$m = Get-Marker 'R7'; $dll = Join-Path $env:TEMP ($m + '.dll')
Invoke-Scenario -Name 'ttp-r7-image-load-temp' -Marker $m -Technique 'T1055' -ExpectedRule 'R7' -EventId 7 -Action {
    Copy-Item 'C:\Windows\System32\version.dll' $dll -Force
    Start-Process 'C:\Windows\System32\rundll32.exe' -ArgumentList @($dll,'GetFileVersionInfoSizeW') -Wait -WindowStyle Hidden -ErrorAction SilentlyContinue
}
Remove-Item -LiteralPath $dll -Force -ErrorAction SilentlyContinue

# --- R11: account/host discovery --------------------------------------------
$m = Get-Marker 'R11'
Invoke-Scenario -Name 'ttp-r11-account-discovery' -Marker $m -Technique 'T1087 / T1033' -ExpectedRule 'R11' -EventId 1 -Field 'Image=cmd.exe' -Action {
    Start-Process 'C:\Windows\System32\cmd.exe' -ArgumentList @('/c',('net user /domain & whoami /priv & echo ' + $m)) -Wait -WindowStyle Hidden
}

# --- R13: remote execution command line -------------------------------------
$m = Get-Marker 'R13'
Invoke-Scenario -Name 'ttp-r13-remote-exec-command' -Marker $m -Technique 'T1021 / T1569.002' -ExpectedRule 'R13' -EventId 1 -Field 'Image=winrs.exe' -Action {
    $winrs = Start-Process 'C:\Windows\System32\winrs.exe' -ArgumentList @('-r:127.0.0.1','cmd','/c',('echo ' + $m)) -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 3
    if ($winrs -and -not $winrs.HasExited) { Stop-Process -Id $winrs.Id -Force -ErrorAction SilentlyContinue }
}

# --- R15: hidden/system file attributes -------------------------------------
$m = Get-Marker 'R15'; $file = Join-Path $env:TEMP ($m + '.txt')
Set-Content -LiteralPath $file -Value $m -Encoding UTF8
Invoke-Scenario -Name 'ttp-r15-hidden-attributes' -Marker $m -Technique 'T1564.001 / T1070.006' -ExpectedRule 'R15' -EventId 1 -Field 'Image=attrib.exe' -Action {
    Start-Process 'C:\Windows\System32\attrib.exe' -ArgumentList @('+h','+s',$file) -Wait -WindowStyle Hidden
}
Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue

# --- R16: Run key write (control) -------------------------------------------
$m = Get-Marker 'R16'
Invoke-Scenario -Name 'ttp-r16-runkey-write' -Marker $m -Technique 'T1547.001' -ExpectedRule 'R16' -EventId 13 -Action {
    try {
        & 'C:\Windows\System32\reg.exe' add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run\$m" /ve /t REG_SZ /d "cmd.exe /c echo $m" /f | Out-Null
    } finally {
        & 'C:\Windows\System32\reg.exe' delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run\$m" /f | Out-Null
    }
}

# --- R17: remote thread from a temp image -----------------------------------
$m = Get-Marker 'R17'; $src = Join-Path $env:TEMP ($m + '.exe'); $scriptFile = Join-Path $env:TEMP ($m + '.ps1')
$target = Start-Process 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -ArgumentList @('-NoProfile','-Command','Start-Sleep -Seconds 25') -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 2
$r17Script = @'
param([int]$TargetPid)
$code=@"
using System;
using System.Runtime.InteropServices;
public static class AegisDatasetR17 {
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
  [DllImport("kernel32.dll", CharSet=CharSet.Ansi, SetLastError=true)] static extern IntPtr GetProcAddress(IntPtr hModule, string procName);
  [DllImport("kernel32.dll", CharSet=CharSet.Ansi, SetLastError=true)] static extern IntPtr GetModuleHandle(string lpModuleName);
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, UIntPtr dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out uint lpThreadId);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  public static string Run(int pid) {
    IntPtr h = OpenProcess(0x1F0FFF, false, pid);
    if (h == IntPtr.Zero) return "OPEN_FAIL " + Marshal.GetLastWin32Error();
    IntPtr addr = GetProcAddress(GetModuleHandle("kernel32.dll"), "Sleep");
    if (addr == IntPtr.Zero) { CloseHandle(h); return "ADDR_FAIL"; }
    uint tid;
    IntPtr t = CreateRemoteThread(h, IntPtr.Zero, UIntPtr.Zero, addr, new IntPtr(1000), 0, out tid);
    int err = Marshal.GetLastWin32Error();
    CloseHandle(h);
    return t == IntPtr.Zero ? "THREAD_FAIL " + err : "OK tid=" + tid;
  }
}
"@
Add-Type -TypeDefinition $code
[AegisDatasetR17]::Run($TargetPid)
'@
Set-Content -LiteralPath $scriptFile -Value $r17Script -Encoding UTF8
Invoke-Scenario -Name 'ttp-r17-remote-thread-temp-source' -Marker $m -Technique 'T1055.002' -ExpectedRule 'R17' -EventId 8 -Action {
    Copy-Item 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' $src -Force
    Start-Process -FilePath $src -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$scriptFile,'-TargetPid',$target.Id) -Wait -WindowStyle Hidden
}
Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $src,$scriptFile -Force -ErrorAction SilentlyContinue

$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $DatasetDir 'scenario-manifest.json') -Encoding UTF8
Write-Host ('[done] scenarios=' + $manifest.Count + ' dataset=' + $DatasetDir) -ForegroundColor Green
