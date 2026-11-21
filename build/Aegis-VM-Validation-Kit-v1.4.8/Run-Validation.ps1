#Requires -Version 5.1
<#
.SYNOPSIS
    Aegis 一次性虚拟机验证包：自动安装/检查依赖，跑 EICAR + 攻击手法验证，收集结果 zip。
.DESCRIPTION
    设计目标：执行人不需要懂 Aegis，只需要一台 Windows 10/11 VM 和管理员权限。
    只在 VM 中运行；会修改计划任务/服务/临时文件，建议先拍快照。
    不包含任何真实恶意样本；EICAR 为行业标准无害测试串。
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Run-Validation.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Run-Validation.ps1 -DryRun
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$Yes,
    [switch]$AllowPhysical,
    [switch]$SkipInstall,
    [string]$InstallDir = 'C:\Ops'
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$kitRoot = $PSScriptRoot
$work = 'C:\AegisValidation'
$results = Join-Path $work ('Results-' + $stamp)
$logs = Join-Path $work 'logs'
$reportDir = Join-Path $work 'reports'
foreach ($d in @($work, $results, $logs, $reportDir)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }

function Write-Step([string]$msg) { Write-Host ''; Write-Host ('== ' + $msg) -ForegroundColor Cyan }
function Write-Ok([string]$msg) { Write-Host ('  [OK] ' + $msg) -ForegroundColor Green }
function Write-Warn2([string]$msg) { Write-Host ('  [WARN] ' + $msg) -ForegroundColor Yellow }
function Write-Bad([string]$msg) { Write-Host ('  [FAIL] ' + $msg) -ForegroundColor Red }
function Test-Admin {
    return (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Test-IsVM {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    if (-not $cs) { return $false }
    if ($cs.Model -match 'Virtual Machine|VMware|VirtualBox|KVM|QEMU') { return $true }
    if ($cs.Manufacturer -match 'VMware|innotek|QEMU|Microsoft Corporation' -and $cs.Model -match 'Virtual') { return $true }
    return $false
}
function Invoke-Child([string]$exe, [string[]]$arguments, [string]$logName) {
    $log = Join-Path $logs ($logName + '.log')
    Write-Host ('  > ' + (Split-Path $exe -Leaf) + ' ' + ($arguments -join ' ')) -ForegroundColor DarkGray
    $p = Start-Process -FilePath $exe -ArgumentList $arguments -NoNewWindow -Wait -PassThru -RedirectStandardOutput $log -RedirectStandardError ($log + '.err') -ErrorAction Stop
    if (Test-Path ($log + '.err')) {
        $errText = Get-Content ($log + '.err') -Raw -ErrorAction SilentlyContinue
        if ($errText -and $errText.Trim()) { Add-Content -Path $log -Value $errText -Encoding UTF8 }
    }
    return $p.ExitCode
}

# ---------- 0. 权限 / 环境 ----------
if (-not (Test-Admin)) {
    Write-Host '需要管理员权限，正在请求提升...' -ForegroundColor Yellow
    $argList = @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"' + $PSCommandPath + '"'))
    if ($DryRun) { $argList += '-DryRun' }
    if ($Yes) { $argList += '-Yes' }
    if ($AllowPhysical) { $argList += '-AllowPhysical' }
    if ($SkipInstall) { $argList += '-SkipInstall' }
    $argList += @('-InstallDir', ('"' + $InstallDir + '"'))
    try { Start-Process powershell.exe -Verb RunAs -ArgumentList $argList | Out-Null } catch { Write-Bad '无法提升权限，请右键“以管理员身份运行”。'; exit 1 }
    exit 0
}

Write-Step 'Aegis 验证包'
Write-Host ('  时间: ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
Write-Host ('  计算机: ' + $env:COMPUTERNAME)
Write-Host ('  系统: ' + (Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version)
Write-Host ('  工作目录: ' + $work)

$isVM = Test-IsVM
if ($isVM) { Write-Ok '检测到虚拟机环境' } else { Write-Warn2 '未识别为虚拟机（可能是物理机/自定义 VM）' }

if (-not $Yes -and -not $DryRun) {
    Write-Host ''
    Write-Host '重要：请先给这台 VM 拍快照，再继续。' -ForegroundColor Yellow
    $answer = Read-Host '已拍快照/确认在一次性 VM 中运行？输入 YES 继续'
    if ($answer -ne 'YES') { Write-Warn2 '已取消，未做任何修改。'; exit 0 }
    if (-not $isVM -and -not $AllowPhysical) {
        $answer2 = Read-Host '这不是标准虚拟机。仍要在这台电脑上运行？输入 YES 继续'
        if ($answer2 -ne 'YES') { Write-Warn2 '已取消。请换一台 VM。'; exit 0 }
    }
}

if ($DryRun) {
    Write-Step 'DryRun：只检查环境，不安装、不执行测试'
    $checks = [ordered]@{
        '管理员' = (Test-Admin)
        'VM' = $isVM
        '系统版本' = ((Get-CimInstance Win32_OperatingSystem).Version)
        '解压包' = (Test-Path (Join-Path $kitRoot 'Aegis-Immune-v1.4.8-Release.zip'))
        '安装目录' = (Test-Path (Join-Path $InstallDir 'computer\Sysmon-Collector.ps1'))
        'Sysmon' = [bool](Get-Service Sysmon64 -ErrorAction SilentlyContinue)
        'Defender' = [bool](Get-MpComputerStatus -ErrorAction SilentlyContinue)
    }
    foreach ($k in $checks.Keys) { Write-Host ('  ' + $k + ': ' + $checks[$k]) }
    Write-Ok 'DryRun 通过；正式运行请去掉 -DryRun。'
    exit 0
}

# ---------- 1. 安装/检查 Aegis ----------
Write-Step '1/4 安装/检查 Aegis'
$releaseZip = Join-Path $kitRoot 'Aegis-Immune-v1.4.8-Release.zip'
if (-not (Test-Path $releaseZip)) { Write-Bad ('缺少发布包: ' + $releaseZip); exit 1 }
$src = Join-Path $work 'src'
if (Test-Path $src) { Remove-Item $src -Recurse -Force -ErrorAction SilentlyContinue }
Expand-Archive -Path $releaseZip -DestinationPath $src -Force
Write-Ok ('已解压: ' + $src)

$collector = Join-Path $InstallDir 'computer\Sysmon-Collector.ps1'
if (-not (Test-Path $collector)) {
    if ($SkipInstall) { Write-Bad '指定了 -SkipInstall 但 C:\Ops 不存在，无法继续'; exit 1 }
    Write-Warn2 '未发现 Aegis，开始安装（首次约 5–10 分钟）...'
    $installer = Join-Path $src 'Install-Aegis.ps1'
    if (-not (Test-Path $installer)) { Write-Bad '发布包里缺少 Install-Aegis.ps1'; exit 1 }
    $code = Invoke-Child 'powershell.exe' @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"' + $installer + '"'),'-InstallDir',('"' + $InstallDir + '"'),'-SkipTests') 'install-aegis'
    if ($code -ne 0 -or -not (Test-Path $collector)) { Write-Bad ('Aegis 安装失败，退出码 ' + $code + '；日志: ' + (Join-Path $logs 'install-aegis.log')); exit 1 }
} else {
    Write-Ok '已存在 Aegis 安装，跳过覆盖式安装'
}
Set-Location -LiteralPath $InstallDir

# ---------- 2. Sysmon ----------
Write-Step '2/4 检查 Sysmon'
$sysmonSvc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
if (-not $sysmonSvc) {
    Write-Warn2 'Sysmon64 未安装，尝试从 Microsoft 下载（需要联网）...'
    $sysmonDir = Join-Path $work 'sysmon'
    New-Item -ItemType Directory -Path $sysmonDir -Force | Out-Null
    $zip = Join-Path $sysmonDir 'Sysmon.zip'
    try {
        Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing -TimeoutSec 120
        Expand-Archive -Path $zip -DestinationPath $sysmonDir -Force
        $exe = Get-ChildItem $sysmonDir -Filter 'Sysmon64.exe' -Recurse | Select-Object -First 1
        $cfg = Join-Path $InstallDir 'tools\sysmon\aegis-sysmon.xml'
        if (-not $exe) { throw '下载包中未找到 Sysmon64.exe' }
        if (-not (Test-Path $cfg)) { $cfg = $null }
        $args = @('-accepteula','-i')
        if ($cfg) { $args += ('"' + $cfg + '"') }
        $code = Invoke-Child $exe.FullName $args 'install-sysmon'
        if ($code -ne 0) { throw ('Sysmon 安装退出码 ' + $code) }
        $sysmonSvc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    } catch {
        Write-Bad ('Sysmon 安装失败: ' + $_.Exception.Message)
        Write-Warn2 '请手动安装 Sysmon 后重跑，或把 C:\AegisValidation\logs 发回。'
        exit 1
    }
}
if ($sysmonSvc.Status -ne 'Running') { Start-Service Sysmon64 -ErrorAction SilentlyContinue }
Write-Ok ('Sysmon64: ' + (Get-Service Sysmon64).Status)

# ---------- 3. 测试 ----------
Write-Step '3/4 运行测试（EICAR + 攻击手法）'
$testScripts = [ordered]@{
    'eicar' = (Join-Path $InstallDir 'tools\VM-Validation\Invoke-EICARCheck.ps1')
    'art' = (Join-Path $InstallDir 'tools\VM-Validation\Invoke-ARTValidation.ps1')
    'techniques' = (Join-Path $InstallDir 'tools\Test-AttackTechniques.ps1')
}
foreach ($k in $testScripts.Keys) { if (-not (Test-Path $testScripts[$k])) { Write-Bad ('缺少测试脚本: ' + $testScripts[$k]); exit 1 } }

$eicarWork = Join-Path $env:TEMP ('aegis-eicar-' + $stamp)
$artWork = Join-Path $env:TEMP ('aegis-art-' + $stamp)
$testResults = [ordered]@{}

$code = Invoke-Child 'powershell.exe' @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"' + $testScripts['eicar'] + '"'),'-Apply','-ReportDir',('"' + $reportDir + '"'),'-WorkRoot',('"' + $eicarWork + '"')) 'test-eicar'
$testResults['EICAR'] = $code

$code = Invoke-Child 'powershell.exe' @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"' + $testScripts['techniques'] + '"'),'-OutDir',('"' + $reportDir + '"')) 'test-techniques'
$testResults['AttackTechniques'] = $code

$code = Invoke-Child 'powershell.exe' @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"' + $testScripts['art'] + '"'),'-Apply','-ReportDir',('"' + $reportDir + '"'),'-WorkRoot',('"' + $artWork + '"')) 'test-art'
$testResults['ART'] = $code

Start-Sleep -Seconds 8

# ---------- 4. 收集 ----------
Write-Step '4/4 收集结果'
Copy-Item (Join-Path $reportDir '*') $results -Recurse -Force -ErrorAction SilentlyContinue
$collectDirs = @('C:\Logs\reports')
foreach ($d in $collectDirs) {
    if (Test-Path $d) {
        $dest = Join-Path $results ('logs-' + (Split-Path $d -Leaf))
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        Copy-Item (Join-Path $d '*') $dest -Recurse -Force -ErrorAction SilentlyContinue
    }
}
foreach ($f in @('C:\Logs\Sysmon-Alerts.jsonl','C:\Logs\CIV-state.json','C:\Logs\SelfHardening-*.json')) {
    Get-ChildItem $f -ErrorAction SilentlyContinue | Select-Object -First 20 | ForEach-Object {
        Copy-Item $_.FullName (Join-Path $results $_.Name) -Force -ErrorAction SilentlyContinue
    }
}
try { Get-Content 'C:\Logs\Sysmon-Alerts.jsonl' -Tail 2000 -ErrorAction SilentlyContinue | Set-Content (Join-Path $results 'Sysmon-Alerts-last2000.jsonl') -Encoding UTF8 } catch {}
try { Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion,AntivirusSignatureLastUpdated | Format-List | Out-String | Set-Content (Join-Path $results 'defender-status.txt') -Encoding UTF8 } catch {}
try { Get-Service Sysmon64 | Format-List | Out-String | Set-Content (Join-Path $results 'sysmon-service.txt') -Encoding UTF8 } catch {}
try { Get-ScheduledTask | Where-Object { $_.TaskName -like 'Aegis*' } | Select-Object TaskName,State | Format-Table -AutoSize | Out-String | Set-Content (Join-Path $results 'aegis-tasks.txt') -Encoding UTF8 } catch {}
try { & systeminfo.exe | Out-String | Set-Content (Join-Path $results 'systeminfo.txt') -Encoding UTF8 } catch {}
try { Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer,Model,TotalPhysicalMemory | Format-List | Out-String | Set-Content (Join-Path $results 'computer.txt') -Encoding UTF8 } catch {}

$summary = @()
$summary += '# Aegis VM 验证结果'
$summary += ''
$summary += '- 计算机: ' + $env:COMPUTERNAME
$summary += '- 时间: ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
$summary += '- 系统: ' + (Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version
$summary += '- 虚拟机: ' + $isVM
$summary += '- Sysmon: ' + (Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status
$summary += ''
$summary += '## 测试退出码'
foreach ($k in $testResults.Keys) { $summary += ('- ' + $k + ': ' + $testResults[$k]) }
$summary += ''
$summary += '## 文件'
$summary += '- reports/：EICAR、ART、攻击手法的 md/json 报告'
$summary += '- sysmon-alerts-last2000.jsonl：最近 2000 条 Sysmon 告警'
$summary += '- defender-status.txt / aegis-tasks.txt / systeminfo.txt'
$summary += ''
$summary += '## 预期（仅供参考，最终由维护者判断）'
$summary += '- EICAR: Defender 检出；Aegis 通常不告警（正常）'
$summary += '- T1218.010: Aegis R14 告警'
$summary += '- T1053.005: Aegis R4 告警'
$summary += '- T1059.001: Aegis R2 告警'
$summary | Set-Content (Join-Path $results 'Validation-Summary.md') -Encoding UTF8

$outZip = Join-Path ([Environment]::GetFolderPath('Desktop')) ('Aegis-Validation-Results-' + $env:COMPUTERNAME + '-' + $stamp + '.zip')
Compress-Archive -Path (Join-Path $results '*') -DestinationPath $outZip -Force
$hash = (Get-FileHash $outZip -Algorithm SHA256).Hash
Write-Ok ('结果包: ' + $outZip)
Write-Ok ('SHA256: ' + $hash)
Write-Host ''
Write-Host '请把上面这个 zip 发回；也可以把 C:\AegisValidation 整个目录发回。' -ForegroundColor Green
exit 0
