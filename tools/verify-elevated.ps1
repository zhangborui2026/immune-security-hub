#Requires -Version 5.1
<#
.SYNOPSIS
    一次提权跑完 Aegis-Immune v2 的全部环境查验（S3/S6/S8 共用，见任务书附录 B）。
.DESCRIPTION
    只读查验，不注册服务、不改计划任务、不动 Sysmon。输出结构化 JSON 供验收报告引用。

    检查项：
      1. AegisEngine / AegisWatchdog 服务状态（SCM）
      2. sc qc 的 START_TYPE / SERVICE_START_NAME、sc qfailure 的恢复动作
      3. Sysmon64 服务状态 + 通道可读（Get-WinEvent 1 条）+ 当前最大 RecordID
      4. 计划任务：Aegis*（v1 生产）与 AegisV2*（本体系，应为 0）
      5. 引擎心跳（pid / session_id / state）与告警文件条数
      6. 8808 端口监听（应只有 127.0.0.1）
      7. 宿主版本：AegisEngine.exe <entry> --version
      8. -RunTests 时跑 L1/L2；-RunCoverage 跑覆盖率门槛；-RunFlaky 跑 20 次一致性检查

    产物默认写到 installer\artifacts\（受「只改 service/ installer/ tools/verify-elevated.ps1」
    的约束限制，未写入 docs\v2\）；S8 需要归档到 docs\v2 时用 -OutDir docs\v2。

.PARAMETER RunTests
    额外跑测试：L1（pytest -m "not requires_admin"）与 L2（pytest -m "requires_admin"）。
.PARAMETER RunCoverage
    额外跑覆盖率门槛：pytest -m "not requires_admin" --cov=. --cov-report=term-missing --cov-fail-under=85。
.PARAMETER RunFlaky
    额外跑 20 次全量一致性检查：tools\flaky-check.py --runs 20。
.PARAMETER OutDir
    结果目录，默认 <仓库>\installer\artifacts。
.PARAMETER RepoRoot
    仓库根，默认本脚本所在 tools\ 的父目录。
.PARAMETER Python
    解释器路径，默认 C:\Tools\Miniconda3\python.exe（存在时）。
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\verify-elevated.ps1
    powershell -ExecutionPolicy Bypass -File tools\verify-elevated.ps1 -RunTests
#>
[CmdletBinding()]
param(
    [switch]$RunTests,
    [switch]$RunCoverage,
    [switch]$RunFlaky,
    [string]$OutDir = '',
    [string]$RepoRoot = '',
    [string]$Python = ''
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Write-Step([string]$Message) { Write-Host ''; Write-Host ('▸ ' + $Message) -ForegroundColor Cyan }
function Write-Ok([string]$Message) { Write-Host ('  ✅ ' + $Message) -ForegroundColor Green }
function Write-Bad([string]$Message) { Write-Host ('  ❌ ' + $Message) -ForegroundColor Red }

# ---------------- 0. 前置 ----------------
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }
if (-not (Test-Path (Join-Path $RepoRoot 'service'))) {
    Write-Bad ('不是仓库根（缺 service/）：' + $RepoRoot); exit 2
}
if (-not $OutDir) { $OutDir = Join-Path $RepoRoot 'installer\artifacts' }
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }

if (-not $Python) {
    $candidate = 'C:\Tools\Miniconda3\python.exe'
    $Python = if (Test-Path $candidate) { $candidate } else { 'python' }
}
$HomeDir = if ($env:AEGIS_HOME) { $env:AEGIS_HOME } else { Join-Path $env:ProgramData 'Aegis-Immune' }

$results = [ordered]@{
    At            = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
    Host          = $env:COMPUTERNAME
    OS            = [Environment]::OSVersion.VersionString
    PowerShell    = $PSVersionTable.PSVersion.ToString()
    RepoRoot      = $RepoRoot
    HomeDir       = $HomeDir
    IsAdmin       = $false
    EngineService = 'MISSING'
    WatchdogService = 'MISSING'
    StartType     = ''
    StartName     = ''
    Recovery      = @()
    SysmonService = 'MISSING'
    SysmonChannel = ''
    SysmonMaxRecordId = $null
    V1Tasks       = @()
    OwnTasks      = @()
    Heartbeat     = $null
    AlertFile     = ''
    AlertLines    = 0
    Listen        = @()
    EngineVersion = ''
    L1Pytest      = 'SKIPPED'
    L2Pytest      = 'SKIPPED'
    Coverage      = 'SKIPPED'
    Flaky         = 'SKIPPED'
}

Write-Step '0/8 管理员与路径'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$results.IsAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($results.IsAdmin) { Write-Ok '管理员权限' } else { Write-Bad '非管理员：服务相关项可能读不到' }
Write-Ok ('仓库根：' + $RepoRoot)
Write-Ok ('解释器：' + $Python)
Write-Ok ('数据目录：' + $HomeDir)

# ---------------- 1. 服务状态 ----------------
Write-Step '1/8 服务状态'
foreach ($name in 'AegisEngine', 'AegisWatchdog') {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    $state = if ($svc) { $svc.Status.ToString() } else { 'MISSING' }
    if ($name -eq 'AegisEngine') { $results.EngineService = $state } else { $results.WatchdogService = $state }
    if ($state -eq 'Running') { Write-Ok ($name + ' = ' + $state) } else { Write-Bad ($name + ' = ' + $state) }
}

# ---------------- 2. 服务配置 ----------------
Write-Step '2/8 服务配置（qc / qfailure）'
$qc = & sc.exe qc AegisEngine 2>&1 | Out-String
$startType = (($qc -split "`n") | Where-Object { $_ -match 'START_TYPE' } | Select-Object -First 1)
$startName = (($qc -split "`n") | Where-Object { $_ -match 'SERVICE_START_NAME' } | Select-Object -First 1)
$results.StartType = if ($startType) { $startType.Trim() } else { '' }
$results.StartName = if ($startName) { $startName.Trim() } else { '' }
if ($results.StartType -match 'AUTO_START' -and $results.StartName -match 'LocalSystem') {
    Write-Ok ($results.StartType + ' / ' + $results.StartName)
} else {
    Write-Bad ('START_TYPE=' + $results.StartType + ' SERVICE_START_NAME=' + $results.StartName)
}
$qf = & sc.exe qfailure AegisEngine 2>&1 | Out-String
$results.Recovery = @(($qf -split "`n") | Where-Object { $_ -match 'Delay =' } | ForEach-Object { $_.Trim() })
if ($results.Recovery.Count -gt 0) { Write-Ok ('恢复动作：' + ($results.Recovery -join ' | ')) }
else { Write-Bad '未读到失败恢复动作' }

# ---------------- 3. Sysmon ----------------
Write-Step '3/8 Sysmon 服务与通道'
$sysmon = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
$results.SysmonService = if ($sysmon) { $sysmon.Status.ToString() } else { 'MISSING' }
if ($results.SysmonService -eq 'Running') { Write-Ok ('Sysmon64 = ' + $results.SysmonService) }
else { Write-Bad ('Sysmon64 = ' + $results.SysmonService) }
try {
    $one = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 -ErrorAction Stop
    $results.SysmonChannel = 'OK'
    $results.SysmonMaxRecordId = [int64]$one.RecordId
    Write-Ok ('通道可读，最新 RecordId=' + $one.RecordId)
} catch {
    $results.SysmonChannel = 'FAIL: ' + $_.Exception.Message
    Write-Bad ('通道不可读：' + $_.Exception.Message)
}

# ---------------- 4. 计划任务 ----------------
Write-Step '4/8 计划任务'
$results.V1Tasks = @(Get-ScheduledTask -TaskName 'Aegis*' -ErrorAction SilentlyContinue |
                     ForEach-Object { $_.TaskName })
$results.OwnTasks = @(Get-ScheduledTask -TaskName 'AegisV2*' -ErrorAction SilentlyContinue |
                      ForEach-Object { $_.TaskName })
Write-Host ('  v1 生产任务（不动）：' + $(if ($results.V1Tasks.Count) { $results.V1Tasks -join ', ' } else { '无' }))
if ($results.OwnTasks.Count -eq 0) { Write-Ok '本体系任务 = 0' }
else { Write-Bad ('本体系任务残留：' + ($results.OwnTasks -join ', ')) }

# ---------------- 5. 心跳与告警 ----------------
Write-Step '5/8 引擎心跳与告警'
$heartbeatPath = Join-Path $HomeDir 'state\heartbeat.json'
if (Test-Path $heartbeatPath) {
    $results.Heartbeat = Get-Content -LiteralPath $heartbeatPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Write-Ok ('心跳：pid=' + $results.Heartbeat.pid + ' session_id=' + $results.Heartbeat.session_id +
              ' state=' + $results.Heartbeat.state)
} else {
    Write-Bad ('无心跳文件：' + $heartbeatPath)
}
$alertPath = Join-Path $HomeDir 'logs\alerts.jsonl'
$results.AlertFile = $alertPath
if (Test-Path $alertPath) {
    $results.AlertLines = @(Get-Content -LiteralPath $alertPath).Count
    Write-Ok ('告警文件 ' + $results.AlertLines + ' 行：' + $alertPath)
} else {
    Write-Bad ('无告警文件：' + $alertPath)
}

# ---------------- 6. 端口 ----------------
Write-Step '6/8 端口监听'
$results.Listen = @(Get-NetTCPConnection -State Listen -LocalPort 8808 -ErrorAction SilentlyContinue |
                    ForEach-Object { $_.LocalAddress + ':' + $_.LocalPort })
if ($results.Listen.Count -gt 0) { Write-Ok ('8808 监听：' + ($results.Listen -join ';')) }
else { Write-Host '  8808 未监听（v2 UI 由 S5 交付）' -ForegroundColor Yellow }

# ---------------- 7. 宿主版本 ----------------
Write-Step '7/8 宿主版本'
$hostExe = Join-Path $HomeDir 'engine\AegisEngine.exe'
$entry = Join-Path $RepoRoot 'service\winservice.py'
if ((Test-Path $hostExe) -and (Test-Path $entry)) {
    try {
        $results.EngineVersion = (& $hostExe $entry --version 2>&1 | Out-String).Trim()
        Write-Ok ('宿主版本：' + $results.EngineVersion)
    } catch {
        Write-Bad ('宿主版本读取失败：' + $_.Exception.Message)
    }
} else {
    Write-Bad ('宿主或入口不存在：' + $hostExe)
}

# ---------------- 8. 可选测试（S8 总验收） ----------------
if ($RunTests) {
    Write-Step '8/8 S8·L1 无特权单元测试（pytest -m "not requires_admin"）'
    $l1Log = Join-Path $OutDir 'pytest-L1.txt'
    Push-Location $RepoRoot
    try {
        # S8 已新增 pytest.ini（testpaths = tests service/tests installer/tests），
        # 裸跑 pytest 不会再收集 server/server_audit/scripts/test_webhook.py（Linux 专用）。
        & $Python -m pytest -m 'not requires_admin' -q --strict-markers 2>&1 |
            Tee-Object -FilePath $l1Log | Select-Object -Last 15
        $results.L1Pytest = if ($LASTEXITCODE -eq 0) { 'PASS' } else { 'FAIL(' + $LASTEXITCODE + ')' }
    } finally {
        Pop-Location
    }
    if ($results.L1Pytest -eq 'PASS') { Write-Ok 'L1 pytest PASS' } else { Write-Bad ('L1 pytest ' + $results.L1Pytest) }

    Write-Step '8/8 S8·L2 提权契约测试（pytest -m "requires_admin"）'
    $l2Log = Join-Path $OutDir 'pytest-L2.txt'
    Push-Location $RepoRoot
    try {
        & $Python -m pytest -m 'requires_admin' -q --strict-markers 2>&1 |
            Tee-Object -FilePath $l2Log | Select-Object -Last 15
        $results.L2Pytest = if ($LASTEXITCODE -eq 0) { 'PASS' } else { 'FAIL(' + $LASTEXITCODE + ')' }
    } finally {
        Pop-Location
    }
    if ($results.L2Pytest -eq 'PASS') { Write-Ok 'L2 pytest PASS' } else { Write-Bad ('L2 pytest ' + $results.L2Pytest) }
} else {
    Write-Step '8/8 跳过单元测试（未传 -RunTests）'
}

if ($RunCoverage) {
    Write-Step '8/8 S8·覆盖率门槛（--cov-fail-under=85）'
    $coverageLog = Join-Path $OutDir 'coverage.txt'
    Push-Location $RepoRoot
    try {
        & $Python -m pytest -m 'not requires_admin' -q --strict-markers `
            --cov=. --cov-report=term-missing --cov-fail-under=85 2>&1 |
            Tee-Object -FilePath $coverageLog | Select-Object -Last 25
        $results.Coverage = if ($LASTEXITCODE -eq 0) { 'PASS' } else { 'FAIL(' + $LASTEXITCODE + ')' }
    } finally {
        Pop-Location
    }
    if ($results.Coverage -eq 'PASS') { Write-Ok '覆盖率 PASS' } else { Write-Bad ('覆盖率 ' + $results.Coverage) }
}

if ($RunFlaky) {
    Write-Step '8/8 S8·flaky 20 次一致性检查'
    $flakyLog = Join-Path $OutDir 'flaky-check.txt'
    Push-Location $RepoRoot
    try {
        & $Python 'tools\flaky-check.py' --runs 20 --report (Join-Path $OutDir 'flaky-check.json') 2>&1 |
            Tee-Object -FilePath $flakyLog | Select-Object -Last 25
        $results.Flaky = if ($LASTEXITCODE -eq 0) { 'PASS' } else { 'FAIL(' + $LASTEXITCODE + ')' }
    } finally {
        Pop-Location
    }
    if ($results.Flaky -eq 'PASS') { Write-Ok 'flaky PASS' } else { Write-Bad ('flaky ' + $results.Flaky) }
}

# ---------------- 落盘 ----------------
$jsonPath = Join-Path $OutDir 'verify-elevated.json'
$results | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
Write-Host ''
Write-Host ('结果已写入：' + $jsonPath) -ForegroundColor Cyan
$results | Format-Table -AutoSize | Out-String | Write-Host

$bad = @()
if (-not $results.IsAdmin) { $bad += 'isAdmin' }
if ($results.EngineService -ne 'Running') { $bad += 'engineService' }
if ($results.StartType -notmatch 'AUTO_START') { $bad += 'startType' }
if ($results.StartName -notmatch 'LocalSystem') { $bad += 'startName' }
if ($results.Recovery.Count -eq 0) { $bad += 'recovery' }
if ($results.SysmonService -ne 'Running') { $bad += 'sysmonService' }
if ($results.SysmonChannel -ne 'OK') { $bad += 'sysmonChannel' }
if ($results.OwnTasks.Count -ne 0) { $bad += 'ownTasks' }
if (($results.L1Pytest -ne 'PASS') -and ($results.L1Pytest -ne 'SKIPPED')) { $bad += 'pytest-L1' }
if (($results.L2Pytest -ne 'PASS') -and ($results.L2Pytest -ne 'SKIPPED')) { $bad += 'pytest-L2' }
if (($results.Coverage -ne 'PASS') -and ($results.Coverage -ne 'SKIPPED')) { $bad += 'coverage' }
if (($results.Flaky -ne 'PASS') -and ($results.Flaky -ne 'SKIPPED')) { $bad += 'flaky' }
if ($bad.Count -gt 0) {
    Write-Bad ('存在问题项：' + ($bad -join ', '))
    exit 1
}
Write-Ok '全部环境查验通过'
exit 0
