#Requires -Version 5.1
<#
.SYNOPSIS
    Aegis-Immune 一键安装（幂等、可修复、带验收报告）。
.DESCRIPTION
    执行顺序：
      0) 环境检查（Windows 10+ / 管理员 / PowerShell 5.1 / 磁盘）
      1) 定位或获取代码（--RepoUrl 时自动 clone）
      2) 若为全新机器：调用 Deploy-All.ps1 落地组件（会先备份白名单与加载库，跑完恢复）
      3) 若为已有安装：跳过覆盖式部署，只补齐缺失的计划任务与服务
      4) 验收 10 项（守护进程/任务/Sysmon/自测/检测/测试/自保护巡检/原生防护/SBOM/控制台端口）
      5) 打印验收报告；-OpenConsole 时打开控制台
    幂等：可重复运行；不会覆盖已有白名单数据。

.PARAMETER RepoUrl
    代码仓库地址；当当前目录不是完整仓库时使用（会 clone 到临时目录再安装）。

.PARAMETER InstallDir
    安装目录，默认 C:\Ops。

.PARAMETER ForceDeploy
    即使已安装也执行 Deploy-All（会覆盖组件脚本；白名单与加载库会先备份后恢复）。

.PARAMETER SkipTests
    跳过耗时项（Pester / 检测），仅做快速验收。

.PARAMETER SkipNativeProtection
    跳过 Windows 原生防护编排（Defender ASR / 受控文件夹访问 / 云保护 / PUA / 网络保护）。

.PARAMETER StrictNativeProtection
    原生防护用严格档：追加高误报 ASR 规则，受控文件夹访问从"审计"改为真正拦截。

.PARAMETER OpenConsole
    验收通过后自动打开 Web 控制台。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1
    powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1 -OpenConsole
    powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1 -StrictNativeProtection
#>
[CmdletBinding()]
param(
    [string]$RepoUrl = '',
    [string]$InstallDir = 'C:\Ops',
    [switch]$ForceDeploy,
    [switch]$SkipTests,
    [switch]$SkipNativeProtection,
    [switch]$StrictNativeProtection,
    [switch]$OpenConsole
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$logDir = Join-Path $InstallDir 'quarantine\install'
$report = [System.Collections.Generic.List[object]]::new()
$logFile = Join-Path $InstallDir ('quarantine\install\install_' + $stamp + '.log')

function Step([string]$m) { Write-Host ''; Write-Host ('▸ ' + $m) -ForegroundColor Cyan }
function Ok([string]$m) { Write-Host ('  ✅ ' + $m) -ForegroundColor Green }
function Warn([string]$m) { Write-Host ('  ⚠  ' + $m) -ForegroundColor Yellow }
function Bad([string]$m) { Write-Host ('  ❌ ' + $m) -ForegroundColor Red }

function Add-Check([string]$name, [bool]$pass, [string]$evidence) {
    $report.Add([pscustomobject]@{ 检查项 = $name; 结果 = $(if ($pass) { 'PASS' } else { 'FAIL' }); 证据 = $evidence })
    if ($pass) { Ok ($name + ' — ' + $evidence) } else { Bad ($name + ' — ' + $evidence) }
}

function Test-Admin {
    return (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Ensure-Sysmon {
    <# 确保 Sysmon 服务运行：缺二进制则下载，缺服务则用仓库配置注册。 #>
    param([string]$Root)
    $svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') { Ok 'Sysmon 已在运行'; return $true }

    $cfg = Join-Path $Root 'tools\sysmon\aegis-sysmon.xml'
    $binDir = Join-Path $Root 'tools\sysmon\bin'
    $bin = Join-Path $binDir 'sysmon64.exe'
    if (-not (Test-Path $cfg)) { Bad ('缺少 Sysmon 配置：' + $cfg); return $false }

    if (-not (Test-Path $bin)) {
        Warn '未找到 sysmon64.exe，正在从 Sysinternals 下载…'
        New-Item -ItemType Directory -Path $binDir -Force | Out-Null
        $zip = Join-Path $Root 'tools\sysmon\Sysmon.zip'
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
            Expand-Archive -Path $zip -DestinationPath $binDir -Force
            Remove-Item $zip -Force -ErrorAction SilentlyContinue
        } catch {
            Bad ('Sysmon 下载失败（离线环境请手动放入 ' + $bin + '）：' + $_.Exception.Message)
            return $false
        }
    }
    if (-not (Test-Path $bin)) { Bad ('Sysmon 二进制仍缺失：' + $bin); return $false }

    & $bin -accepteula -i $cfg 2>&1 | Out-Null
    Start-Sleep -Seconds 2
    $svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') { Ok 'Sysmon 已安装并运行'; return $true }
    Bad 'Sysmon 注册失败（可手动运行：sysmon64.exe -accepteula -i ' + $cfg + '）'
    return $false
}

function Get-AegisTasks {
    <# 统计本体系全部计划任务：根路径 + 精确名单，避免前缀误匹配系统任务（如 Monitoring）。 #>
    $names = @(
        'AegisBaselineDaily', 'AegisSysmonDetect', 'AegisSysmonIntegrity', 'AegisAutoRespond',
        'Guardian', 'PopupBlocker', 'Cleaner', 'Monitor', 'Watchdog', 'HoneypotSync', 'HoneypotAudit'
    )
    return @(Get-ScheduledTask -TaskPath '\' -ErrorAction SilentlyContinue | Where-Object { $names -contains $_.TaskName })
}

# ---------------- 0. 环境检查 ----------------
Write-Host ''
Write-Host '  ╔══════════════════════════════════════════════════╗' -ForegroundColor DarkCyan
Write-Host '  ║   Aegis-Immune 一键安装 v1.4.5                    ║' -ForegroundColor DarkCyan
Write-Host '  ║   分层 · 特异 · 自愈 · 有记忆 · 可审计            ║' -ForegroundColor DarkCyan
Write-Host '  ╚══════════════════════════════════════════════════╝' -ForegroundColor DarkCyan

Step '0/5 环境检查'
$osMajor = [Environment]::OSVersion.Version.Major
if ($osMajor -lt 10) { Bad '需要 Windows 10/11'; exit 1 }
Ok ('Windows 版本 ' + [Environment]::OSVersion.Version)

if (-not (Test-Admin)) {
    Warn '非管理员，正在请求提权…'
    $exe = (Get-Process -Id $PID).Path
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'), '-InstallDir', ('"' + $InstallDir + '"'))
    if ($ForceDeploy) { $argList += '-ForceDeploy' }
    if ($SkipTests) { $argList += '-SkipTests' }
    if ($SkipNativeProtection) { $argList += '-SkipNativeProtection' }
    if ($StrictNativeProtection) { $argList += '-StrictNativeProtection' }
    if ($OpenConsole) { $argList += '-OpenConsole' }
    Start-Process -FilePath $exe -ArgumentList $argList -Verb RunAs
    exit 0
}
Ok '管理员权限'

$free = [math]::Round((Get-PSDrive C).Free / 1GB, 1)
if ($free -lt 0.5) { Warn ('C 盘可用 ' + $free + ' GB，建议 ≥ 0.5 GB') } else { Ok ('C 盘可用 ' + $free + ' GB') }

# ---------------- 1. 定位代码 ----------------
Step '1/5 定位代码'

# -InstallDir 生效：体系内部按 C:\Ops 硬编码，用目录联接把自定义目录映射过去。
if ($InstallDir -ne 'C:\Ops') {
    if (Test-Path 'C:\Ops') {
        Warn ('已存在 C:\Ops，忽略 -InstallDir "' + $InstallDir + '"，仍安装到 C:\Ops')
        $InstallDir = 'C:\Ops'
    } else {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        New-Item -ItemType Junction -Path 'C:\Ops' -Target $InstallDir -ErrorAction SilentlyContinue | Out-Null
        if (-not (Test-Path 'C:\Ops')) { Bad ('目录联接创建失败：C:\Ops -> ' + $InstallDir); exit 1 }
        Ok ('已建立目录联接 C:\Ops -> ' + $InstallDir)
    }
}
$root = 'C:\Ops'
$marker = Join-Path $root 'computer\Sysmon-Collector.ps1'

if (-not (Test-Path $marker)) {
    $srcRoot = Split-Path -Parent $PSCommandPath
    $srcMarker = Join-Path $srcRoot 'computer\Sysmon-Collector.ps1'
    if ($RepoUrl) {
        $git = (Get-Command git -ErrorAction SilentlyContinue).Source
        if (-not $git -and (Test-Path 'C:\Tools\Git\cmd\git.exe')) { $git = 'C:\Tools\Git\cmd\git.exe' }
        if (-not $git) { Bad '未找到 git；请先安装 Git 或手动解压发布包到 C:\Ops'; exit 1 }
        Warn ('代码不存在，正在克隆：' + $RepoUrl)
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        & $git clone --depth 1 $RepoUrl $root 2>&1 | Select-Object -Last 3 | ForEach-Object { Write-Host ('    ' + $_) }
    } elseif (Test-Path $srcMarker) {
        Warn ('代码不在 ' + $root + '，正在从 ' + $srcRoot + ' 复制…')
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $rc = Start-Process -FilePath 'robocopy.exe' -ArgumentList @($srcRoot, $root, '/E', '/NFL', '/NDL', '/NJH', '/NJS', '/R:1', '/W:1') -Wait -PassThru -NoNewWindow
        if ($rc.ExitCode -ge 8) { Bad ('代码复制失败（robocopy 退出码 ' + $rc.ExitCode + '）'); exit 1 }
    } else {
        Bad ('未找到 ' + $marker + '；请解压发布包到 C:\Ops，或加 -RepoUrl 自动克隆')
        exit 1
    }
}
if (-not (Test-Path $marker)) { Bad '代码定位失败：computer\Sysmon-Collector.ps1 仍不存在'; exit 1 }
Ok ('代码已就位：' + $root)

# 目录以最终 $root 为准，重算日志位置
$logDir = Join-Path $root 'quarantine\install'
$logFile = Join-Path $logDir ('install_' + $stamp + '.log')

$collector = Join-Path $root 'computer\Sysmon-Collector.ps1'
$deploy = Join-Path $root 'computer\Deploy-All.ps1'
$tolerance = Join-Path $root 'computer\immune-tolerance.json'
$loadImmunity = Join-Path $root 'computer\Load-Immunity.ps1'

# ---------------- 2. 组件部署 ----------------
Step '2/5 组件部署'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$tasksBefore = Get-AegisTasks
$hasCoreDaemons = @($tasksBefore | Where-Object { $_.TaskName -in @('Guardian', 'Monitor', 'Watchdog') }).Count -ge 2
# 全新安装，或组件任务缺失（被清理/注册失败）时自动重新部署
$isFresh = (-not (Test-Path $tolerance)) -or (-not $hasCoreDaemons)

if ($isFresh -or $ForceDeploy) {
    Warn ($(if ($isFresh) { '检测到全新安装' } else { 'ForceDeploy：强制重新部署' }) + ' → 执行 Deploy-All.ps1')
    # 备份会被覆盖的数据文件
    $bk = Join-Path $logDir ('predeploy_' + $stamp)
    New-Item -ItemType Directory -Path $bk -Force | Out-Null
    foreach ($f in $tolerance, $loadImmunity) {
        if (Test-Path $f) { Copy-Item $f (Join-Path $bk (Split-Path $f -Leaf)) -Force }
    }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $deploy 2>&1 | Select-Object -Last 12 | ForEach-Object { Write-Host ('    ' + $_) }
    # 恢复白名单与加载库（避免被嵌入版本覆盖）
    foreach ($f in $tolerance, $loadImmunity) {
        $src = Join-Path $bk (Split-Path $f -Leaf)
        if (Test-Path $src) { Copy-Item $src $f -Force }
    }
    Ok 'Deploy-All 完成（白名单与加载库已恢复）'
} else {
    Ok '已有安装，跳过覆盖式部署（如需重装加 -ForceDeploy）'
}

# 以仓库为准回填 computer\ 组件：Deploy-All 用的是内嵌副本，可能落后于仓库版本
$canonSrc = Split-Path -Parent $PSCommandPath
if ($canonSrc -and (Test-Path -LiteralPath (Join-Path $canonSrc 'computer')) -and
    ([System.IO.Path]::GetFullPath($canonSrc).TrimEnd('\') -ne [System.IO.Path]::GetFullPath($root).TrimEnd('\'))) {
    $rc = Start-Process -FilePath 'robocopy.exe' -ArgumentList @(
        (Join-Path $canonSrc 'computer'), (Join-Path $root 'computer'),
        '/E', '/NFL', '/NDL', '/NJH', '/NJS', '/R:1', '/W:1',
        '/XF', 'immune-tolerance.json', 'auto-respond.local.json'
    ) -Wait -PassThru -NoNewWindow
    if ($rc.ExitCode -ge 8) { Warn ('组件回填异常（robocopy ' + $rc.ExitCode + '），继续使用现有版本') }
    else { Ok '组件已按仓库版本回填（computer\）' }
}

# 补齐 Sysmon（Deploy-All 只部署用户态组件，不负责 Sysmon）
$null = Ensure-Sysmon -Root $root

# 补齐缺失的任务（口径覆盖 Aegis* 与 Deploy-All 注册的无前缀组件任务）
$tasks = Get-AegisTasks
if ($tasks.Count -lt 8) {
    foreach ($reg in 'Register-SysmonTasks.ps1', 'Register-IntegrityTask.ps1') {
        $p = Join-Path $root ('computer\' + $reg)
        if (Test-Path $p) { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $p 2>&1 | Select-Object -Last 3 | ForEach-Object { Write-Host ('    ' + $_) } }
    }
    Ok '已尝试补齐计划任务'
}
if (-not (Get-Service WatchdogSvc -ErrorAction SilentlyContinue)) {
    Warn 'WatchdogSvc 未注册（服务级自愈不可用）；进程级 Watchdog 计划任务提供等效自愈'
} else { Ok 'WatchdogSvc 已注册' }

# ---------------- 2.5 原生防护编排 ----------------
$nativeScript = Join-Path $root 'computer\Enable-NativeProtection.ps1'
$nativeSummary = $null
if ($SkipNativeProtection) {
    Warn '已跳过原生防护编排（-SkipNativeProtection）'
} elseif (-not (Test-Path -LiteralPath $nativeScript)) {
    Warn ('未找到 ' + $nativeScript + '，跳过原生防护')
} else {
    $natArgs = @('-Apply', '-Json')
    if ($StrictNativeProtection) { $natArgs += '-Strict' }
    $natOut = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $nativeScript @natArgs 2>&1) | Out-String
    $jsonLine = ($natOut -split "`n" | Where-Object { $_ -match '^NATIVE-JSON:' } | Select-Object -Last 1)
    if ($jsonLine) { try { $nativeSummary = ($jsonLine -replace '^NATIVE-JSON:\s*', '') | ConvertFrom-Json } catch { } }
    foreach ($l in @($natOut -split "`n" | Where-Object { $_ -match '❌' } | Select-Object -First 3)) { Warn $l.Trim() }
    if ($nativeSummary -and -not $nativeSummary.skipped) { Ok '原生防护已编排（可用 -StrictNativeProtection 更严格）' }
}

# ---------------- 3. 验收 ----------------
Step '3/5 验收'

$daemonNames = @('Guardian.ps1', 'PopupBlocker.ps1', 'Monitor.ps1', 'Watchdog')
$running = New-Object System.Collections.Generic.HashSet[string]
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
    $cmd = [string]$_.CommandLine
    foreach ($n in $daemonNames) { if ($cmd -match [regex]::Escape($n)) { [void]$running.Add($n) } }
}
Add-Check '守护进程' ($running.Count -ge 3) ($running.Count.ToString() + ' / 4 在线')

$tasks = Get-AegisTasks
Add-Check '计划任务' ($tasks.Count -ge 8) ($tasks.Count.ToString() + ' 个：' + (($tasks | ForEach-Object { $_.TaskName }) -join ', '))

$sysmon = Get-Service Sysmon64 -ErrorAction SilentlyContinue
Add-Check 'Sysmon 服务' ([bool]($sysmon -and $sysmon.Status -eq 'Running')) ($(if ($sysmon) { $sysmon.Status.ToString() } else { '未安装' }))

$st = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector -SelfTest 2>&1) | Out-String
$pass = ([regex]::Matches($st, '(?i)\bPASS\b')).Count
$fail = ([regex]::Matches($st, '(?i)\bFAIL\b')).Count
Add-Check '规则自测' ($fail -eq 0 -and $pass -ge 16) ($pass.ToString() + ' 通过 / ' + $fail.ToString() + ' 失败')

if (-not $SkipTests) {
    $once = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector -Once -Minutes 5 -Quiet 2>&1) | Out-String
    $statLine = ($once -split "`n" | Where-Object { $_ -match '统计' } | Select-Object -First 1)
    Add-Check '检测可运行' ([bool]$statLine) ($(if ($statLine) { $statLine.Trim() } else { '无统计输出' }))

    $pester = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tests\Run-Tests.ps1') 2>&1) | Out-String
    $resLine = ($pester -split "`n" | Where-Object { $_ -match '结果：' } | Select-Object -First 1)
    Add-Check 'Pester 回归' ([bool]($resLine -and $resLine -match '失败 0')) ($(if ($resLine) { $resLine.Trim() } else { '未执行' }))
} else {
    $report.Add([pscustomobject]@{ 检查项 = '检测 / Pester'; 结果 = 'SKIP'; 证据 = '-SkipTests' })
    Warn '已跳过检测与 Pester（-SkipTests）'
}

# 自保护巡检：先跑一次自愈，等 8 秒后复核（守护进程拉起需要一点时间）
$wd = Join-Path $root 'computer\Watchdog.ps1'
if (Test-Path -LiteralPath $wd) {
    $null = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $wd 2>&1)
    Start-Sleep -Seconds 8
    $wdOut = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $wd 2>&1) | Out-String
    $wdLine = ($wdOut -split "`n" | Where-Object { $_ -match '自保护巡检' } | Select-Object -Last 1)
    Add-Check '自保护巡检' ([bool]($wdLine -and $wdLine.Trim() -match '异常 0 项')) ($(if ($wdLine) { $wdLine.Trim() } else { '无汇总输出' }))
} else {
    $report.Add([pscustomobject]@{ 检查项 = '自保护巡检'; 结果 = 'SKIP'; 证据 = '缺少 Watchdog.ps1' })
    Warn '缺少 computer\Watchdog.ps1，跳过自保护巡检'
}

# 原生防护：脚本已执行则按 ASR 生效条数判定，否则记 SKIP（不阻断安装）
if ($nativeSummary) {
    if ($nativeSummary.skipped) {
        $report.Add([pscustomobject]@{ 检查项 = '原生防护'; 结果 = 'SKIP'; 证据 = [string]$nativeSummary.reason })
        Warn ('原生防护跳过：' + $nativeSummary.reason)
    } else {
        $natEv = 'ASR ' + $nativeSummary.asr_active + '/' + $nativeSummary.asr_target + ' 拦截；PUA=' + $nativeSummary.pua + '；云保护=' + $nativeSummary.cloud + '；受控文件夹=' + $nativeSummary.cfa + '；网络保护=' + $nativeSummary.network
        Add-Check '原生防护' ([bool]$nativeSummary.ok -and ([int]$nativeSummary.asr_active -ge [int]$nativeSummary.asr_target)) $natEv
    }
} else {
    $report.Add([pscustomobject]@{ 检查项 = '原生防护'; 结果 = 'SKIP'; 证据 = $(if ($SkipNativeProtection) { '-SkipNativeProtection' } else { '未执行' }) })
    Warn '原生防护未执行（用户态检测能力不受影响）'
}

$sbom = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\New-Sbom.ps1') -Mode Verify 2>&1) | Out-String
Add-Check 'SBOM 完整性' ($sbom -match '✓ 完整性校验通过') ($(($sbom -split "`n" | Where-Object { $_ -match '一致|篡改|缺失' } | ForEach-Object { $_.Trim() }) -join ' / '))

$portOpen = $false
try {
    $cli = New-Object System.Net.Sockets.TcpClient
    $cli.Connect('127.0.0.1', 8808)
    $portOpen = $cli.Connected
    $cli.Close()
} catch { }
$consoleBat = Join-Path $root 'web\启动控制台.bat'
Add-Check '控制台' ($portOpen -or (Test-Path $consoleBat)) ($(if ($portOpen) { '127.0.0.1:8808 已监听' } else { '未运行，可用 web\启动控制台.bat 启动' }))

# ---------------- 4. 报告 ----------------
Step '4/5 验收报告'
$failed = @($report | Where-Object { $_.结果 -eq 'FAIL' })
Write-Host ''
Write-Host ('  ' + ('-' * 62))
foreach ($r in $report) {
    $color = switch ($r.结果) { 'PASS' { 'Green' } 'SKIP' { 'DarkGray' } default { 'Red' } }
    Write-Host ('  ' + $r.结果.PadRight(5) + $r.检查项.PadRight(14) + $r.证据) -ForegroundColor $color
}
Write-Host ('  ' + ('-' * 62))

# 落盘报告
$md = @()
$md += '# Aegis-Immune 安装验收报告'
$md += ''
$md += '- 时间：' + (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
$md += '- 主机：' + $env:COMPUTERNAME + ' / ' + [Environment]::OSVersion.VersionString
$md += '- 路径：' + $root
$md += '- 结果：' + $(if ($failed.Count -eq 0) { '全部通过' } else { $failed.Count.ToString() + ' 项失败' })
$md += ''
$md += '| 检查项 | 结果 | 证据 |'
$md += '| :--- | :--- | :--- |'
foreach ($r in $report) { $md += ('| ' + $r.检查项 + ' | ' + $r.结果 + ' | ' + ($r.证据 -replace '\|', '/') + ' |') }
$reportPath = Join-Path 'C:\Logs' 'INSTALL-REPORT.md'
[System.IO.File]::WriteAllText($reportPath, ($md -join "`r`n"), (New-Object System.Text.UTF8Encoding($true)))
Write-Host ''
Write-Host ('  报告已写入：' + $reportPath)

# ---------------- 5. 收尾 ----------------
Step '5/5 收尾'
if ($failed.Count -eq 0) {
    Ok '安装完成，全部验收通过'
    if ($OpenConsole) {
        if (Test-Path $consoleBat) { Start-Process -FilePath $consoleBat -ErrorAction SilentlyContinue; Ok '已打开控制台' }
    }
    Write-Host ''
    Write-Host '  下一步：' -ForegroundColor Gray
    Write-Host '    · 打开控制台：C:\Ops\web\启动控制台.bat' -ForegroundColor White
    Write-Host '    · 看使用指南：C:\Ops\dist\materials\Aegis-Immune-使用指南.pdf' -ForegroundColor White
    Write-Host '    · 给 AI 的说明：C:\Ops\AGENTS.md' -ForegroundColor White
    Write-Host '    · 更严原生防护：C:\Ops\computer\Enable-NativeProtection.ps1 -Strict -Apply' -ForegroundColor White
    Write-Host '    · 回滚原生防护：C:\Ops\computer\Enable-NativeProtection.ps1 -Revert -Apply' -ForegroundColor White
    exit 0
} else {
    Bad ('有 ' + $failed.Count + ' 项未通过，请按 AGENTS.md 第 5 节「故障树」排查')
    Write-Host ''
    Write-Host ('  失败项：' + (($failed | ForEach-Object { $_.检查项 }) -join '、')) -ForegroundColor Red
    exit 1
}
