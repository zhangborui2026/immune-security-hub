#Requires -Version 5.1
<#
.SYNOPSIS
    Atomic Red Team 风格的**安全技术验证**（默认干跑；-Apply 才执行）。

.DESCRIPTION
    在**本机隔离临时目录**（默认 %TEMP%\aegis-art-<时间戳>）内，用无害手法验证
    "Sysmon → Aegis" 的检测可见性：

      T1218.010  regsvr32 /i: 指向无害 DLL（默认用系统自带 zipfldr.dll 的无害 /i: 调用；
                 可用 -BenignDll 指定自备无害 DLL）
      T1053.005  创建测试计划任务（cmd.exe /c echo 标记），执行后立即删除
      T1059.001  PowerShell 编码命令（只 Write-Output 标记，不联网）

    安全约束：不联网、不下载、不落持久化、不执行真实恶意样本；计划任务在 finally 中删除；
    临时目录在 finally 中清理。**默认干跑**：只打印计划、不执行任何技术、不创建临时目录；
    只有显式 `-Apply` 才真正执行（应只在 VM 快照内做）。

    执行后会自动跑一次 `computer\Sysmon-Collector.ps1 -Once`，并在
    `C:\Logs\reports\art-validation-<时间戳>.md/json` 记录：每步命令、Sysmon 事件、
    Aegis 告警、命中规则、清理结果。

.PARAMETER Apply
    真正执行（默认不执行；只在 VM / 隔离环境使用）。

.PARAMETER DryRun
    显式干跑（与 -Apply 同时给出时以 -DryRun 优先；默认就是干跑）。

.PARAMETER WorkRoot
    隔离临时目录（默认 %TEMP%\aegis-art-<时间戳>）。-Apply 时必须位于 %TEMP% 下。

.PARAMETER ReportDir
    报告输出目录（默认 C:\Logs\reports）。

.PARAMETER BenignDll
    T1218.010 使用的无害 DLL（可选；必须存在且是 .dll）。缺省用系统自带 zipfldr.dll。

.PARAMETER WaitSeconds
    执行后等待 Sysmon 落盘的秒数（默认 8）。

.PARAMETER CollectMinutes
    触发 Aegis 检测器时的回溯窗口分钟数（默认 10）。

.PARAMETER Marker
    写入命令行的标记文本（默认 AEGIS_ART），用于在日志/告警里定位本次验证。

.PARAMETER KeepWorkDir
    保留隔离临时目录（默认删除）。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Invoke-ARTValidation.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Invoke-ARTValidation.ps1 -Apply

.NOTES
    本脚本只准备/执行"技术手法"，不使用也不下载任何真实恶意样本。
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$DryRun,
    [string]$WorkRoot = '',
    [string]$ReportDir = 'C:\Logs\reports',
    [string]$BenignDll = '',
    [int]$WaitSeconds = 8,
    [int]$CollectMinutes = 10,
    [string]$Marker = 'AEGIS_ART',
    [switch]$KeepWorkDir
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$script:IsApply = ($Apply -and -not $DryRun)
$script:StartedAt = Get-Date
$script:Stamp = $script:StartedAt.ToString('yyyyMMdd-HHmmss')
$script:RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script:Collector = Join-Path $script:RepoRoot 'computer\Sysmon-Collector.ps1'
$script:AlertFile = 'C:\Logs\Sysmon-Alerts.jsonl'
$script:Marker = $Marker
$script:TaskName = 'AegisART-T1053-' + $script:Stamp
$script:Results = [System.Collections.Generic.List[object]]::new()
$script:Errors = [System.Collections.Generic.List[string]]::new()

if ($WorkRoot) {
    $script:WorkRootFull = [System.IO.Path]::GetFullPath($WorkRoot)
} else {
    $script:WorkRootFull = Join-Path $env:TEMP ('aegis-art-' + $script:Stamp)
}

function Write-ValidationReports {
    param(
        [object[]]$Steps,
        [object]$Detection,
        [object]$Cleanup,
        [string]$Mode
    )
    if (-not $ReportDir) { return }
    try {
        if (-not (Test-Path -LiteralPath $ReportDir)) {
            New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
        }
    } catch {
        Write-Host ('创建报告目录失败：{0}' -f $_.Exception.Message) -ForegroundColor Yellow
        return
    }

    $finishedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $md = [System.Collections.Generic.List[string]]::new()
    $md.Add('# Aegis ART 技术验证报告')
    $md.Add('')
    $md.Add(('- 模式：**{0}**' -f $Mode))
    $md.Add(('- 开始：{0}' -f $script:StartedAt.ToString('yyyy-MM-dd HH:mm:ss')))
    $md.Add(('- 结束：{0}' -f $finishedAt))
    $md.Add(('- 主机：{0}    用户：{1}' -f $env:COMPUTERNAME, $env:USERNAME))
    $md.Add(('- 仓库：{0}' -f $script:RepoRoot))
    $md.Add(('- 隔离临时目录：{0}' -f $script:WorkRootFull))
    $md.Add(('- 标记：{0}' -f $script:Marker))
    $md.Add(('- 检测器：{0}' -f $script:Collector))
    $md.Add('')
    $md.Add('> 安全声明：全程无联网、无下载、无真实恶意样本、不落持久化；只使用无害技术手法。')
    $md.Add('')
    $md.Add('## 1. 执行计划 / 结果')
    $md.Add('')
    $md.Add('| 技术 | 说明 | 状态 | 预期 Sysmon | 预期 Aegis 规则 |')
    $md.Add('| :--- | :--- | :--- | :--- | :--- |')
    foreach ($s in @($Steps)) {
        $md.Add(('| {0} | {1} | {2} | {3} | {4} |' -f $s.id, $s.name, $s.status, $s.expected_sysmon, $s.expected_aegis))
    }
    $md.Add('')
    $md.Add('### 命令与输出')
    $md.Add('')
    foreach ($s in @($Steps)) {
        $md.Add(('#### {0} {1}' -f $s.id, $s.name))
        $md.Add('')
        $md.Add(('- 状态：{0}' -f $s.status))
        if ($s.skip_reason) { $md.Add(('- 跳过原因：{0}' -f $s.skip_reason)) }
        $md.Add('- 计划命令：')
        if ($s.commands -and @($s.commands).Count -gt 0) {
            foreach ($c in @($s.commands)) { $md.Add('  ```'); $md.Add('  ' + $c); $md.Add('  ```') }
        } else {
            $md.Add('  - （无）')
        }
        if ($s.output) {
            $md.Add('- 输出：')
            $md.Add('  ```')
            foreach ($line in ([string]$s.output) -split "`n") { $md.Add('  ' + $line) }
            $md.Add('  ```')
        }
        if ($s.error) { $md.Add(('- 错误：{0}' -f $s.error)) }
        $md.Add('')
    }
    $md.Add('## 2. 检测结果（Sysmon → Aegis）')
    $md.Add('')
    $collectorExitText = '（干跑未执行）'
    if ($null -ne $Detection.collector_exit) { $collectorExitText = [string]$Detection.collector_exit }
    $md.Add(('- Aegis 检测器退出码：{0}' -f $collectorExitText))
    $md.Add(('- 告警窗口：最近 {0} 分钟（含本次验证开始前 2 分钟）' -f $Detection.window_minutes))
    $md.Add(('- 窗口内告警数：**{0}**' -f $Detection.alerts_total))
    if ($Detection.note) { $md.Add(('- 说明：{0}' -f $Detection.note)) }
    if ($Detection.rule_counts -and $Detection.rule_counts.Count -gt 0) {
        $md.Add('- 规则命中：')
        foreach ($k in @($Detection.rule_counts.Keys | Sort-Object)) {
            $md.Add(('  - {0}: {1}' -f $k, $Detection.rule_counts.$k))
        }
    }
    $md.Add('')
    $md.Add('### 与本次验证相关的告警')
    $md.Add('')
    if ($Detection.matched_alerts -and @($Detection.matched_alerts).Count -gt 0) {
        $md.Add('| 时间 | 规则 | 规则名 | 进程/命令行/目标 |')
        $md.Add('| :--- | :--- | :--- | :--- |')
        foreach ($a in @($Detection.matched_alerts)) {
            $subject = (@([string]$a.image, [string]$a.cmdline, [string]$a.target, [string]$a.detail) | Where-Object { $_ }) -join ' / '
            $md.Add(('| {0} | {1} | {2} | {3} |' -f $a.ts, $a.rule, $a.rule_name, $subject))
        }
    } else {
        $md.Add('（窗口内没有匹配到本次标记的告警——可能是 Sysmon/白名单/时间窗原因，见第 4 节限制）')
    }
    $md.Add('')
    $md.Add('### Sysmon 相关事件')
    $md.Add('')
    if ($Detection.sysmon_events -and @($Detection.sysmon_events).Count -gt 0) {
        $md.Add('| 时间 | EID | 进程 | 命令行 / 目标 |')
        $md.Add('| :--- | :--- | :--- | :--- |')
        foreach ($e in @($Detection.sysmon_events)) {
            $subject = (@([string]$e.command_line, [string]$e.target) | Where-Object { $_ }) -join ' / '
            $md.Add(('| {0} | {1} | {2} | {3} |' -f $e.time, $e.event_id, $e.image, $subject))
        }
    } else {
        $md.Add('（没有抓到相关 Sysmon 事件：先确认 Sysmon 服务在运行、且配置采集 ProcessCreate/FileCreate）')
    }
    $md.Add('')
    $md.Add('## 3. 清理结果')
    $md.Add('')
    $md.Add(('- 测试计划任务 `{0}` 已删除：{1}' -f $script:TaskName, $Cleanup.task_deleted))
    $md.Add(('- 隔离临时目录已清理：{0}' -f $Cleanup.work_removed))
    if ($Cleanup.note) { $md.Add(('- 备注：{0}' -f $Cleanup.note)) }
    $md.Add('')
    $md.Add('## 4. 限制与说明')
    $md.Add('')
    $md.Add('- 本脚本只验证"真实攻击手法是否被看见"，**不验证查杀真实恶意样本**。')
    $md.Add('- 默认干跑；`-Apply` 的结果受 Sysmon 配置、白名单、告警时间窗影响。')
    $md.Add('- 预期待确认：T1218.010 → R14（代理执行）、T1053.005 → R4（持久化注册）、T1059.001 → R2（编码命令）。')
    $md.Add('- 未在真实 VM 内跑过本报告（除非报告模式为"执行（-Apply）"且来自 VM）。')
    $md.Add('')
    $mdPath = Join-Path $ReportDir ('art-validation-{0}.md' -f $script:Stamp)
    $jsonPath = Join-Path $ReportDir ('art-validation-{0}.json' -f $script:Stamp)

    $jsonObj = [pscustomobject]@{
        schema          = 'aegis-art-validation/v1'
        mode            = $Mode
        started_at      = $script:StartedAt.ToString('yyyy-MM-ddTHH:mm:ss')
        finished_at     = $finishedAt
        host            = $env:COMPUTERNAME
        user            = $env:USERNAME
        repo_root       = $script:RepoRoot
        marker          = $script:Marker
        work_root       = $script:WorkRootFull
        apply           = [bool]$script:IsApply
        benign_dll      = $script:t1218Dll
        benign_dll_mode = $script:t1218Mode
        steps           = @($Steps)
        detection       = $Detection
        cleanup         = $Cleanup
        limits          = @(
            '只验证技术手法的检测可见性，不使用真实恶意样本',
            '默认干跑；-Apply 应在 VM 快照内执行',
            '检测结果受 Sysmon 配置 / 免疫白名单 / 时间窗影响'
        )
    }
    [System.IO.File]::WriteAllText($mdPath, ($md -join "`n"), (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText($jsonPath, ($jsonObj | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ''
    Write-Host ('报告已写入：{0}' -f $mdPath) -ForegroundColor Cyan
    Write-Host ('            {0}' -f $jsonPath) -ForegroundColor Cyan
    $script:ReportPaths = @($mdPath, $jsonPath)
}

# ---------------------------------------------------------------- 1) 组装计划
$script:t1218Mode = 'system'
$script:t1218Dll = Join-Path $env:windir 'System32\zipfldr.dll'
$t1218Skip = ''
if ($BenignDll) {
    $benign = $null
    try { $benign = Get-Item -LiteralPath $BenignDll -ErrorAction Stop } catch { }
    if (-not $benign) {
        $t1218Skip = ('指定的 -BenignDll 不存在：{0}' -f $BenignDll)
    } elseif ($benign.Extension -ne '.dll') {
        $t1218Skip = ('-BenignDll 不是 .dll 文件：{0}' -f $BenignDll)
    } else {
        $script:t1218Dll = $benign.FullName
        $script:t1218Mode = 'user'
    }
}
if ($t1218Skip) {
    $t1218Commands = @()
} elseif ($script:t1218Mode -eq 'user') {
    $t1218Commands = @(('regsvr32.exe /s /i:{0}_T1218 "{1}"' -f $script:Marker, $script:t1218Dll))
} else {
    $t1218Commands = @(('regsvr32.exe /s /u /n /i:{0}_T1218 "{1}"' -f $script:Marker, $script:t1218Dll))
}

$script:TaskTime = (Get-Date).AddMinutes(10).ToString('HH:mm')
$script:TaskAction = 'cmd.exe /c echo ' + $script:Marker + '_T1053'
$t1053Commands = @(
    ('schtasks.exe /create /tn "{0}" /tr "{1}" /sc ONCE /st {2} /f' -f $script:TaskName, $script:TaskAction, $script:TaskTime),
    ('schtasks.exe /query /tn "{0}"' -f $script:TaskName),
    ('schtasks.exe /delete /tn "{0}" /f' -f $script:TaskName)
)

$script:t1059B64 = [Convert]::ToBase64String(
    [System.Text.Encoding]::Unicode.GetBytes(('Write-Output "{0}_T1059"' -f $script:Marker)))
$t1059Commands = @(('powershell.exe -NoProfile -NonInteractive -EncodedCommand {0}' -f $script:t1059B64))

$plan = @(
    [pscustomobject]@{
        id             = 'T1218.010'
        name           = 'regsvr32 代理执行（/i: 无害 DLL）'
        expected_sysmon = 'Sysmon EID 1（regsvr32.exe 进程创建）'
        expected_aegis = 'R14 代理执行（系统白名单程序）'
        commands       = $t1218Commands
        skip           = $t1218Skip
    },
    [pscustomobject]@{
        id             = 'T1053.005'
        name           = '计划任务创建（测试任务，执行后删除）'
        expected_sysmon = 'Sysmon EID 1（schtasks.exe 命令行含 /create）'
        expected_aegis = 'R4 持久化注册行为'
        commands       = $t1053Commands
        skip           = ''
    },
    [pscustomobject]@{
        id             = 'T1059.001'
        name           = 'PowerShell 编码命令（只打印标记）'
        expected_sysmon = 'Sysmon EID 1（powershell.exe 命令行含 -EncodedCommand）'
        expected_aegis = 'R2 编码或混淆的命令行'
        commands       = $t1059Commands
        skip           = ''
    }
)

# ---------------------------------------------------------------- 2) 打印计划
Write-Host ''
Write-Host '============================================================' -ForegroundColor Cyan
Write-Host '  Aegis ART 技术验证（Atomic Red Team 风格，默认干跑）' -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor Cyan
$modeText = '干跑（未执行任何技术）'
if ($script:IsApply) { $modeText = '执行（-Apply）' }
Write-Host ('  模式：{0}' -f $modeText) -ForegroundColor $(if ($script:IsApply) { 'Yellow' } else { 'Cyan' })
Write-Host ('  时间：{0}    主机：{1}' -f $script:StartedAt.ToString('yyyy-MM-dd HH:mm:ss'), $env:COMPUTERNAME)
Write-Host ('  隔离目录：{0}' -f $script:WorkRootFull)
Write-Host ('             （干跑不创建；-Apply 才创建，且必须位于 %TEMP% 下）')
Write-Host ('  报告目录：{0}' -f $ReportDir)
Write-Host ('  标记文本：{0}' -f $script:Marker)
Write-Host ''
Write-Host '验证计划：' -ForegroundColor White
foreach ($p in $plan) {
    $tag = '[计划]'
    $tagColor = 'Cyan'
    if ($p.skip) { $tag = '[跳过]'; $tagColor = 'Yellow' }
    Write-Host ('  {0} {1}  {2}' -f $tag, $p.id, $p.name) -ForegroundColor $tagColor
    if ($p.skip) {
        Write-Host ('        跳过原因：{0}' -f $p.skip) -ForegroundColor Yellow
    } else {
        foreach ($c in @($p.commands)) { Write-Host ('        $ ' + $c) -ForegroundColor DarkGray }
    }
    Write-Host ('        预期 Sysmon：{0}' -f $p.expected_sysmon) -ForegroundColor DarkGray
    Write-Host ('        预期 Aegis ：{0}' -f $p.expected_aegis) -ForegroundColor DarkGray
}

# ---------------------------------------------------------------- 3) 干跑分支
if (-not $script:IsApply) {
    foreach ($p in $plan) {
        $item = [pscustomobject]@{
            id             = $p.id
            name           = $p.name
            expected_sysmon = $p.expected_sysmon
            expected_aegis = $p.expected_aegis
            commands       = @($p.commands)
            status         = $(if ($p.skip) { 'skipped' } else { 'dry-run' })
            skip_reason    = $p.skip
            exit_code      = $null
            output         = ''
            error          = ''
        }
        $script:Results.Add($item) | Out-Null
    }
    $cleanupDry = [pscustomobject]@{
        task_deleted = $false
        work_removed = $false
        note         = '干跑：未创建任务、未创建临时目录，无需清理'
    }
    $detectionDry = [pscustomobject]@{
        collector_exit  = $null
        window_minutes  = $CollectMinutes
        alerts_total    = 0
        rule_counts     = @{}
        matched_alerts  = @()
        sysmon_events   = @()
        note            = '干跑未执行技术，未触发检测；如需真实检测结果请用 -Apply（仅 VM）'
    }
    Write-ValidationReports -Steps $script:Results -Detection $detectionDry -Cleanup $cleanupDry -Mode '干跑（-DryRun，未执行）'
    Write-Host ''
    Write-Host '干跑完成：未执行任何技术、未创建计划任务、未创建临时目录。' -ForegroundColor Green
    Write-Host '要真正验证（仅限 VM 快照内）：powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Invoke-ARTValidation.ps1 -Apply' -ForegroundColor Yellow
    Write-Host ''
    exit 0
}

# ---------------------------------------------------------------- 4) 执行分支（-Apply）
Write-Host ''
Write-Host '!!! 执行模式：将运行 3 个无害技术（不联网、不下载、不落持久化）' -ForegroundColor Yellow
Write-Host '!!! 只应在 VM 快照内运行；执行后请按生成的报告核对告警与清理结果' -ForegroundColor Yellow

$tempPrefix = [System.IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\'
if (-not $script:WorkRootFull.StartsWith($tempPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Host ('拒绝执行：-Apply 的 WorkRoot 必须位于 %TEMP% 下（当前：{0}）' -f $script:WorkRootFull) -ForegroundColor Red
    exit 1
}
$vmModel = ''
try { $vmModel = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Model } catch { }
if ($vmModel -notmatch 'Virtual Machine|VirtualBox|VMware|KVM|QEMU') {
    Write-Host ('警告：当前疑似物理机（Model={0}），建议只在 VM 内用 -Apply' -f $vmModel) -ForegroundColor Yellow
}
$sysmonSvc = Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $sysmonSvc -or $sysmonSvc.Status -ne 'Running') {
    Write-Host '警告：Sysmon 未运行，检测结果可能为空' -ForegroundColor Yellow
}

function Invoke-Step {
    param([pscustomobject]$Plan, [scriptblock]$Body)
    $entry = [pscustomobject]@{
        id             = $Plan.id
        name           = $Plan.name
        expected_sysmon = $Plan.expected_sysmon
        expected_aegis = $Plan.expected_aegis
        commands       = @($Plan.commands)
        status         = ''
        skip_reason    = $Plan.skip
        exit_code      = $null
        output         = ''
        error          = ''
    }
    if ($Plan.skip) {
        $entry.status = 'skipped'
        $script:Results.Add($entry) | Out-Null
        Write-Host ('  [跳过] {0}：{1}' -f $Plan.id, $Plan.skip) -ForegroundColor Yellow
        return
    }
    Write-Host ('  [执行] {0} {1} ...' -f $Plan.id, $Plan.name) -ForegroundColor Yellow
    try {
        $out = & $Body 2>&1
        $entry.exit_code = $LASTEXITCODE
        $entry.output = (($out | ForEach-Object { [string]$_ }) -join "`n")
        $entry.status = 'executed'
    } catch {
        $entry.error = $_.Exception.Message
        $entry.exit_code = $LASTEXITCODE
        $entry.status = 'error'
        $script:Errors.Add(('{0}: {1}' -f $Plan.id, $entry.error)) | Out-Null
    }
    $script:Results.Add($entry) | Out-Null
    Write-Host ('     状态：{0}' -f $entry.status) -ForegroundColor $(if ($entry.status -eq 'error') { 'Red' } else { 'Green' })
}

function Remove-TestTask {
    & schtasks.exe /delete /tn $script:TaskName /f 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { return $true }
    return $false
}

$cleanup = [pscustomobject]@{
    task_deleted = $false
    work_removed = $false
    note         = ''
}
$detection = [pscustomobject]@{
    collector_exit = $null
    window_minutes = $CollectMinutes
    alerts_total   = 0
    rule_counts    = @{}
    matched_alerts = @()
    sysmon_events  = @()
    note           = ''
}

try {
    New-Item -ItemType Directory -Path $script:WorkRootFull -Force | Out-Null
    Write-Host ('隔离临时目录：{0}' -f $script:WorkRootFull) -ForegroundColor DarkGray

    Invoke-Step -Plan $plan[0] -Body {
        if ($script:t1218Mode -eq 'user') {
            & regsvr32.exe /s "/i:$($script:Marker)_T1218" $script:t1218Dll 2>&1 | Out-Null
        } else {
            & regsvr32.exe /s /u /n "/i:$($script:Marker)_T1218" $script:t1218Dll 2>&1 | Out-Null
        }
        $code = $LASTEXITCODE
        Write-Output ('regsvr32 exit={0}; dll={1}; mode={2}' -f $code, $script:t1218Dll, $script:t1218Mode)
    }

    Invoke-Step -Plan $plan[1] -Body {
        & schtasks.exe /delete /tn $script:TaskName /f 2>&1 | Out-Null
        & schtasks.exe /create /tn $script:TaskName /tr $script:TaskAction /sc ONCE /st $script:TaskTime /f 2>&1 | Out-Null
        $createCode = $LASTEXITCODE
        $query = (& schtasks.exe /query /tn $script:TaskName 2>&1 | Out-String).Trim()
        Write-Output ('schtasks create exit={0}; query={1}' -f $createCode, ($query -replace "`r?`n", ' | '))
    }

    Invoke-Step -Plan $plan[2] -Body {
        $out = & powershell.exe -NoProfile -NonInteractive -EncodedCommand $script:t1059B64 2>&1
        $code = $LASTEXITCODE
        Write-Output ('powershell exit={0}; output={1}' -f $code, (($out | ForEach-Object { [string]$_ }) -join ' '))
    }

    if ($WaitSeconds -gt 0) {
        Write-Host ('等待 Sysmon 落盘 {0} 秒 ...' -f $WaitSeconds) -ForegroundColor DarkGray
        Start-Sleep -Seconds $WaitSeconds
    }

    # 触发 Aegis 检测器，抓告警
    if (Test-Path -LiteralPath $script:Collector) {
        Write-Host ('触发 Aegis 检测器：-Once -Minutes {0} ...' -f $CollectMinutes) -ForegroundColor DarkGray
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script:Collector -Once -Minutes $CollectMinutes -Quiet 2>&1 | Out-Null
        $detection.collector_exit = $LASTEXITCODE
    } else {
        $detection.note = '找不到 computer\Sysmon-Collector.ps1，未能触发检测器'
        Write-Host ('警告：{0}' -f $detection.note) -ForegroundColor Yellow
    }

    # 读取时间窗内的 Aegis 告警
    $since = $script:StartedAt.AddMinutes(-2)
    $alerts = @()
    if (Test-Path -LiteralPath $script:AlertFile) {
        try {
            $lines = Get-Content -LiteralPath $script:AlertFile -Encoding UTF8 -ErrorAction Stop
            foreach ($line in $lines) {
                if (-not $line.Trim()) { continue }
                try { $a = $line | ConvertFrom-Json } catch { continue }
                $ts = $null
                try { $ts = [datetime]$a.ts } catch { continue }
                if ($ts -ge $since) { $alerts += $a }
            }
        } catch {
            Write-Host ('读取告警文件失败：{0}' -f $_.Exception.Message) -ForegroundColor Yellow
        }
    }
    $detection.alerts_total = $alerts.Count

    $ruleCounts = @{}
    $matched = @()
    foreach ($a in $alerts) {
        $rule = [string]$a.rule
        if ($rule) {
            if ($ruleCounts.ContainsKey($rule)) { $ruleCounts[$rule] = [int]$ruleCounts[$rule] + 1 }
            else { $ruleCounts[$rule] = 1 }
        }
        $hay = (@([string]$a.cmdline, [string]$a.image, [string]$a.target, [string]$a.detail) -join ' ')
        if (($hay -match 'regsvr32') -or ($hay -match 'schtasks') -or
            ($hay -match 'EncodedCommand') -or $hay.Contains($script:Marker) -or $hay.Contains($script:TaskName)) {
            $matched += $a
        }
    }
    $detection.rule_counts = $ruleCounts
    $detection.matched_alerts = $matched

    # 读取 Sysmon 相关事件
    $sysmonEvents = @()
    try {
        $records = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 600 -ErrorAction Stop
        foreach ($rec in $records) {
            if ($rec.TimeCreated -lt $since) { continue }
            if (@(1, 11, 13) -notcontains $rec.Id) { continue }
            $data = @{}
            try {
                [xml]$xml = $rec.ToXml()
                foreach ($d in $xml.Event.EventData.Data) { $data[[string]$d.Name] = [string]$d.'#text' }
            } catch { }
            $hay = (@($data.Values) -join ' ') + ' ' + [string]$rec.Message
            if (($hay -match 'regsvr32') -or ($hay -match 'schtasks') -or ($hay -match 'EncodedCommand') -or
                $hay.Contains($script:Marker) -or $hay.Contains($script:TaskName)) {
                $sysmonEvents += [pscustomobject]@{
                    event_id     = $rec.Id
                    time         = $rec.TimeCreated.ToString('yyyy-MM-ddTHH:mm:ss')
                    image        = [string]$data['Image']
                    command_line = [string]$data['CommandLine']
                    target       = ([string]$data['TargetFilename'] + [string]$data['TargetObject']).Trim()
                }
            }
        }
    } catch {
        $detection.note = ($detection.note + ' 读取 Sysmon 事件失败：' + $_.Exception.Message).Trim()
    }
    $detection.sysmon_events = $sysmonEvents

    Write-Host ''
    Write-Host ('检测结果：窗口内告警 {0} 条；与本次验证相关 {1} 条；相关 Sysmon 事件 {2} 条' -f `
            $detection.alerts_total, $matched.Count, $sysmonEvents.Count) -ForegroundColor Cyan
    foreach ($k in @($ruleCounts.Keys | Sort-Object)) {
        Write-Host ('  规则 {0}: {1} 条' -f $k, $ruleCounts[$k]) -ForegroundColor DarkGray
    }
}
finally {
    try { $cleanup.task_deleted = Remove-TestTask } catch { }
    if ($KeepWorkDir) {
        $cleanup.work_removed = $false
        $cleanup.note = ('保留临时目录（-KeepWorkDir）：{0}' -f $script:WorkRootFull)
        Write-Host ('保留临时目录：{0}' -f $script:WorkRootFull) -ForegroundColor Yellow
    } else {
        try {
            if (Test-Path -LiteralPath $script:WorkRootFull) {
                Remove-Item -LiteralPath $script:WorkRootFull -Recurse -Force -ErrorAction Stop
            }
            $cleanup.work_removed = $true
        } catch {
            $cleanup.note = ('清理临时目录失败：{0}' -f $_.Exception.Message)
            Write-Host ('警告：{0}' -f $cleanup.note) -ForegroundColor Yellow
        }
    }
    Write-Host ('清理：计划任务已删除={0}；临时目录已清理={1}' -f $cleanup.task_deleted, $cleanup.work_removed) -ForegroundColor DarkGray
}

Write-ValidationReports -Steps $script:Results -Detection $detection -Cleanup $cleanup -Mode '执行（-Apply）'
Write-Host ''
if ($script:Errors.Count -gt 0) {
    Write-Host ('执行完成但有 {0} 个错误，请查看报告' -f $script:Errors.Count) -ForegroundColor Yellow
    exit 1
}
Write-Host '执行完成。请核对报告中的告警/清理结果；如不需要，按快照回滚。' -ForegroundColor Green
exit 0
