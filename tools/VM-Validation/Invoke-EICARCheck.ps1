#Requires -Version 5.1
<#
.SYNOPSIS
    EICAR 标准测试串验证（**非恶意**；默认干跑，-Apply 才落文件；绝不执行样本）。

.DESCRIPTION
    EICAR 测试串是反病毒行业的**标准无害测试文件**（不是病毒，不含可执行代码），
    用于验证杀毒软件是否在工作。本脚本用它验证：

      1. Windows Defender 是否能检出/隔离 EICAR（看检测结果与文件是否消失）；
      2. Sysmon 是否记录了该文件的 FileCreate（EID 11）；
      3. Aegis 检测器是否能看到对应事件（EICAR 本身不是恶意行为，Aegis 规则
         **通常不会告警**——这是预期结果，不是失败）。

    安全约束：
      - 默认干跑：只打印计划，**不写任何 EICAR 文件**；
      - -Apply 只在隔离临时目录写 EICAR 文件，**从不执行它**；
      - 测试后删除文件（Defender 可能已先隔离）；不清理 Defender 的检测历史；
      - 只应在 VM / 隔离环境使用，不要在生产机 -Apply。

.PARAMETER Apply
    真正落一个 EICAR 文件并观察检测（默认不执行）。

.PARAMETER DryRun
    显式干跑（与 -Apply 同时给出时以 -DryRun 优先）。

.PARAMETER WorkRoot
    隔离临时目录（默认 %TEMP%\aegis-eicar-<时间戳>）。-Apply 时必须位于 %TEMP% 下。

.PARAMETER ReportDir
    报告输出目录（默认 C:\Logs\reports）。

.PARAMETER TimeoutSeconds
    等待 Defender 检出/隔离的秒数（默认 20）。

.PARAMETER CollectMinutes
    触发 Aegis 检测器时的回溯窗口分钟数（默认 10）。

.PARAMETER KeepFile
    保留 EICAR 文件（默认删除；只允许在隔离 VM 内使用）。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Invoke-EICARCheck.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Invoke-EICARCheck.ps1 -Apply

.NOTES
    本脚本不使用、不下载、不执行任何真实恶意样本。
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$DryRun,
    [string]$WorkRoot = '',
    [string]$ReportDir = 'C:\Logs\reports',
    [int]$TimeoutSeconds = 20,
    [int]$CollectMinutes = 10,
    [switch]$KeepFile
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$script:IsApply = ($Apply -and -not $DryRun)
$script:StartedAt = Get-Date
$script:Stamp = $script:StartedAt.ToString('yyyyMMdd-HHmmss')
$script:RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script:Collector = Join-Path $script:RepoRoot 'computer\Sysmon-Collector.ps1'
$script:AlertFile = 'C:\Logs\Sysmon-Alerts.jsonl'

if ($WorkRoot) {
    $script:WorkRootFull = [System.IO.Path]::GetFullPath($WorkRoot)
} else {
    $script:WorkRootFull = Join-Path $env:TEMP ('aegis-eicar-' + $script:Stamp)
}
$script:EicarPath = Join-Path $script:WorkRootFull 'eicar-test.com'

# EICAR 标准测试串：分段拼接，避免本文件本身被静态扫描误判（这不是恶意代码）
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}' + '$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'

function Write-EicarReport {
    param([object]$Info, [string]$Mode)
    if (-not $ReportDir) { return }
    try {
        if (-not (Test-Path -LiteralPath $ReportDir)) {
            New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
        }
    } catch {
        Write-Host ('创建报告目录失败：{0}' -f $_.Exception.Message) -ForegroundColor Yellow
        return
    }
    $finishedAt = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    $md = [System.Collections.Generic.List[string]]::new()
    $md.Add('# Aegis EICAR 可见性检查报告')
    $md.Add('')
    $md.Add(('- 模式：**{0}**' -f $Mode))
    $md.Add(('- 开始：{0}' -f $script:StartedAt.ToString('yyyy-MM-dd HH:mm:ss')))
    $md.Add(('- 结束：{0}' -f $finishedAt))
    $md.Add(('- 主机：{0}' -f $env:COMPUTERNAME))
    $md.Add(('- 目标文件：{0}' -f $script:EicarPath))
    $md.Add('')
    $md.Add('> 安全声明：EICAR 是反病毒行业标准无害测试串，不是病毒；本脚本只写文件做检测可见性验证，**从不执行它**。')
    $md.Add('')
    $md.Add('## 1. Defender')
    $md.Add('')
    $md.Add(('- Defender 可用：{0}' -f $Info.defender_available))
    $md.Add(('- Defender 状态：{0}' -f $Info.defender_status))
    $md.Add(('- 是否落文件：{0}' -f $Info.file_written))
    $md.Add(('- 是否检出：**{0}**（依据：{1}）' -f $Info.detected, $Info.detection_source))
    if ($Info.detection_names) { $md.Add(('- 检测名：{0}' -f (($Info.detection_names) -join ', '))) }
    $md.Add('')
    $md.Add('## 2. Sysmon / Aegis 可见性')
    $md.Add('')
    $md.Add(('- Sysmon 相关事件数：{0}' -f @($Info.sysmon_events).Count))
    if (@($Info.sysmon_events).Count -gt 0) {
        $md.Add('')
        $md.Add('| 时间 | EID | 进程 | 目标 |')
        $md.Add('| :--- | :--- | :--- | :--- |')
        foreach ($e in @($Info.sysmon_events)) {
            $md.Add(('| {0} | {1} | {2} | {3} |' -f $e.time, $e.event_id, $e.image, $e.target))
        }
    }
    $md.Add('')
    $md.Add(('- Aegis 检测器退出码：{0}' -f $Info.collector_exit))
    $md.Add(('- 窗口内相关告警数：{0}' -f @($Info.matched_alerts).Count))
    if (@($Info.matched_alerts).Count -gt 0) {
        foreach ($a in @($Info.matched_alerts)) {
            $md.Add(('  - {0} {1}：{2}' -f $a.ts, $a.rule, $a.rule_name))
        }
    } else {
        $md.Add('  （预期：EICAR 只是文件创建，本身不是恶意行为，Aegis 规则通常不会告警）')
    }
    $md.Add('')
    $md.Add('## 3. 清理')
    $md.Add('')
    $md.Add(('- 文件仍存在：{0}' -f $Info.file_exists_after))
    $md.Add(('- 清理动作：{0}' -f $Info.cleanup))
    $md.Add(('- 备注：{0}' -f $Info.note))
    $md.Add('')
    $md.Add('## 4. 限制')
    $md.Add('')
    $md.Add('- 只验证"文件是否被 Defender 看见 / 被 Sysmon 记录"，不验证真实恶意样本查杀。')
    $md.Add('- 第三方杀软（如 360）接管时 Defender 可能不工作，结果以实际检测源为准。')
    $md.Add('- 不要在生产机 -Apply；不要在 VMware 共享目录/网络盘写 EICAR。')
    $md.Add('')
    $mdPath = Join-Path $ReportDir ('eicar-check-{0}.md' -f $script:Stamp)
    $jsonPath = Join-Path $ReportDir ('eicar-check-{0}.json' -f $script:Stamp)
    $jsonObj = [pscustomobject]@{
        schema         = 'aegis-eicar-check/v1'
        mode           = $Mode
        started_at     = $script:StartedAt.ToString('yyyy-MM-ddTHH:mm:ss')
        finished_at    = $finishedAt
        host           = $env:COMPUTERNAME
        eicar_path     = $script:EicarPath
        defender_available = $Info.defender_available
        defender_status    = $Info.defender_status
        file_written   = $Info.file_written
        detected       = $Info.detected
        detection_source = $Info.detection_source
        detection_names = @($Info.detection_names)
        sysmon_events  = @($Info.sysmon_events)
        collector_exit = $Info.collector_exit
        matched_alerts = @($Info.matched_alerts)
        file_exists_after = $Info.file_exists_after
        cleanup        = $Info.cleanup
        note           = $Info.note
        limits         = @(
            'EICAR 是无害标准测试串，不验证真实恶意样本',
            '第三方杀软接管时 Defender 可能不工作',
            '只应在 VM/隔离环境中 -Apply'
        )
    }
    [System.IO.File]::WriteAllText($mdPath, ($md -join "`n"), (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText($jsonPath, ($jsonObj | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ''
    Write-Host ('报告已写入：{0}' -f $mdPath) -ForegroundColor Cyan
    Write-Host ('            {0}' -f $jsonPath) -ForegroundColor Cyan
}

# ---------------------------------------------------------------- 打印计划
Write-Host ''
Write-Host '============================================================' -ForegroundColor Cyan
Write-Host '  Aegis EICAR 可见性检查（标准无害测试串，默认干跑）' -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor Cyan
$modeText = '干跑（未写任何文件）'
if ($script:IsApply) { $modeText = '执行（-Apply，写 EICAR 测试文件）' }
Write-Host ('  模式：{0}' -f $modeText) -ForegroundColor $(if ($script:IsApply) { 'Yellow' } else { 'Cyan' })
Write-Host ('  时间：{0}    主机：{1}' -f $script:StartedAt.ToString('yyyy-MM-dd HH:mm:ss'), $env:COMPUTERNAME)
Write-Host ('  目标文件：{0}' -f $script:EicarPath)
Write-Host '  说明：EICAR 是反病毒行业标准无害测试串（不是病毒），脚本只写文件做可见性验证，从不执行它。'
Write-Host ''
Write-Host '检查计划：' -ForegroundColor White
Write-Host '  1. 读取 Windows Defender 状态（Get-MpComputerStatus）。' -ForegroundColor DarkGray
Write-Host '  2. 在隔离临时目录写入 EICAR 测试文件（仅 -Apply）。' -ForegroundColor DarkGray
Write-Host '  3. 最多等待 N 秒，观察 Defender 是否检出/隔离 + Sysmon FileCreate（EID 11）。' -ForegroundColor DarkGray
Write-Host '  4. 触发 Aegis 检测器，记录窗口内相关告警（预期：无规则告警）。' -ForegroundColor DarkGray
Write-Host '  5. 删除测试文件（Defender 可能已先隔离），输出 eicar-check-*.md/json。' -ForegroundColor DarkGray
Write-Host ''

$info = [pscustomobject]@{
    defender_available = $false
    defender_status    = '未检查'
    file_written       = $false
    detected           = $false
    detection_source   = ''
    detection_names    = @()
    sysmon_events      = @()
    collector_exit     = $null
    matched_alerts     = @()
    file_exists_after  = $false
    cleanup            = '干跑：未写文件，无需清理'
    note               = ''
}

# ---------------------------------------------------------------- 干跑分支
if (-not $script:IsApply) {
    $info.note = '干跑：未写 EICAR 文件、未触发检测'
    Write-Host '干跑完成：未写任何文件、未执行任何样本。' -ForegroundColor Green
    Write-Host '要真正验证（仅限 VM/隔离环境）：powershell -ExecutionPolicy Bypass -File tools\VM-Validation\Invoke-EICARCheck.ps1 -Apply' -ForegroundColor Yellow
    Write-EicarReport -Info $info -Mode '干跑（-DryRun，未写文件）'
    exit 0
}

# ---------------------------------------------------------------- 执行分支（-Apply）
Write-Host '!!! 执行模式：只写一个 EICAR 测试文件（无害），从不执行它；仅限 VM/隔离环境' -ForegroundColor Yellow
$tempPrefix = [System.IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\'
if (-not $script:WorkRootFull.StartsWith($tempPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Host ('拒绝执行：-Apply 的 WorkRoot 必须位于 %TEMP% 下（当前：{0}）' -f $script:WorkRootFull) -ForegroundColor Red
    exit 1
}

$defenderStatus = $null
try { $defenderStatus = Get-MpComputerStatus -ErrorAction Stop } catch { }
if ($defenderStatus) {
    $info.defender_available = [bool]$defenderStatus.AntivirusEnabled
    $info.defender_status = ('AntivirusEnabled={0}; RealTimeProtectionEnabled={1}; AntivirusSignatureVersion={2}' -f `
            $defenderStatus.AntivirusEnabled, $defenderStatus.RealTimeProtectionEnabled, $defenderStatus.AntivirusSignatureVersion)
    Write-Host ('Defender：{0}' -f $info.defender_status) -ForegroundColor DarkGray
} else {
    $info.defender_status = 'Get-MpComputerStatus 不可用（可能被第三方杀软接管或未安装 Defender）'
    Write-Host ('Defender：{0}' -f $info.defender_status) -ForegroundColor Yellow
}

$written = $false
$detectionNames = @()
try {
    New-Item -ItemType Directory -Path $script:WorkRootFull -Force | Out-Null
    [System.IO.File]::WriteAllText($script:EicarPath, $eicar, [System.Text.Encoding]::ASCII)
    $written = $true
    $info.file_written = $true
    Write-Host ('已写入 EICAR 测试文件：{0}（{1} 字节）' -f $script:EicarPath, (Get-Item -LiteralPath $script:EicarPath).Length) -ForegroundColor DarkGray

    $deadline = (Get-Date).AddSeconds([math]::Max(1, $TimeoutSeconds))
    $detected = $false
    $source = ''
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 1
        if (-not (Test-Path -LiteralPath $script:EicarPath)) {
            $detected = $true
            $source = '文件已消失（Defender 实时防护已隔离/删除）'
            break
        }
        try {
            $hits = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object {
                    $_.InitialDetectionTime -ge $script:StartedAt.AddMinutes(-1)
                })
            if ($hits.Count -gt 0) {
                $detected = $true
                $source = ('Get-MpThreatDetection 命中 {0} 条' -f $hits.Count)
                foreach ($h in $hits) { $detectionNames += [string]$h.ThreatID }
                break
            }
        } catch { }
    }
    $info.detected = $detected
    $info.detection_source = $source
    $info.detection_names = $detectionNames
    if ($detected) {
        Write-Host ('Defender 已检出 EICAR：{0}' -f $source) -ForegroundColor Green
    } else {
        Write-Host ('未在 {0} 秒内观察到 Defender 检出（可能被第三方杀软接管/实时防护关闭）' -f $TimeoutSeconds) -ForegroundColor Yellow
    }

    # Sysmon FileCreate 可见性
    $sysmonEvents = @()
    try {
        $records = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 500 -ErrorAction Stop
        foreach ($rec in $records) {
            if ($rec.TimeCreated -lt $script:StartedAt.AddMinutes(-1)) { continue }
            if ($rec.Id -ne 11) { continue }
            $data = @{}
            try {
                [xml]$xml = $rec.ToXml()
                foreach ($d in $xml.Event.EventData.Data) { $data[[string]$d.Name] = [string]$d.'#text' }
            } catch { }
            $target = [string]$data['TargetFilename']
            if ($target -and $target.ToLower().Contains('eicar')) {
                $sysmonEvents += [pscustomobject]@{
                    event_id = $rec.Id
                    time     = $rec.TimeCreated.ToString('yyyy-MM-ddTHH:mm:ss')
                    image    = [string]$data['Image']
                    target   = $target
                }
            }
        }
    } catch {
        $info.note = ($info.note + ' 读取 Sysmon 失败：' + $_.Exception.Message).Trim()
    }
    $info.sysmon_events = $sysmonEvents
    Write-Host ('Sysmon FileCreate 相关事件：{0} 条' -f $sysmonEvents.Count) -ForegroundColor DarkGray

    # Aegis 检测器 + 告警
    if (Test-Path -LiteralPath $script:Collector) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script:Collector -Once -Minutes $CollectMinutes -Quiet 2>&1 | Out-Null
        $info.collector_exit = $LASTEXITCODE
        $matched = @()
        if (Test-Path -LiteralPath $script:AlertFile) {
            $since = $script:StartedAt.AddMinutes(-2)
            try {
                $lines = Get-Content -LiteralPath $script:AlertFile -Encoding UTF8 -ErrorAction Stop
                foreach ($line in $lines) {
                    if (-not $line.Trim()) { continue }
                    try { $a = $line | ConvertFrom-Json } catch { continue }
                    $ts = $null
                    try { $ts = [datetime]$a.ts } catch { continue }
                    if ($ts -lt $since) { continue }
                    $hay = (@([string]$a.cmdline, [string]$a.image, [string]$a.target, [string]$a.detail) -join ' ')
                    if ($hay.ToLower().Contains('eicar')) { $matched += $a }
                }
            } catch { }
        }
        $info.matched_alerts = $matched
        Write-Host ('Aegis 窗口内相关告警：{0} 条（预期为 0：EICAR 只是文件创建，不是恶意行为）' -f $matched.Count) -ForegroundColor DarkGray
    } else {
        $info.note = ($info.note + ' 找不到 Aegis 检测器').Trim()
    }
}
finally {
    $info.file_exists_after = (Test-Path -LiteralPath $script:EicarPath)
    if ($KeepFile) {
        $info.cleanup = '保留 EICAR 文件（-KeepFile，仅限隔离 VM）'
        Write-Host ('保留 EICAR 文件：{0}' -f $script:EicarPath) -ForegroundColor Yellow
    } else {
        try {
            if (Test-Path -LiteralPath $script:EicarPath) {
                Remove-Item -LiteralPath $script:EicarPath -Force -ErrorAction Stop
            }
            $info.cleanup = '已删除 EICAR 测试文件（Defender 可能已先隔离）'
        } catch {
            $info.cleanup = ('删除 EICAR 失败：{0}' -f $_.Exception.Message)
            Write-Host ('警告：{0}' -f $info.cleanup) -ForegroundColor Yellow
        }
        try {
            if (Test-Path -LiteralPath $script:WorkRootFull) {
                Remove-Item -LiteralPath $script:WorkRootFull -Recurse -Force -ErrorAction Stop
            }
        } catch { }
    }
    Write-Host ('清理：{0}' -f $info.cleanup) -ForegroundColor DarkGray
}

Write-EicarReport -Info $info -Mode '执行（-Apply）'
Write-Host ''
Write-Host ('结论：Defender 检出={0}；Sysmon 可见={1}；Aegis 相关告警={2}' -f `
        $info.detected, (@($info.sysmon_events).Count -gt 0), @($info.matched_alerts).Count) -ForegroundColor Green
exit 0
