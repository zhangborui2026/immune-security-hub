#Requires -Version 5.1
<#
.SYNOPSIS
    CIV 响应 —— 计算机免疫缺陷病毒的诊断与「先抚后剿」处置。
.DESCRIPTION
    关于查杀，本项目比不上专业杀软，所以不跟它打阵地战，只打它拆不掉的那一仗：
    **先把自身的免疫系统修回来，再谈清除。**

      敌进我退   关键免疫资产正在失效 / 还有活动攻击 → 冻结、限网、先修最关键的那一项
      敌驻我扰   毒株已驻留但无活动证据（潜伏期）   → 诱饵、监控点、把现场钉死
      敌疲我打   抚已执行且证据重复出现             → 才允许「剿」（清除持久化 + 隔离载荷）
      敌退我追   剿已执行                           → 残留扫描 + 写入免疫记忆

    三条硬约束（与 README「边界」一致）：
      1. 先抚后剿：首轮恒不产出剿动作（New-CIVPlan 在 Rounds=0 时只给抚）；
      2. 以抚为主：抚是修复自身免疫，可用 -Apply 自动；剿是破坏性动作，必须 -Confirm 剿；
      3. 以剿为柱：剿要同时满足「已抚 ≥1 轮 / 证据 ≥2 条 / 白名单健康 / 目标非禁区非系统目录」，
         任一不成立就退回抚，并在「不剿」里写明原因（可审查）。

    默认干跑：只打印计划与命令，不碰系统。-Apply 才执行；-Stage Eradicate 还需 -Confirm 剿。
.PARAMETER Stage
    Diagnose（默认，只诊断+出计划）/ Pacify（执行抚并记账）/ Eradicate（执行剿，再自动追残留）
.PARAMETER Apply
    真正执行（默认只打印将执行的命令）。
.PARAMETER Confirm
    Eradicate 的确认字，必须是「剿」。
.PARAMETER AlertsPath
    告警来源，默认 C:\Logs\Sysmon-Alerts.jsonl（本项目既有格式）。
.PARAMETER SimulateAlerts
    用指定文件代替真实告警（测试/复算用）。
.PARAMETER PosturePath
    用离线姿态快照（JSON）代替真实探测；不填则跑只读探针。
.PARAMETER DecideOnly
    只做判定，不探测、不执行（单元测试用）。
.PARAMETER LoadOnly
    只加载函数定义、不跑主流程（供 Pester 点源引用，写法与 Sysmon-Collector.ps1 一致）。
.PARAMETER StatePath
    记账文件（记录已抚轮数），默认 C:\Logs\CIV-state.json。
.EXAMPLE
    .\Invoke-CIVResponse.ps1
    .\Invoke-CIVResponse.ps1 -Stage Pacify -Apply
    .\Invoke-CIVResponse.ps1 -Stage Eradicate -Apply -Confirm 剿
#>
[CmdletBinding()]
param(
    [ValidateSet('Diagnose', 'Pacify', 'Eradicate')][string]$Stage = 'Diagnose',
    [switch]$Apply,
    [string]$Confirm = '',
    [string]$AlertsPath = 'C:\Logs\Sysmon-Alerts.jsonl',
    [string]$SimulateAlerts = '',
    [string]$PosturePath = '',
    [int]$WindowHours = 24,
    [int]$MaxPerRound = 3,
    [string]$StatePath = 'C:\Logs\CIV-state.json',
    [string]$OpsRoot = 'C:\Ops',
    [string]$QuarantineDir = 'C:\Ops\quarantine\civ',
    [string]$BackupDir = '',
    [switch]$RollbackEradication,
    [switch]$AutoEradicate,
    [switch]$DecideOnly,
    [switch]$LoadOnly,
    [switch]$Json
)
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$Signature = 'CIV 免疫缺陷响应 · 先抚后剿 · 以抚为主 · 以剿为柱'

# ── 免疫资产目录（与 core/civ.py 的 IMMUNE_ASSETS 一一对应）─────────────────
$script:Assets = @(
    @{ id = 'av-realtime'; name = '实时防护（恶意软件实时监控）'; layer = '适应性免疫层'; weight = 3; critical = $true; strain = 'C1'; repair = 'enable-av-realtime' }
    @{ id = 'av-signature'; name = '特征库与云保护'; layer = '适应性免疫层'; weight = 2; critical = $false; strain = 'C1'; repair = 'refresh-av-signature' }
    @{ id = 'sensor'; name = '行为探针（Sysmon）'; layer = '适应性免疫层'; weight = 3; critical = $true; strain = 'C2'; repair = 'restore-sensor' }
    @{ id = 'firewall'; name = '边界防火墙（三档 profile）'; layer = '屏障层'; weight = 2; critical = $true; strain = 'C4'; repair = 'restore-firewall' }
    @{ id = 'audit'; name = '审计策略（进程创建/登录）'; layer = '调节层'; weight = 2; critical = $false; strain = 'C3'; repair = 'restore-audit' }
    @{ id = 'log'; name = '日志通道与留存'; layer = '免疫记忆层'; weight = 2; critical = $true; strain = 'C3'; repair = 'restore-log' }
    @{ id = 'recovery'; name = '恢复能力（卷影/还原）'; layer = '免疫记忆层'; weight = 2; critical = $false; strain = 'C5'; repair = 'restore-recovery' }
    @{ id = 'integrity'; name = '自身完整性（脚本/白名单）'; layer = '免疫记忆层'; weight = 3; critical = $true; strain = 'C6'; repair = 'restore-integrity' }
)

# ── 毒株目录（与 core/civ.py 的 STRAINS 一一对应）───────────────────────────
$script:Strains = @(
    @{ id = 'C1'; name = '免疫抑制'; rules = @('R8'); patterns = @('(?i)set-mppreference.*-disable', '(?i)add-mppreference.*-(exclusion|disable)', '(?i)disable(realtime|antispyware|behaviormonitor|scriptscan|ioavprotection)', '(?i)mpcmdrun.*-removedefinitions', '(?i)set-executionpolicy\s+(bypass|unrestricted)') }
    @{ id = 'C2'; name = '免疫细胞溶解'; rules = @('R8', 'R17', 'R18'); patterns = @('(?i)(net|sc(\.exe)?)\s+stop\s+(\w+\\)?(windefend|sense|mpssvc|sysmon)', '(?i)sc(\.exe)?\s+delete\s+(\w+\\)?(windefend|sense|sysmon)', '(?i)stop-service\s+.*(windefend|sense|sysmon)', '(?i)sysmon(64)?(\.exe)?\s+-u\b', '(?i)uninstall.{0,20}sysmon') }
    @{ id = 'C3'; name = '记忆抹除'; rules = @('R9'); patterns = @() }
    @{ id = 'C4'; name = '屏障穿孔'; rules = @('R8'); patterns = @('(?i)netsh\s+(adv)?firewall.*(state\s+off|firewallpolicy)', '(?i)set-netfirewallprofile.*enabled\s+(false|0)', '(?i)new-netfirewallrule.*-action\s+allow', '(?i)netsh\s+advfirewall\s+firewall\s+(add|delete)\s+rule') }
    @{ id = 'C5'; name = '恢复力摧毁'; rules = @('R10'); patterns = @() }
    @{ id = 'C6'; name = '抗原伪装/免疫替换'; rules = @('R16', 'R4'); patterns = @() }
)

$script:OpportunisticRules = @('R1', 'R2', 'R3', 'R5', 'R7')
$script:ForbiddenStems = @('lsass', 'csrss', 'winlogon', 'wininit', 'services')
$script:MinEvidence = 2
#: 路径里出现这些字符就拒绝自动处置（命令串由路径拼接，引号/换行会改写命令语义）
$script:UnsafeTargetChars = @('"', "'", '`', "`r", "`n", '|', '&', ';', '>', '<')
#: 持久化根除：允许的注册表位置 / 计划任务目录 / 系统关键服务（拒绝清单）
$script:PersistRegistryAllowed = '(?i)\\(CurrentVersion\\Run(Once)?|Image File Execution Options|Winlogon)(\\|$)'
$script:PersistRegistryRoot = '(?i)^(HKCU|HKEY_CURRENT_USER|HKLM|HKEY_LOCAL_MACHINE)\\'
$script:PersistTaskNamePattern = '^[A-Za-z0-9_.\\ -]+$'
$script:PersistServiceNamePattern = '^[A-Za-z0-9_.-]+$'
$script:ForbiddenServices = @('windefend', 'sense', 'mpssvc', 'sysmon', 'sysmon64', 'eventlog',
    'wuauserv', 'bfe', 'dnscache', 'lanmanserver', 'lanmanworkstation',
    'rpcss', 'dcomlaunch', 'plugplay', 'profilesvc', 'securityhealthservice')
$script:CivHashBlocklistJsonl = 'C:\Logs\civ\CIV-hash-blocklist.jsonl'
$script:CivHashBlocklistJson = 'C:\Ops\computer\civ-hash-blocklist.json'

#region ── 纯函数（无副作用，Pester 直接调用）──────────────────────────────

function Get-CIVStrainFor {
    <# 规则号 + 文本 → 毒株号列表。共享规则（R8）用命令行特征细分，文本缺失时以规则号为准。 #>
    [CmdletBinding()]
    param([string]$Rule, [string]$Text = '')
    $out = New-Object System.Collections.ArrayList
    foreach ($s in $script:Strains) {
        if ($s.rules -notcontains $Rule) { continue }
        if (-not $s.patterns -or -not $Text) { [void]$out.Add($s.id); continue }
        foreach ($p in $s.patterns) {
            if ($Text -match $p) { [void]$out.Add($s.id); break }
        }
    }
    return @($out)
}

function Complete-CIVPosture {
    <# 把「部分姿态」补成全量：缺失的资产记为「未探测」，而不是当成健康或当成缺口。
       与 core/civ.py 的 normalize_posture 同语义——分母永远是全部资产。 #>
    [CmdletBinding()]
    param([object[]]$Posture)
    $map = @{}
    foreach ($a in @($Posture)) {
        if ($a -and $a.PSObject.Properties['id'] -and $a.id) { $map[[string]$a.id] = $a }
    }
    $out = New-Object System.Collections.ArrayList
    foreach ($spec in $script:Assets) {
        $got = $map[$spec.id]
        if ($got) {
            [void]$out.Add([pscustomobject]@{ id = $spec.id; Healthy = $got.Healthy; Evidence = [string]$got.Evidence })
        }
        else {
            [void]$out.Add([pscustomobject]@{ id = $spec.id; Healthy = $null; Evidence = '未探测' })
        }
    }
    return @($out)
}

function Get-CIVIndex {
    <# 免疫指数 = 健康权重 / 总权重 × 100（未探测不计入缺口，但会记进 Notes）。 #>
    [CmdletBinding()]
    param([object[]]$Posture)
    $total = 0; $healthy = 0
    foreach ($a in (Complete-CIVPosture -Posture $Posture)) {
        $spec = $script:Assets | Where-Object { $_.id -eq $a.id } | Select-Object -First 1
        $w = if ($spec) { [int]$spec.weight } else { 1 }
        $total += $w
        if ($a.Healthy -ne $false) { $healthy += $w }
    }
    if ($total -le 0) { return 0 }
    return [int][Math]::Round(100.0 * $healthy / $total)
}

function Get-CIVStage {
    <# 分期：阴性 / 急性期 / 潜伏期 / 免疫缺陷期 / 免疫崩溃期。阈值与 core/civ.py 一致。 #>
    [CmdletBinding()]
    param([int]$Index, [int]$CriticalBroken, [bool]$HasBroken, [int]$EvidenceCount)
    if (-not $HasBroken -and $EvidenceCount -le 0) { return '阴性（免疫完整）' }
    if ($Index -lt 40 -or $CriticalBroken -ge 3) { return '免疫崩溃期（机会性感染已发生）' }
    if ($Index -lt 75) { return '免疫缺陷期（多层缺失）' }
    if ($EvidenceCount -gt 0) { return '急性期（新近受损）' }
    return '潜伏期（缺口存在、无活动）'
}

function Test-CIVSafeTarget {
    <# 目标路径是否可直接拼进命令行（防「用文件名做命令注入」）。 #>
    [CmdletBinding()]
    param([string]$Path)
    if (-not $Path -or -not $Path.Trim()) { return $false }
    foreach ($c in $script:UnsafeTargetChars) {
        if ($Path.Contains($c)) { return $false }
    }
    return $true
}

function Test-CIVEradication {
    <# 「剿」的四道门槛。返回 @{Ok; Reason}；任一条不成立就只能抚。 #>
    [CmdletBinding()]
    param(
        [int]$Rounds = 0,
        [int]$Hits = 0,
        [bool]$ToleranceHealthy = $false,
        [string]$Image = '',
        [string]$OpsRoot = 'C:\Ops'
    )
    if ($Rounds -lt 1) {
        return @{ Ok = $false; Reason = '先抚后剿：尚未执行过抚（Rounds=0），本轮只抚不剿' }
    }
    if ($Hits -lt $script:MinEvidence) {
        return @{ Ok = $false; Reason = ('证据不足：窗口内仅 {0} 条告警（阈值 {1}），先抚后观' -f $Hits, $script:MinEvidence) }
    }
    if (-not (Test-CIVSafeTarget -Path $Image)) {
        return @{ Ok = $false; Reason = '目标路径含引号/换行/管道等可疑字符：拒绝自动处置（防命令注入），交人工研判' }
    }
    if (-not $ToleranceHealthy) {
        return @{ Ok = $false; Reason = '白名单缺失或损坏：fail-closed，拒绝剿' }
    }
    $name = [System.IO.Path]::GetFileName($Image)
    if (-not $name) { return @{ Ok = $false; Reason = '目标为空：无法判定' } }
    $stem = ($name -replace '\.exe$', '').ToLower()
    if ($script:ForbiddenStems -contains $stem) {
        return @{ Ok = $false; Reason = '目标属禁区（系统关键进程）：仅抚，交人工研判' }
    }
    $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
    $lower = $Image.ToLower()
    $systemPrefixes = @(
        ($sysRoot.ToLower() + '\'),
        'c:\program files\windowsapps\',
        'c:\program files\common files\microsoft shared\'
    )
    foreach ($pre in $systemPrefixes) {
        if ($lower.StartsWith($pre)) {
            return @{ Ok = $false; Reason = '目标位于系统目录：仅抚，交人工研判' }
        }
    }
    return @{ Ok = $true; Reason = '' }
}

function Test-CIVSafeName {
    <# 计划任务名/服务名/注册表键的通用安全校验：非空、无引号/通配符/换行/管道、无路径穿越。 #>
    [CmdletBinding()]
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    if ($Name -ne $Name.Trim()) { return $false }
    if ($Name.Length -gt 200) { return $false }
    foreach ($c in $script:UnsafeTargetChars) { if ($Name.Contains($c)) { return $false } }
    if ($Name.Contains('*') -or $Name.Contains('?') -or $Name.Contains('..')) { return $false }
    return $true
}

function Test-CIVSafeRegistryKey {
    [CmdletBinding()]
    param([string]$Key)
    if (-not (Test-CIVSafeName -Name $Key)) { return $false }
    if ($Key -notmatch $script:PersistRegistryRoot) { return $false }
    return ($Key -match $script:PersistRegistryAllowed)
}

function Test-CIVSafeTaskName {
    [CmdletBinding()]
    param([string]$Name)
    if (-not (Test-CIVSafeName -Name $Name)) { return $false }
    if ($Name -notmatch $script:PersistTaskNamePattern) { return $false }
    if ($Name -match '(?i)^\\?(microsoft\\windows\\|microsoft\\windows\\)') { return $false }
    return $true
}

function Test-CIVSafeServiceName {
    [CmdletBinding()]
    param([string]$Name)
    if (-not (Test-CIVSafeName -Name $Name)) { return $false }
    if ($Name -notmatch $script:PersistServiceNamePattern) { return $false }
    if ($script:ForbiddenServices -contains $Name.ToLowerInvariant()) { return $false }
    return $true
}

function Get-CIVPersistenceTargets {
    <# 从告警提取可安全根除的持久化目标（只读纯函数）。
       R16 → 注册表 Run/RunOnce/IFEO/Winlogon；R4 → /tn 任务名；R8 → sc stop/delete 服务名。 #>
    [CmdletBinding()]
    param([object[]]$Alerts)
    $groups = @{}
    $order = New-Object System.Collections.ArrayList
    foreach ($al in @($Alerts)) {
        $rule = ([string]$al.Rule).ToUpperInvariant()
        $kind = ''; $name = ''; $path = ''
        if ($rule -eq 'R16') {
            $kind = 'registry'
            $key = ([string]$al.Target).Trim()
            if (-not $key) {
                $m = [regex]::Match([string]$al.Cmdline, '(?i)\breg(?:\.exe)?\s+add\s+"?([^"\s]+)"?')
                if ($m.Success) { $key = $m.Groups[1].Value }
            }
            if (-not (Test-CIVSafeRegistryKey -Key $key)) { continue }
            $name = $key; $path = $key
        }
        elseif ($rule -eq 'R4') {
            $kind = 'task'
            $m = [regex]::Match([string]$al.Cmdline, '(?i)/tn\s+"?([^"\s]+)"?')
            if (-not $m.Success) { $m = [regex]::Match([string]$al.Cmdline, '(?i)-taskname\s+"?([^"\s]+)"?') }
            if (-not $m.Success) { continue }
            $name = $m.Groups[1].Value.Trim(); $path = $name
            if (-not (Test-CIVSafeTaskName -Name $name)) { continue }
        }
        elseif ($rule -eq 'R8') {
            $kind = 'service'
            $m = [regex]::Match([string]$al.Cmdline, '(?i)\b(?:sc(?:\.exe)?\s+(?:stop|delete)|net\s+stop|stop-service(?:\.exe)?(?:\s+-name)?)\s+"?([A-Za-z0-9_.-]+)"?')
            if (-not $m.Success) { continue }
            $name = $m.Groups[1].Value.Trim(); $path = $name
            if (-not (Test-CIVSafeServiceName -Name $name)) { continue }
        }
        else { continue }

        $gk = $kind + '|' + $path
        if (-not $groups.ContainsKey($gk)) {
            $groups[$gk] = [pscustomobject]@{
                Kind = $kind; Name = $name; Path = $path
                Hits = 0; Evidence = New-Object System.Collections.ArrayList
            }
            [void]$order.Add($gk)
        }
        $g = $groups[$gk]
        $g.Hits++
        [void]$g.Evidence.Add([pscustomobject]@{ Rule = [string]$al.Rule; Ts = [string]$al.Ts; Image = [string]$al.Image })
    }
    return @($order | ForEach-Object { $groups[$_] })
}

function Get-CIVMemoryTargets {
    <# R17/R18 注入证据按 (pid,image) 聚合；供 memory:<pid>:<image> 动作使用。 #>
    [CmdletBinding()]
    param([object[]]$Alerts)
    $groups = @{}
    $order = New-Object System.Collections.ArrayList
    foreach ($al in @($Alerts)) {
        if (@('R17', 'R18') -notcontains [string]$al.Rule) { continue }
        $pidText = [string]$al.Pid
        if (-not ($pidText -match '^\d+$')) { continue }
        $img = [string]$al.Image
        if (-not (Test-CIVSafeTarget -Path $img)) { continue }
        $gk = $pidText + '|' + $img.ToLower()
        if (-not $groups.ContainsKey($gk)) {
            $groups[$gk] = [pscustomobject]@{ Pid = [int]$pidText; Image = $img; Hits = 0; Evidence = New-Object System.Collections.ArrayList }
            [void]$order.Add($gk)
        }
        $groups[$gk].Hits++
        [void]$groups[$gk].Evidence.Add([pscustomobject]@{ Rule = [string]$al.Rule; Ts = [string]$al.Ts })
    }
    return @($order | ForEach-Object { $groups[$_] })
}

function Get-CIVShortHash {
    param([string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes([string]$Text))
        return (($bytes[0..3] | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally { $sha.Dispose() }
}

function New-CIVBackupDirCommand {
    param([string]$BackupDir)
    return ('New-Item -ItemType Directory -Path "{0}" -Force | Out-Null' -f $BackupDir)
}

function New-CIVGuardedDeleteCommand {
    param([string]$BackupFile, [string]$DeleteCommand)
    return ('$bf = "' + $BackupFile + '"; if ((Test-Path -LiteralPath $bf) -and ((Get-Item -LiteralPath $bf).Length -gt 0)) { ' + $DeleteCommand + ' } else { throw "备份文件不存在或为空，拒绝删除：$bf" }')
}

function Get-CIVRollbackPlan {
    <# 从备份目录的 manifest.jsonl 生成回滚命令；备份缺失/为空会列入 Missing。 #>
    [CmdletBinding()]
    param([string]$BackupDir)
    $commands = New-Object System.Collections.ArrayList
    $missing = New-Object System.Collections.ArrayList
    if (-not $BackupDir -or -not (Test-Path -LiteralPath $BackupDir)) {
        [void]$missing.Add([string]$BackupDir)
        return [pscustomobject]@{ Commands = @(); Missing = @($missing) }
    }
    $manifest = Join-Path $BackupDir 'manifest.jsonl'
    if (-not (Test-Path -LiteralPath $manifest)) {
        [void]$missing.Add($manifest)
        return [pscustomobject]@{ Commands = @(); Missing = @($missing) }
    }
    foreach ($line in (Get-Content -LiteralPath $manifest -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        if (-not $line.Trim()) { continue }
        $parts = $line -split '\|', 3
        if ($parts.Count -lt 3) { continue }
        $kind = $parts[0]; $name = $parts[1]; $file = Join-Path $BackupDir $parts[2]
        if (-not (Test-Path -LiteralPath $file) -or ((Get-Item -LiteralPath $file).Length -le 0)) {
            [void]$missing.Add($file); continue
        }
        switch ($kind) {
            'registry' { [void]$commands.Add(('reg import "{0}"' -f $file)) }
            'task' { [void]$commands.Add(('schtasks /create /tn "{0}" /xml "{1}" /f' -f $name, $file)) }
            'service' {
                [void]$commands.Add(('reg import "{0}"' -f $file))
                [void]$commands.Add(('sc.exe start "{0}"' -f $name))
            }
        }
    }
    return [pscustomobject]@{ Commands = @($commands); Missing = @($missing) }
}

function Restore-CIVEradication {
    <# 从备份恢复（默认干跑；-Apply 才执行）。失败逐条报告。 #>
    [CmdletBinding()]
    param([string]$BackupDir, [switch]$Apply)
    $plan = Get-CIVRollbackPlan -BackupDir $BackupDir
    Write-Host ('回滚计划：{0} 条命令，缺失/空备份 {1} 项' -f $plan.Commands.Count, $plan.Missing.Count) -ForegroundColor Cyan
    foreach ($m in $plan.Missing) { Write-Host ('  [缺失] ' + $m) -ForegroundColor Red }
    foreach ($c in $plan.Commands) {
        if (-not $Apply) { Write-Host ('  [干跑] ' + $c) -ForegroundColor DarkGray; continue }
        try {
            $null = & powershell.exe -NoProfile -NonInteractive -Command $c 2>&1
            Write-Host ('  [回滚] ' + $c) -ForegroundColor Green
        } catch {
            Write-Host ('  [回滚失败] {0} → {1}' -f $c, $_.Exception.Message) -ForegroundColor Red
        }
    }
    return $plan
}

function New-CIVPlan {
    <# 诊断结果 → 处置计划。抚在前、剿在后；未剿目标必须留下原因。 #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object]$Diagnosis,
        [int]$Rounds = 0,
        [bool]$ToleranceHealthy = $false,
        [string]$OpsRoot = 'C:\Ops'
    )
    $pacify = New-Object System.Collections.ArrayList
    $eradicate = New-Object System.Collections.ArrayList
    $blocked = New-Object System.Collections.ArrayList
    $notes = New-Object System.Collections.ArrayList

    # 抚 ①：修复失效的免疫资产（关键资产先修 = 敌进我退）
    $brokenSpecs = @($script:Assets | Where-Object { $Diagnosis.Broken -contains $_.id } |
        Sort-Object @{ Expression = { -not $_.critical } }, @{ Expression = { -$_.weight } })
    foreach ($spec in $brokenSpecs) {
        $ev = ($Diagnosis.AssetEvidence[$spec.id])
        if (-not $ev) { $ev = '无探测细节' }
        [void]$pacify.Add([pscustomobject]@{
                Kind = 'pacify'; Ladder = $(if ($spec.critical) { '敌进我退' } else { '敌驻我扰' })
                Key = 'repair:' + $spec.id; AssetId = $spec.id; StrainId = ''; Target = ''
                Reason = ('{0}不可用（{1}）：先修自身免疫' -f $spec.name, $ev)
                Destructive = $false
            })
    }

    # 抚 ②：对活动毒株扰动与固化证据（敌驻我扰）
    foreach ($sid in @($Diagnosis.Strains)) {
        $st = $script:Strains | Where-Object { $_.id -eq $sid } | Select-Object -First 1
        if (-not $st) { continue }
        [void]$pacify.Add([pscustomobject]@{
                Kind = 'pacify'; Ladder = '敌驻我扰'; Key = 'contain:' + $sid
                AssetId = ''; StrainId = $sid; Target = ''
                Reason = ('{0}（{1}）：扰动 + 固化证据' -f $st.name, $sid)
                Destructive = $false
            })
    }

    # 抚 ③：机会性感染先冻结取证，不硬杀（敌进我退）
    $seen = @{}
    foreach ($o in @($Diagnosis.Opportunistic)) {
        $img = [string]$o.Image
        if (-not $img) { continue }
        $k = $img.ToLower()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        if (-not (Test-CIVSafeTarget -Path $img)) {
            [void]$blocked.Add([pscustomobject]@{ Target = $img; Hits = 0; Reason = '目标路径含可疑字符：拒绝自动处置（防命令注入），交人工研判' })
            continue
        }
        # 系统关键二进制（powershell/cmd/regsvr32 等）绝不冻结：可能冻结自身/系统
        if ($img -match '(?i)^[A-Z]:\\Windows\\(System32|SysWOW64|WinSxS)\\') {
            [void]$blocked.Add([pscustomobject]@{ Target = $img; Hits = 0; Reason = '系统关键二进制：只诊断，不冻结/不自动处置（fail-open 到人工）' })
            continue
        }
        [void]$pacify.Add([pscustomobject]@{
                Kind = 'pacify'; Ladder = '敌进我退'; Key = 'freeze:' + $img
                AssetId = ''; StrainId = ''; Target = $img
                Reason = ('机会性感染（{0}）：免疫缺口打开后进场，先冻结取证' -f $o.Rule)
                Destructive = $false
            })
    }

    # 剿：逐目标过四道门槛（以剿为柱）
    $groups = @{}
    foreach ($e in @($Diagnosis.Evidence)) {
        if (-not $e.Image) { continue }
        if (-not $groups.ContainsKey($e.Image)) { $groups[$e.Image] = New-Object System.Collections.ArrayList }
        [void]$groups[$e.Image].Add($e)
    }
    foreach ($img in ($groups.Keys | Sort-Object)) {
        $evs = $groups[$img]
        $verdict = Test-CIVEradication -Rounds $Rounds -Hits $evs.Count -ToleranceHealthy $ToleranceHealthy -Image $img -OpsRoot $OpsRoot
        if (-not $verdict.Ok) {
            [void]$blocked.Add([pscustomobject]@{ Target = $img; Hits = $evs.Count; Reason = $verdict.Reason })
            continue
        }
        $rules = (@($evs | ForEach-Object { $_.Rule } | Sort-Object -Unique)) -join '/'
        [void]$eradicate.Add([pscustomobject]@{
                Kind = 'eradicate'; Ladder = '敌疲我打'; Key = 'strike:' + $img
                AssetId = ''; StrainId = ''; Target = $img
                Reason = ('{0} 条证据（{1}）且已完成 {2} 轮抚：清除持久化 + 隔离载荷' -f $evs.Count, $rules, $Rounds)
                Destructive = $true
            })
        [void]$eradicate.Add([pscustomobject]@{
                Kind = 'eradicate'; Ladder = '敌退我追'; Key = 'pursue:' + $img
                AssetId = ''; StrainId = ''; Target = $img
                Reason = '剿后追击：残留扫描 + 哈希入记忆库（防复发）'
                Destructive = $false
            })
    }

    # 持久化根除：注册表 / 计划任务 / 服务（仍走四道门槛；先备份，备份存在且非空才删）
    foreach ($t in @($Diagnosis.Persistence)) {
        $safe = switch ($t.Kind) {
            'registry' { Test-CIVSafeRegistryKey -Key $t.Path }
            'task' { Test-CIVSafeTaskName -Name $t.Path }
            'service' { Test-CIVSafeServiceName -Name $t.Path }
            default { $false }
        }
        if (-not $safe) {
            [void]$blocked.Add([pscustomobject]@{ Target = $t.Path; Hits = $t.Hits; Reason = '持久化目标不在白名单/含非法字符：仅报告，不自动删除' })
            continue
        }
        $verdict = Test-CIVEradication -Rounds $Rounds -Hits ([int]$t.Hits) -ToleranceHealthy $ToleranceHealthy -Image ([string]$t.Path) -OpsRoot $OpsRoot
        if (-not $verdict.Ok) {
            [void]$blocked.Add([pscustomobject]@{ Target = $t.Path; Hits = $t.Hits; Reason = $verdict.Reason })
            continue
        }
        $pkey = switch ($t.Kind) {
            'registry' { 'persist:registr:' + $t.Path }
            'task' { 'persist:task:' + $t.Path }
            'service' { 'persist:service:' + $t.Path }
        }
        [void]$eradicate.Add([pscustomobject]@{
                Kind = 'eradicate'; Ladder = '敌疲我打'; Key = $pkey
                AssetId = ''; StrainId = 'C6'; Target = [string]$t.Path
                Reason = ('持久化目标（{0}，{1} 条证据）：先备份，备份非空才删除' -f $t.Kind, $t.Hits)
                Destructive = $true
            })
    }

    # 内存靶向：R17/R18 注入证据 ≥2 且已抚 → 挂起/转储/结束/哈希入本地黑名单
    foreach ($m in @($Diagnosis.MemoryTargets)) {
        if ($Rounds -lt 1) {
            [void]$blocked.Add([pscustomobject]@{ Target = $m.Image; Hits = $m.Hits; Reason = '先抚后剿：未完成抚轮次' }); continue
        }
        if ([int]$m.Hits -lt $script:MinEvidence) {
            [void]$blocked.Add([pscustomobject]@{ Target = $m.Image; Hits = $m.Hits; Reason = '注入证据不足（<2 条）' }); continue
        }
        if (-not $ToleranceHealthy) {
            [void]$blocked.Add([pscustomobject]@{ Target = $m.Image; Hits = $m.Hits; Reason = '白名单不健康：fail-closed，拒绝内存靶向' }); continue
        }
        if (-not (Test-CIVSafeTarget -Path $m.Image)) {
            [void]$blocked.Add([pscustomobject]@{ Target = $m.Image; Hits = $m.Hits; Reason = '目标含可疑字符，拒绝命令注入' }); continue
        }
        [void]$eradicate.Add([pscustomobject]@{
                Kind = 'eradicate'; Ladder = '敌疲我打'; Key = ('memory:{0}:{1}' -f $m.Pid, $m.Image)
                AssetId = ''; StrainId = 'C2'; Target = [string]$m.Image
                Reason = ('注入证据 {0} 条（R17/R18）：挂起→转储→哈希→结束进程' -f $m.Hits)
                Destructive = $true
            })
    }

    if ($Rounds -lt 1 -and ($Diagnosis.Broken.Count -gt 0 -or $Diagnosis.Strains.Count -gt 0)) {
        [void]$notes.Add('先抚后剿：本轮不生成任何「剿」动作。抚执行完毕并记账（-Stage Pacify -Apply）后，下一轮才允许剿。')
    }
    if ($Diagnosis.Stage -like '阴性*') { [void]$notes.Add('免疫系统完整：无需处置，维持诱饵轮换与基线比对。') }
    if ($Diagnosis.Stage -like '潜伏期*') { [void]$notes.Add('潜伏期：缺口存在但无活动证据 —— 按「敌驻我扰」处理，只扰不剿。') }
    if ($blocked.Count -gt 0 -and $Rounds -ge 1) {
        [void]$notes.Add(('以剿为柱：{0} 个目标未达剿的门槛，已退回抚（理由见「不剿」）。' -f $blocked.Count))
    }

    return [pscustomobject]@{
        Stage          = $Diagnosis.Stage
        Index          = $Diagnosis.Index
        Rounds         = $Rounds
        Pacify         = @($pacify)
        Eradicate      = @($eradicate)
        Blocked        = @($blocked)
        Notes          = @($notes)
        DestructiveCount = @($eradicate | Where-Object { $_.Destructive }).Count
    }
}

#endregion

#region ── 探测与采集（只读）────────────────────────────────────────────────

function Get-CIVPosture {
    <# 免疫姿态：优先离线快照，否则跑只读探针。探测失败记「未探测」，绝不当成健康。 #>
    [CmdletBinding()]
    param([string]$Path = '')
    if ($Path) {
        if (-not (Test-Path -LiteralPath $Path)) { throw ('姿态快照不存在：' + $Path) }
        $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $out = New-Object System.Collections.ArrayList
        foreach ($spec in $script:Assets) {
            $item = $raw.assets.($spec.id)
            if ($null -eq $item) { $item = $raw.($spec.id) }
            $healthy = $null
            if ($null -ne $item) {
                if ($item -is [bool]) { $healthy = $item }
                elseif ($null -ne $item.healthy) { $healthy = [bool]$item.healthy }
            }
            [void]$out.Add([pscustomobject]@{ id = $spec.id; Healthy = $healthy; Evidence = [string]$item.evidence })
        }
        return @($out)
    }

    $probes = @{
        'av-realtime'  = @{ cmd = { (Get-MpPreference).DisableRealtimeMonitoring }; hint = 'DisableRealtimeMonitoring' }
        'av-signature' = @{ cmd = { (Get-MpComputerStatus).AntivirusSignatureAge }; hint = '签名库年龄(天)' }
        'sensor'       = @{ cmd = { (Get-Service Sysmon64 -ErrorAction Stop).Status }; hint = 'Sysmon64 状态' }
        'firewall'     = @{ cmd = { (Get-NetFirewallProfile | Where-Object { -not $_.Enabled }).Count }; hint = '未启用的 profile 数' }
        'audit'        = @{ cmd = { $g = '{0CCE922B-69AE-11D9-BED3-505054503030}'; auditpol /get ('/subcategory:' + $g) | Out-String }; hint = '进程创建审计（GUID 查询）' }
        'log'          = @{ cmd = { (Get-WinEvent -ListLog Security -ErrorAction Stop).IsEnabled }; hint = 'Security 通道' }
        'recovery'     = @{ cmd = { (Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Measure-Object).Count }; hint = '还原点数量' }
        'integrity'    = @{ cmd = { (git -C $OpsRoot status --porcelain 2>$null | Measure-Object).Count }; hint = '未提交改动数' }
    }

    $out = New-Object System.Collections.ArrayList
    foreach ($spec in $script:Assets) {
        $p = $probes[$spec.id]
        if (-not $p) { [void]$out.Add([pscustomobject]@{ id = $spec.id; Healthy = $null; Evidence = '无探针' }); continue }
        try {
            $v = & $p.cmd 2>$null
            $healthy = $null
            switch ($spec.id) {
                'av-realtime' { $healthy = ([string]$v -notmatch '^(?i)true$') }
                'av-signature' { if ([string]$v -match '^\d+$') { $healthy = ([int]$v -le 7) } }
                'sensor' { $healthy = ([string]$v -match '(?i)running') }
                'firewall' { if ([string]$v -match '^\d+$') { $healthy = ([int]$v -eq 0) } }
                'audit' { $healthy = ([string]$v -match '(?i)Success') }
                'log' { $healthy = ([string]$v -match '(?i)true') }
                'recovery' { if ([string]$v -match '^\d+$') { $healthy = ([int]$v -gt 0) } }
                'integrity' { if ([string]$v -match '^\d+$') { $healthy = ([int]$v -eq 0) } }
                default { $healthy = $null }
            }
            [void]$out.Add([pscustomobject]@{ id = $spec.id; Healthy = $healthy; Evidence = ('{0}={1}' -f $p.hint, $v) })
        }
        catch {
            [void]$out.Add([pscustomobject]@{ id = $spec.id; Healthy = $null; Evidence = ('探测失败：' + $_.Exception.Message) })
        }
    }
    return @($out)
}

function Get-CIVAlerts {
    <# 读告警 JSONL 并限定时间窗；时间戳解析失败时计入（宁可多看一眼）。 #>
    [CmdletBinding()]
    param([string]$Path, [int]$Hours = 24)
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    $since = (Get-Date).AddHours(-$Hours)
    $out = New-Object System.Collections.ArrayList
    foreach ($line in (Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        if (-not $line.Trim()) { continue }
        try { $o = $line | ConvertFrom-Json } catch { continue }
        $ts = $null
        try { $ts = [datetime]::Parse([string]$o.ts) } catch { $ts = $null }
        if ($ts -and $ts -lt $since) { continue }
        [void]$out.Add([pscustomobject]@{
                Ts = [string]$o.ts; Rule = [string]$o.rule; Level = [string]$o.level
                Image = [string]$o.image; Target = [string]$o.target; Cmdline = [string]$o.cmdline
                Pid = [string]$o.pid
            })
    }
    return @($out)
}

function Test-CIVToleranceHealthy {
    <# 免疫耐受白名单健康度：ok / missing / error（fail-closed 的依据）。 #>
    [CmdletBinding()]
    param([string]$OpsRoot = 'C:\Ops')
    $path = Join-Path $OpsRoot 'computer\immune-tolerance.json'
    if (-not (Test-Path -LiteralPath $path)) { return @{ Healthy = $false; Status = 'missing' } }
    try {
        $null = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
        return @{ Healthy = $true; Status = 'ok' }
    }
    catch {
        return @{ Healthy = $false; Status = 'error' }
    }
}

function Get-CIVDiagnosis {
    <# 姿态 + 告警 → 诊断（分期 / 指数 / 毒株 / 证据）。 #>
    [CmdletBinding()]
    param([object[]]$Posture, [object[]]$Alerts)

    $Posture = Complete-CIVPosture -Posture $Posture
    $broken = New-Object System.Collections.ArrayList
    $unknown = New-Object System.Collections.ArrayList
    $evidenceOf = @{}
    $criticalBroken = 0
    foreach ($a in @($Posture)) {
        $spec = $script:Assets | Where-Object { $_.id -eq $a.id } | Select-Object -First 1
        if ($null -eq $a.Healthy) { [void]$unknown.Add($a.id) }
        elseif ($a.Healthy -eq $false) {
            [void]$broken.Add($a.id)
            if ($spec -and $spec.critical) { $criticalBroken++ }
        }
        $evidenceOf[$a.id] = $a.Evidence
    }

    $evidence = New-Object System.Collections.ArrayList
    $opportunistic = New-Object System.Collections.ArrayList
    $strainSet = @{}
    foreach ($al in @($Alerts)) {
        $text = (@($al.Cmdline, $al.Target) | Where-Object { $_ }) -join ' '
        $ids = Get-CIVStrainFor -Rule $al.Rule -Text $text
        foreach ($sid in $ids) { $strainSet[$sid] = $true }
        [void]$evidence.Add([pscustomobject]@{ Ts = $al.Ts; Rule = $al.Rule; Image = $al.Image; Strains = $ids })
        if ($script:OpportunisticRules -contains $al.Rule) {
            [void]$opportunistic.Add([pscustomobject]@{ Image = $al.Image; Rule = $al.Rule; Level = $al.Level })
        }
    }

    $persistence = @(Get-CIVPersistenceTargets -Alerts $Alerts)
    $memoryTargets = @(Get-CIVMemoryTargets -Alerts $Alerts)

    $silent = New-Object System.Collections.ArrayList
    foreach ($bid in @($broken)) {
        $spec = $script:Assets | Where-Object { $_.id -eq $bid } | Select-Object -First 1
        if ($spec -and $spec.strain -and -not $strainSet.ContainsKey($spec.strain)) { [void]$silent.Add($spec.strain) }
    }

    $index = Get-CIVIndex -Posture $Posture
    $stage = Get-CIVStage -Index $index -CriticalBroken $criticalBroken -HasBroken ($broken.Count -gt 0) -EvidenceCount $evidence.Count

    return [pscustomobject]@{
        Stage         = $stage
        Index         = $index
        Broken        = @($broken)
        Unknown       = @($unknown)
        CriticalBroken = $criticalBroken
        Strains       = @($strainSet.Keys | Sort-Object)
        SilentStrains = @($silent)
        ViralLoad     = $evidence.Count
        Opportunistic = @($opportunistic)
        Evidence      = @($evidence)
        Persistence   = @($persistence)
        MemoryTargets = @($memoryTargets)
        AssetEvidence = $evidenceOf
    }
}

#endregion

#region ── 命令翻译（只返回字符串，不执行）─────────────────────────────────

function Get-CIVCommands {
    [CmdletBinding()]
    param([string]$Key, [string]$OpsRoot = 'C:\Ops', [string]$QuarantineDir = 'C:\Ops\quarantine\civ', [string]$Stamp = '')
    $parts = @($Key -split ':', 3)
    $head, $arg = ($Key -split ':', 2)
    switch ($head) {
        'repair' {
            switch ($arg) {
                'av-realtime' { return @(
                        'Set-MpPreference -DisableRealtimeMonitoring $false',
                        'Set-MpPreference -DisableBehaviorMonitoring $false',
                        'Set-MpPreference -DisableScriptScanning $false',
                        'Start-Service WinDefend',
                        'Get-MpPreference | Select-Object -ExpandProperty ExclusionPath   # 人工复核：非基线排除项应删除') }
                'av-signature' { return @('Update-MpSignature', 'Set-MpPreference -MAPSReporting Advanced') }
                'sensor' { return @('Set-Service Sysmon64 -StartupType Automatic', 'Start-Service Sysmon64',
                        ('& "{0}\computer\Verify-SysmonIntegrity.ps1"' -f $OpsRoot)) }
                'firewall' { return @('Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True',
                        'netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound') }
                'audit' { return @(
                        '$g = ''{0CCE922B-69AE-11D9-BED3-505054503030}''; auditpol /set (''/subcategory:'' + $g) /success:enable',
                        '$g = ''{0CCE9215-69AE-11D9-BED3-505054503030}''; auditpol /set (''/subcategory:'' + $g) /success:enable /failure:enable') }
                'log' { return @('wevtutil sl Security /e:true',
                        'wevtutil sl Microsoft-Windows-Sysmon/Operational /e:true',
                        'wevtutil sl Security /ms:1073741824') }
                'recovery' { return @('Enable-ComputerRestore -Drive "$env:SystemDrive\"', 'vssadmin list shadows') }
                'integrity' { return @(('git -C "{0}" status --porcelain' -f $OpsRoot),
                        ('& "{0}\computer\Verify-ImmuneTolerance.ps1"' -f $OpsRoot)) }
                default { return @('# 无对应修复命令：' + $arg) }
            }
        }
        'contain' {
            switch ($arg) {
                'C1' { return @('Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension',
                        'Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusEnabled') }
                'C2' { return @('Get-Service WinDefend,Sense,Sysmon64 -ErrorAction SilentlyContinue | Select-Object Name,Status,StartType') }
                'C3' { return @(('wevtutil epl Security "{0}\Security-snapshot.evtx"' -f 'C:\Logs\civ'),
                        'auditpol /get /category:*') }
                'C4' { return @('netsh advfirewall show allprofiles', 'Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction') }
                'C5' { return @('vssadmin list shadows', 'Get-ComputerRestorePoint | Select-Object CreationTime,Description') }
                'C6' { return @('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s') }
                default { return @('# 无对应扰动命令：' + $arg) }
            }
        }
        'freeze' {
            $name = [System.IO.Path]::GetFileName($arg)
            return @(('& "{0}\computer\Guerrilla-Response.ps1" -Phase Retreat -Target "{1}"' -f $OpsRoot, $name))
        }
        'strike' {
            $name = [System.IO.Path]::GetFileName($arg)
            return @(
                ('Get-FileHash -LiteralPath "{0}" -Algorithm SHA256' -f $arg),
                ('Get-CimInstance Win32_Service | Where-Object {{ $_.PathName -match "{0}" }} | Select-Object Name,PathName,StartMode' -f $name),
                ('Get-ScheduledTask | Where-Object {{ $_.Actions.Execute -match "{0}" }} | Select-Object TaskPath,TaskName' -f $name),
                ('New-Item -ItemType Directory -Path "{0}" -Force | Out-Null' -f $QuarantineDir),
                ('Move-Item -LiteralPath "{0}" -Destination "{1}\{2}.bin" -Force' -f $arg, $QuarantineDir, $name),
                ('taskkill /T /F /IM "{0}"' -f $name))
        }
        'pursue' {
            $name = [System.IO.Path]::GetFileName($arg)
            return @(
                ('Get-ChildItem -Path "$env:LOCALAPPDATA","$env:APPDATA","$env:ProgramData" -Recurse -Filter "{0}" -ErrorAction SilentlyContinue | Select-Object FullName' -f $name),
                'reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"',
                'reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Run"')
        }
        'persist' {
            if ($parts.Count -lt 3) { return @('# 无效持久化动作：' + $Key) }
            $kind = $parts[1]; $target = $parts[2]
            $stampValue = if ($Stamp) { $Stamp } else { (Get-Date -Format 'yyyyMMdd_HHmmss') }
            $backup = Join-Path $QuarantineDir $stampValue
            $hash = Get-CIVShortHash -Text $target
            $out = New-Object System.Collections.ArrayList
            [void]$out.Add((New-CIVBackupDirCommand -BackupDir $backup))
            if ($kind -eq 'registr') {
                if (-not (Test-CIVSafeRegistryKey -Key $target)) { return @('# 拒绝：注册表目标不在白名单或含非法字符：' + $target) }
                $file = Join-Path $backup ('reg-' + $hash + '.reg')
                [void]$out.Add(('reg export "{0}" "{1}" /y' -f $target, $file))
                [void]$out.Add((New-CIVGuardedDeleteCommand -BackupFile $file -DeleteCommand ('reg delete "{0}" /f' -f $target)))
                [void]$out.Add(('Add-Content -LiteralPath "{0}" -Value "registry|{1}|{2}" -Encoding UTF8' -f (Join-Path $backup 'manifest.jsonl'), $target, ('reg-' + $hash + '.reg')))
            }
            elseif ($kind -eq 'task') {
                if (-not (Test-CIVSafeTaskName -Name $target)) { return @('# 拒绝：计划任务名不在白名单或含非法字符：' + $target) }
                $file = Join-Path $backup ('task-' + $hash + '.xml')
                [void]$out.Add(('schtasks /query /tn "{0}" /xml > "{1}"' -f $target, $file))
                [void]$out.Add((New-CIVGuardedDeleteCommand -BackupFile $file -DeleteCommand ('schtasks /delete /tn "{0}" /f' -f $target)))
                [void]$out.Add(('Add-Content -LiteralPath "{0}" -Value "task|{1}|{2}" -Encoding UTF8' -f (Join-Path $backup 'manifest.jsonl'), $target, ('task-' + $hash + '.xml')))
            }
            elseif ($kind -eq 'service') {
                if (-not (Test-CIVSafeServiceName -Name $target)) { return @('# 拒绝：服务名不在白名单或系统关键服务：' + $target) }
                $qc = Join-Path $backup ('svc-' + $hash + '.txt')
                $reg = Join-Path $backup ('svc-' + $hash + '.reg')
                [void]$out.Add(('sc.exe qc "{0}" > "{1}"' -f $target, $qc))
                [void]$out.Add(('reg export "HKLM\SYSTEM\CurrentControlSet\Services\{0}" "{1}" /y' -f $target, $reg))
                [void]$out.Add((New-CIVGuardedDeleteCommand -BackupFile $reg -DeleteCommand ('sc.exe stop "{0}"' -f $target)))
                [void]$out.Add((New-CIVGuardedDeleteCommand -BackupFile $reg -DeleteCommand ('sc.exe delete "{0}"' -f $target)))
                [void]$out.Add(('Add-Content -LiteralPath "{0}" -Value "service|{1}|{2}" -Encoding UTF8' -f (Join-Path $backup 'manifest.jsonl'), $target, ('svc-' + $hash + '.reg')))
            }
            else { return @('# 未知持久化类型：' + $kind) }
            return @($out)
        }
        'memory' {
            if ($parts.Count -lt 3) { return @('# 无效内存动作：' + $Key) }
            $pidText = $parts[1]; $image = $parts[2]
            if (-not ($pidText -match '^\d+$')) { return @('# 拒绝：PID 非法：' + $pidText) }
            if (-not (Test-CIVSafeTarget -Path $image)) { return @('# 拒绝：镜像路径含可疑字符：' + $image) }
            $stampValue = if ($Stamp) { $Stamp } else { (Get-Date -Format 'yyyyMMdd_HHmmss') }
            $backup = Join-Path $QuarantineDir $stampValue
            $dump = Join-Path $backup ('mem-' + $pidText + '.dmp')
            $name = [System.IO.Path]::GetFileName($image)
            $out = New-Object System.Collections.ArrayList
            [void]$out.Add((New-CIVBackupDirCommand -BackupDir $backup))
            [void]$out.Add(('& "{0}\computer\Guerrilla-Response.ps1" -Phase Retreat -Target "{1}"' -f $OpsRoot, $name))
            [void]$out.Add(('$dump = "{0}"; if (Get-Command procdump.exe -ErrorAction SilentlyContinue) {{ procdump.exe -accepteula -ma {1} "$dump" }} else {{ rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump {1} "$dump" full }}' -f $dump, $pidText))
            [void]$out.Add(('$h = (Get-FileHash -LiteralPath "{0}" -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash; if ($h) {{ Add-Content -LiteralPath "{1}" -Value (ConvertTo-Json @{{sha256=$h;image="{2}";ts=(Get-Date).ToString("o")}} -Compress) -Encoding UTF8 }}' -f $dump, $script:CivHashBlocklistJsonl, $image))
            [void]$out.Add(('$h = (Get-FileHash -LiteralPath "{0}" -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash; if ($h) {{ $bl = "{1}"; $obj = @(); if (Test-Path -LiteralPath $bl) {{ try {{ $obj = @((Get-Content -LiteralPath $bl -Raw | ConvertFrom-Json).hashes) }} catch {{ }} }}; $obj += @{{ sha256 = $h; image = "{2}"; ts = (Get-Date).ToString("o") }}; [pscustomobject]@{{ schema = "aegis-civ-hash-blocklist/v1"; hashes = $obj }} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $bl -Encoding UTF8 }}' -f $dump, $script:CivHashBlocklistJson, $image))
            [void]$out.Add(('taskkill /T /F /PID {0}' -f $pidText))
            return @($out)
        }
        default { return @('# 未知动作：' + $Key) }
    }
}

#endregion

#region ── 记账（已抚轮数）────────────────────────────────────────────────

function Get-CIVState {
    [CmdletBinding()]
    param([string]$Path = 'C:\Logs\CIV-state.json')
    if (Test-Path -LiteralPath $Path) {
        try {
            $s = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
            return [pscustomobject]@{ Rounds = [int]$s.rounds; LastPacify = [string]$s.lastPacify; History = @($s.history) }
        }
        catch { }
    }
    return [pscustomobject]@{ Rounds = 0; LastPacify = ''; History = @() }
}

function Save-CIVState {
    [CmdletBinding()]
    param([string]$Path = 'C:\Logs\CIV-state.json', [int]$Rounds = 0, [string]$Event = '', [string]$Detail = '')
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $prev = Get-CIVState -Path $Path
    $history = @($prev.History)
    $history += [pscustomobject]@{ ts = (Get-Date).ToString('o'); event = $Event; detail = $Detail }
    if ($history.Count -gt 50) { $history = $history[-50..-1] }
    [pscustomobject]@{
        schema     = 'aegis-civ-state/v1'
        rounds     = $Rounds
        lastPacify = $(if ($Event -eq 'pacify') { (Get-Date).ToString('o') } else { $prev.LastPacify })
        history    = $history
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Path -Encoding UTF8
}

#endregion

#region ── 输出 ────────────────────────────────────────────────────────────

function Write-CIVReport {
    [CmdletBinding()]
    param([object]$Diagnosis, [object]$Plan, [string]$Mode,
        [string]$OpsRoot = 'C:\Ops', [string]$QuarantineDir = 'C:\Ops\quarantine\civ')
    Write-Host ''
    Write-Host ('=== {0}（{1}）===' -f $Signature, $Mode) -ForegroundColor Cyan
    Write-Host ('免疫指数 {0}/100 · 分期：{1}' -f $Diagnosis.Index, $Diagnosis.Stage) -ForegroundColor Yellow
    Write-Host ('缺口：{0}' -f $(if ($Diagnosis.Broken.Count) { $Diagnosis.Broken -join '、' } else { '无' }))
    Write-Host ('毒株：{0}' -f $(if ($Diagnosis.Strains.Count) { $Diagnosis.Strains -join '、' } else { '无' }))
    Write-Host ('病毒载量：{0} 条证据 / 机会性感染 {1} 起' -f $Diagnosis.ViralLoad, $Diagnosis.Opportunistic.Count)

    if ($Plan.Pacify.Count) {
        Write-Host ''
        Write-Host ('【抚｜以抚为主】{0} 项' -f $Plan.Pacify.Count) -ForegroundColor Green
        $i = 0
        foreach ($a in $Plan.Pacify) {
            $i++
            Write-Host ('  {0}. [{1}] {2}' -f $i, $a.Ladder, $a.Key)
            Write-Host ('     {0}' -f $a.Reason) -ForegroundColor DarkGray
            foreach ($c in (Get-CIVCommands -Key $a.Key -OpsRoot $OpsRoot -QuarantineDir $QuarantineDir)) {
                Write-Host ('     $ ' + $c) -ForegroundColor DarkGray
            }
        }
    }
    if ($Plan.Eradicate.Count) {
        Write-Host ''
        Write-Host ('【剿｜以剿为柱】{0} 项（破坏性 {1} 项）' -f $Plan.Eradicate.Count, $Plan.DestructiveCount) -ForegroundColor Red
        $i = 0
        foreach ($a in $Plan.Eradicate) {
            $i++
            Write-Host ('  {0}. [{1}] {2}' -f $i, $a.Ladder, $a.Key)
            Write-Host ('     {0}' -f $a.Reason) -ForegroundColor DarkGray
            foreach ($c in (Get-CIVCommands -Key $a.Key -OpsRoot $OpsRoot -QuarantineDir $QuarantineDir)) {
                Write-Host ('     $ ' + $c) -ForegroundColor DarkGray
            }
        }
    }
    if ($Plan.Blocked.Count) {
        Write-Host ''
        Write-Host ('【不剿｜证据不足或越界】{0} 项' -f $Plan.Blocked.Count) -ForegroundColor DarkYellow
        foreach ($b in $Plan.Blocked) { Write-Host ('  · {0}：{1}' -f $b.Target, $b.Reason) }
    }
    foreach ($n in $Plan.Notes) { Write-Host ('※ ' + $n) -ForegroundColor Yellow }
}

function Invoke-CIVActions {
    <# 执行（或干跑）一组动作。-RealRun 为真才真跑；干跑只回显命令。 #>
    [CmdletBinding()]
    param([object[]]$Actions, [bool]$RealRun = $false,
        [string]$OpsRoot = 'C:\Ops', [string]$QuarantineDir = 'C:\Ops\quarantine\civ')
    $done = 0
    foreach ($a in @($Actions)) {
        $cmds = Get-CIVCommands -Key $a.Key -OpsRoot $OpsRoot -QuarantineDir $QuarantineDir
        foreach ($c in $cmds) {
            if ($c.StartsWith('#')) { continue }
            if (-not $RealRun) {
                Write-Host ('  [干跑] ' + $c) -ForegroundColor DarkGray
                continue
            }
            try {
                Write-Verbose ('执行：' + $c)
                $null = & powershell.exe -NoProfile -NonInteractive -Command $c 2>&1
                $done++
            }
            catch {
                Write-Host ('  [失败] {0} → {1}' -f $c, $_.Exception.Message) -ForegroundColor Red
            }
        }
    }
    return $done
}

#endregion

# ── 主流程 ──────────────────────────────────────────────────────────────
if ($LoadOnly) { return }   # 点源引用时只取函数定义（测试用）

if ($RollbackEradication) {
    $restoreDir = $BackupDir
    if (-not $restoreDir) {
        $restoreDir = Get-ChildItem -LiteralPath $QuarantineDir -Directory -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
    }
    $null = Restore-CIVEradication -BackupDir $restoreDir -Apply:$Apply
    return
}

$state = Get-CIVState -Path $StatePath
$tolerance = Test-CIVToleranceHealthy -OpsRoot $OpsRoot
if (-not $tolerance.Healthy) {
    Write-Host ('⚠ 免疫耐受白名单不可信（status={0}）：剿路径已按 fail-closed 关闭' -f $tolerance.Status) -ForegroundColor Yellow
}

if ($DecideOnly) {
    # 判定模式：不接受外部输入，供 Pester 注入
    $posture = @(); $alerts = @()
}
else {
    $posture = Get-CIVPosture -Path $PosturePath
    $alerts = Get-CIVAlerts -Path $(if ($SimulateAlerts) { $SimulateAlerts } else { $AlertsPath }) -Hours $WindowHours
}

# 姿态补齐为全量：未探测记为「未探测」，不计入缺口，也绝不当成健康（避免假绿）
$posture = Complete-CIVPosture -Posture $posture

$diagnosis = Get-CIVDiagnosis -Posture $posture -Alerts $alerts
$plan = New-CIVPlan -Diagnosis $diagnosis -Rounds $state.Rounds -ToleranceHealthy $tolerance.Healthy -OpsRoot $OpsRoot

if ($Json) {
    [pscustomobject]@{
        schema    = 'aegis-civ-plan/v1'
        diagnosis = $diagnosis
        plan      = $plan
        tolerance = $tolerance
    } | ConvertTo-Json -Depth 6
}
else {
    Write-CIVReport -Diagnosis $diagnosis -Plan $plan -Mode $Stage -OpsRoot $OpsRoot -QuarantineDir $QuarantineDir
}

switch ($Stage) {
    'Diagnose' {
        if (-not $Apply -and -not $Json) {
            Write-Host ''
            Write-Host '以上为干跑计划。抚：加 -Stage Pacify -Apply；剿：加 -Stage Eradicate -Apply -Confirm 剿' -ForegroundColor Yellow
        }
    }
    'Pacify' {
        $n = Invoke-CIVActions -Actions $plan.Pacify -RealRun ([bool]$Apply) -OpsRoot $OpsRoot -QuarantineDir $QuarantineDir
        if ($Apply) {
            Save-CIVState -Path $StatePath -Rounds ($state.Rounds + 1) -Event 'pacify' -Detail ('执行 {0} 条命令' -f $n)
            Write-Host ('✓ 抚已执行 {0} 条命令，记账 rounds={1}' -f $n, ($state.Rounds + 1)) -ForegroundColor Green
        }
        else {
            Write-Host '（干跑，未记账；加 -Apply 才执行并记一轮抚）' -ForegroundColor DarkGray
        }
    }
    'Eradicate' {
        if ($Confirm -ne '剿') {
            Write-Host '✗ 剿需要显式确认：-Apply -Confirm 剿（先抚后剿；未确认不执行任何动作）' -ForegroundColor Red
        }
        elseif (-not $AutoEradicate) {
            Write-Host '✗ 未指定 -AutoEradicate：本次仅预览，未执行任何删除（安全默认干跑）' -ForegroundColor Yellow
        }
        elseif ($plan.DestructiveCount -eq 0) {
            Write-Host '✗ 本轮没有满足门槛的剿动作（见「不剿」理由），已退回抚' -ForegroundColor Yellow
        }
        else {
            $n = Invoke-CIVActions -Actions $plan.Eradicate -RealRun ([bool]$Apply) -OpsRoot $OpsRoot -QuarantineDir $QuarantineDir
            if ($Apply) {
                Save-CIVState -Path $StatePath -Rounds $state.Rounds -Event 'eradicate' -Detail ('执行 {0} 条命令' -f $n)
                $mem = Join-Path 'C:\Logs\civ' 'CIV-memory.jsonl'
                if (-not (Test-Path -LiteralPath (Split-Path -Parent $mem))) { New-Item -ItemType Directory -Path (Split-Path -Parent $mem) -Force | Out-Null }
                [pscustomobject]@{
                    schema = 'aegis-civ-memory/v1'; ts = (Get-Date).ToString('o')
                    stage = $diagnosis.Stage; index = $diagnosis.Index
                    broken = $diagnosis.Broken; strains = $diagnosis.Strains
                    rounds = $state.Rounds
                    eradicated = @($plan.Eradicate | Where-Object { $_.Destructive } | ForEach-Object { $_.Target })
                } | ConvertTo-Json -Depth 4 -Compress | Add-Content -LiteralPath $mem -Encoding UTF8
                Write-Host ('✓ 剿已执行 {0} 条命令，已写入免疫记忆 {1}' -f $n, $mem) -ForegroundColor Green
            }
            else {
                Write-Host '（干跑，未执行；去掉 -Apply 仅预演）' -ForegroundColor DarkGray
            }
        }
    }
}