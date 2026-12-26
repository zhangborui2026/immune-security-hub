#Requires -Version 5.1
<#
.SYNOPSIS
    编排 Windows 原生防护：Defender ASR / 受控文件夹访问 / 云保护 / PUA / 网络保护。
.DESCRIPTION
    本项目主体是用户态检测与响应；真正能"拦下"勒索加密、凭据窃取、Office 宏投毒、
    无文件脚本的最后一米，在 Windows Defender 的攻击面缩减（ASR）规则与受控文件夹访问上。
    此前项目对 ASR / 受控文件夹访问零编排——攻击者只要拿到执行权就没人拦。

    本脚本做三件事：
      1) 预览（默认）：逐条打印规则/开关的当前状态与将变更的内容，不改系统；
      2) -Apply：写入安全子集（-Strict：全量规则 + 受控文件夹访问改为真正拦截）；
      3) -Revert -Apply：按首次 -Apply 前保存的状态原样回滚。
      4) 默认不改 SubmitSamplesConsent（云端样本上报）；只有显式加 -AllowSampleSubmission 才写入 SendSafeSamples。

    安全边界：
      · 只改 Defender 自身偏好设置，不碰其它注册表分支、不动防火墙、不杀进程；
      · 每次变更写审计日志 C:\Logs\NativeProtection.log；
      · 首次 -Apply 会把变更前状态留档到 C:\Logs\native-protection.state.json（供 -Revert）；
      · 若本机由第三方杀软接管（AMRunningMode 非 Normal），只报告不动手。

.PARAMETER Apply
    真正写入（默认只预览）。
.PARAMETER Strict
    追加高误报规则，并把受控文件夹访问从"审计"改为"拦截"。
.PARAMETER Revert
    回滚；需配合 -Apply 才真正执行。
.PARAMETER AllowSampleSubmission
    显式允许把 SubmitSamplesConsent 设为 SendSafeSamples（云端样本上报）。未加此开关时保持原设置不变。
.PARAMETER Json
    结尾额外输出一行 NATIVE-JSON:{...} 摘要，供安装器解析。
.EXAMPLE
    .\Enable-NativeProtection.ps1
    .\Enable-NativeProtection.ps1 -Apply
    .\Enable-NativeProtection.ps1 -Strict -Apply
    .\Enable-NativeProtection.ps1 -Revert -Apply
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$Strict,
    [switch]$Revert,
    [switch]$AllowSampleSubmission,
    [switch]$Json,
    [string]$StateFile = 'C:\Logs\native-protection.state.json'
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$logFile = 'C:\Logs\NativeProtection.log'

function Write-NLog {
    param([string]$Action, [string]$Detail)
    try {
        $dir = Split-Path -Parent $logFile
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Add-Content -LiteralPath $logFile -Value ('[{0}] {1,-10} {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Action, $Detail) -Encoding UTF8
    } catch { }
}

function Write-NJson {
    param($Object)
    if ($Json) { Write-Host ('NATIVE-JSON:' + ($Object | ConvertTo-Json -Compress -Depth 4)) }
}

# ---------------- ASR 规则表（GUID 为微软官方定义）----------------
# action: 0=关闭 1=拦截 2=仅审计
$AsrRules = @(
    [pscustomobject]@{ Id = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'; Name = '阻止从 lsass.exe 窃取凭据'; Tier = 'safe' },
    [pscustomobject]@{ Id = 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'; Name = '阻止邮件客户端/网页邮箱落地的可执行内容'; Tier = 'safe' },
    [pscustomobject]@{ Id = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'; Name = '阻止 Office 应用创建子进程'; Tier = 'safe' },
    [pscustomobject]@{ Id = '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b'; Name = '阻止 Office 宏调用 Win32 API'; Tier = 'safe' },
    [pscustomobject]@{ Id = '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84'; Name = '阻止 Office 应用向其它进程注入代码'; Tier = 'safe' },
    [pscustomobject]@{ Id = 'd3e037e1-3eb8-44c8-a917-57927947596d'; Name = '阻止 JS/VBS 启动下载来的可执行内容'; Tier = 'safe' },
    [pscustomobject]@{ Id = 'e6db77e5-3df2-4cf1-b95a-636979351e5b'; Name = '阻止通过 WMI 事件订阅持久化'; Tier = 'safe' },
    [pscustomobject]@{ Id = '56a863a9-875e-4185-98a7-b882c64b5ce5'; Name = '阻止滥用有漏洞的已签名驱动'; Tier = 'safe' },
    [pscustomobject]@{ Id = 'c1db55ab-c21a-4637-bb3f-a12568109d35'; Name = '使用高级勒索软件防护'; Tier = 'safe' },
    [pscustomobject]@{ Id = '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c'; Name = '阻止 Adobe Reader 创建子进程'; Tier = 'strict' },
    [pscustomobject]@{ Id = '5beb7efe-fd9a-4556-801d-275e5ffc04cc'; Name = '阻止执行可能被混淆的脚本'; Tier = 'strict' },
    [pscustomobject]@{ Id = '01443614-cd74-433a-b99e-2ecdc07bfc25'; Name = '阻止不满足流行度/年龄/信任条件的可执行文件'; Tier = 'strict' },
    [pscustomobject]@{ Id = 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4'; Name = '阻止从 USB 运行不受信任/未签名进程'; Tier = 'strict' },
    [pscustomobject]@{ Id = 'd1e49aac-8f56-4280-b9ba-993a6d77406c'; Name = '阻止 PSExec/WMI 发起的进程创建'; Tier = 'strict' },
    [pscustomobject]@{ Id = '33ddedf1-c6e0-47cb-833e-de6133960387'; Name = '阻止在安全模式下重启（勒索常用）'; Tier = 'strict' },
    [pscustomobject]@{ Id = 'a8f5898e-1dc8-49a9-9878-85004b8a61e6'; Name = '阻止创建 Web Shell（服务器）'; Tier = 'strict' }
)

function Get-AsrActionName([string]$a) {
    switch ($a) { '1' { '拦截' } '2' { '审计' } '6' { '警告' } default { '未配置' } }
}

# Defender 偏好枚举在部分系统上以数字返回，统一翻成人能读的名字（也便于回滚时原样写回）
function Convert-MpEnum([string]$Kind, $Value) {
    $s = [string]$Value
    $maps = @{
        cfa   = @{ '0' = 'Disabled'; '1' = 'Enabled'; '2' = 'AuditMode' }
        cloud = @{ '0' = 'Default'; '1' = 'Moderate'; '2' = 'High'; '4' = 'HighPlus'; '6' = 'ZeroTolerance' }
        maps  = @{ '0' = 'Disabled'; '1' = 'Basic'; '2' = 'Advanced' }
        pua   = @{ '0' = 'Disabled'; '1' = 'Enabled'; '2' = 'AuditMode' }
        net   = @{ '0' = 'Disabled'; '1' = 'Enabled'; '2' = 'AuditMode' }
        submit = @{ '0' = 'AlwaysPrompt'; '1' = 'SendSafeSamples'; '2' = 'NeverSend'; '3' = 'SendAllSamples' }
    }
    $m = $maps[$Kind]
    if ($m -and $m.ContainsKey($s)) { return $m[$s] }
    return $s
}

function Get-MpState {
    $pref = Get-MpPreference
    $ids = @($pref.AttackSurfaceReductionRules_Ids)
    $acts = @($pref.AttackSurfaceReductionRules_Actions)
    $map = [ordered]@{}
    for ($i = 0; $i -lt $ids.Count; $i++) {
        if (-not $ids[$i]) { continue }
        $key = ([string]$ids[$i]).ToLowerInvariant()
        $act = if ($i -lt $acts.Count) { [string]$acts[$i] } else { '0' }
        $map[$key] = $act
    }
    return [pscustomobject]@{
        Asr        = $map
        Cfa        = Convert-MpEnum 'cfa' $pref.EnableControlledFolderAccess
        CloudLevel = Convert-MpEnum 'cloud' $pref.CloudBlockLevel
        Maps       = Convert-MpEnum 'maps' $pref.MAPSReporting
        Pua        = Convert-MpEnum 'pua' $pref.PUAProtection
        Network    = Convert-MpEnum 'net' $pref.EnableNetworkProtection
        SubmitSamples = Convert-MpEnum 'submit' $pref.SubmitSamplesConsent
        CloudTimeout = [string]$pref.CloudExtendedTimeout
    }
}

# ---------------- 前置检查 ----------------
if (-not (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
    Write-Host '  ❌ 本机没有 Windows Defender 模块（可能已被第三方杀软接管），无法编排原生防护。' -ForegroundColor Red
    Write-NJson ([pscustomobject]@{ ok = $false; skipped = $true; reason = 'no-defender-module' })
    exit 2
}

$mode = if ($Revert) { 'REVERT' } elseif ($Apply) { 'APPLY' } else { 'PREVIEW' }
Write-Host ''
Write-Host ('=== Windows 原生防护编排（' + $mode + $(if ($Strict) { ' / Strict' } else { '' }) + '）===') -ForegroundColor Cyan

$runningMode = ''
try { $runningMode = [string](Get-MpComputerStatus).AMRunningMode } catch { }
if ($runningMode -and $runningMode -notmatch 'Normal') {
    Write-Host ('  ⚠ Defender 当前运行模式：' + $runningMode + '（第三方杀软接管时 ASR 不生效）') -ForegroundColor Yellow
}
if (-not $runningMode) { Write-Host '  ⚠ 无法读取 Defender 运行状态（Get-MpComputerStatus 失败），继续按偏好设置处理。' -ForegroundColor Yellow }

try { $state = Get-MpState } catch {
    Write-Host ('  ❌ 读取 Defender 偏好失败：' + $_.Exception.Message) -ForegroundColor Red
    Write-NJson ([pscustomobject]@{ ok = $false; skipped = $true; reason = 'get-preference-failed' })
    exit 2
}

# ---------------- 回滚 ----------------
if ($Revert) {
    if (-not (Test-Path -LiteralPath $StateFile)) {
        Write-Host ('  ❌ 未找到回滚状态文件：' + $StateFile) -ForegroundColor Red
        Write-Host '     没有留档就不猜着改；如确需关闭，请手工在本机安全中心或 Set-MpPreference 中调整。' -ForegroundColor DarkGray
        Write-NJson ([pscustomobject]@{ ok = $false; skipped = $true; reason = 'no-state-file' })
        exit 4
    }
    $st = Get-Content -LiteralPath $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json
    Write-Host ('  回滚基线：' + $st.applied_at + '（主机 ' + $st.host + $(if ($st.strict) { ' / Strict' } else { '' }) + '）') -ForegroundColor DarkGray

    $priorIds = @()
    $priorActs = @()
    foreach ($p in @($st.asr)) {
        if (-not $p) { continue }
        $priorIds += [string]$p.id
        $priorActs += [int]$p.action
    }
    Write-Host ('  将恢复 ASR 规则 ' + $priorIds.Count + ' 条（其余本次新增的规则一并移除）')
    Write-Host ('  将恢复 受控文件夹访问=' + $st.cfa + ' / 云保护级别=' + $st.cloud + ' / MAPS=' + $st.maps + ' / PUA=' + $st.pua + ' / 网络保护=' + $st.network)
    Write-Host ('  将恢复 样本上报=' + $st.submit + ' / 云保护超时=' + $st.cloud_timeout)

    if (-not $Apply) {
        Write-Host '  （预览，不执行；确认后加 -Apply）' -ForegroundColor DarkGray
        Write-NJson ([pscustomobject]@{ ok = $true; skipped = $true; mode = 'revert-preview'; reason = 'preview' })
        exit 0
    }

    $okAll = $true
    try {
        if ($priorIds.Count -gt 0) {
            Set-MpPreference -AttackSurfaceReductionRules_Ids $priorIds -AttackSurfaceReductionRules_Actions $priorActs -ErrorAction Stop
        } else {
            Set-MpPreference -AttackSurfaceReductionRules_Ids @() -AttackSurfaceReductionRules_Actions @() -ErrorAction Stop
        }
        Write-NLog 'REVERT' ('asr -> ' + $priorIds.Count + ' 条')
        Write-Host '  ✅ ASR 规则已恢复' -ForegroundColor Green
    } catch { $okAll = $false; Write-Host ('  ❌ ASR 恢复失败：' + $_.Exception.Message) -ForegroundColor Red; Write-NLog 'REVERT-FAIL' ('asr: ' + $_.Exception.Message) }

    $restoreMap = @(
        @{ Name = '受控文件夹访问'; Param = 'EnableControlledFolderAccess'; Value = [string]$st.cfa },
        @{ Name = '云保护级别'; Param = 'CloudBlockLevel'; Value = [string]$st.cloud },
        @{ Name = 'MAPS'; Param = 'MAPSReporting'; Value = [string]$st.maps },
        @{ Name = 'PUA 保护'; Param = 'PUAProtection'; Value = [string]$st.pua },
        @{ Name = '网络保护'; Param = 'EnableNetworkProtection'; Value = [string]$st.network },
        @{ Name = '样本上报'; Param = 'SubmitSamplesConsent'; Value = [string]$st.submit },
        @{ Name = '云保护超时'; Param = 'CloudExtendedTimeout'; Value = [string]$st.cloud_timeout }
    )
    foreach ($r in $restoreMap) {
        if ([string]$r.Value -eq '' -or [string]$r.Value -eq 'NotConfigured') { continue }
        try {
            switch ($r.Param) {
                'EnableControlledFolderAccess' { Set-MpPreference -EnableControlledFolderAccess $r.Value -ErrorAction Stop }
                'CloudBlockLevel' { Set-MpPreference -CloudBlockLevel $r.Value -ErrorAction Stop }
                'MAPSReporting' { Set-MpPreference -MAPSReporting $r.Value -ErrorAction Stop }
                'PUAProtection' { Set-MpPreference -PUAProtection $r.Value -ErrorAction Stop }
                'EnableNetworkProtection' { Set-MpPreference -EnableNetworkProtection $r.Value -ErrorAction Stop }
                'SubmitSamplesConsent' { Set-MpPreference -SubmitSamplesConsent $r.Value -ErrorAction Stop }
                'CloudExtendedTimeout' { Set-MpPreference -CloudExtendedTimeout ([uint32]$r.Value) -ErrorAction Stop }
                default { throw ('未知参数：' + $r.Param) }
            }
            Write-Host ('  ✅ 已恢复 ' + $r.Name + ' = ' + $r.Value) -ForegroundColor Green
            Write-NLog 'REVERT' ($r.Param + '=' + $r.Value)
        } catch {
            $okAll = $false
            Write-Host ('  ❌ 恢复 ' + $r.Name + ' 失败：' + $_.Exception.Message) -ForegroundColor Red
            Write-NLog 'REVERT-FAIL' ($r.Param + ': ' + $_.Exception.Message)
        }
    }

    Write-NJson ([pscustomobject]@{ ok = $okAll; skipped = $false; mode = 'revert'; asr_restored = $priorIds.Count })
    if ($okAll) { exit 0 } else { exit 5 }
}

# ---------------- 预览 / 应用 ----------------
$selected = if ($Strict) { @($AsrRules) } else { @($AsrRules | Where-Object { $_.Tier -eq 'safe' }) }
Write-Host ''
Write-Host ('  ASR 规则（本次目标 ' + $selected.Count + ' / 共 ' + $AsrRules.Count + ' 条）:') -ForegroundColor Gray
Write-Host ('  {0,-38} {1,-8} {2,-6} {3}' -f '规则', '档位', '现状', '目标')
Write-Host ('  {0,-38} {1,-8} {2,-6} {3}' -f '----', '----', '----', '----')
$activeNow = 0
foreach ($r in $AsrRules) {
    $key = $r.Id.ToLowerInvariant()
    $cur = if ($state.Asr.Contains($key)) { [string]$state.Asr[$key] } else { '0' }
    if ($cur -eq '1') { $activeNow++ }
    $isSel = @($selected | Where-Object { $_.Id -eq $r.Id }).Count -gt 0
    $target = if ($isSel) { '拦截' } else { '（本次不动）' }
    $color = if ($isSel -and $cur -eq '1') { 'Green' } elseif ($isSel) { 'Yellow' } else { 'DarkGray' }
    Write-Host ('  {0,-38} {1,-8} {2,-6} {3}' -f $r.Name, $r.Tier, (Get-AsrActionName $cur), $target) -ForegroundColor $color
}

$targetCfa = if ($Strict) { 'Enabled' } else { 'AuditMode' }
Write-Host ''
Write-Host ('  受控文件夹访问: 现状=' + $state.Cfa + ' → 目标=' + $targetCfa)
Write-Host ('  云保护级别    : 现状=' + $state.CloudLevel + ' → 目标=High')
Write-Host ('  MAPS 上报     : 现状=' + $state.Maps + ' → 目标=Advanced')
$submitTarget = if ($AllowSampleSubmission) { 'SendSafeSamples' } else { '保持不变（未加 -AllowSampleSubmission）' }
Write-Host ('  样本上报      : 现状=' + $state.SubmitSamples + ' → 目标=' + $submitTarget)
Write-Host ('  云保护超时    : 现状=' + $state.CloudTimeout + ' → 目标=50')
Write-Host ('  潜在有害应用  : 现状=' + $state.Pua + ' → 目标=Enabled')
Write-Host ('  网络保护      : 现状=' + $state.Network + ' → 目标=Enabled')

if (-not $Apply) {
    Write-Host ''
    Write-Host '  （预览，不执行；确认后加 -Apply，更严格加 -Strict -Apply）' -ForegroundColor DarkGray
    Write-NJson ([pscustomobject]@{
            ok = $true; skipped = $true; mode = 'preview'; reason = 'preview'
            asr_target = $selected.Count; asr_active_now = $activeNow
            pua = $state.Pua; cloud = $state.CloudLevel; cfa = $state.Cfa; network = $state.Network
            submit = $state.SubmitSamples; cloud_timeout = $state.CloudTimeout
        })
    exit 0
}

if ($runningMode -and $runningMode -notmatch 'Normal') {
    Write-Host '  ⏭  第三方杀软接管中，跳过写入（强行写 ASR 只会让两台安全软件互相打架）。' -ForegroundColor Yellow
    Write-NJson ([pscustomobject]@{ ok = $true; skipped = $true; mode = 'apply'; reason = ('defender-mode:' + $runningMode) })
    exit 0
}

# 首次应用前留档（后续再次 -Apply 不覆盖基线，保证 -Revert 回到最初状态）
if (-not (Test-Path -LiteralPath $StateFile)) {
    try {
        $dir = Split-Path -Parent $StateFile
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $asrSnapshot = @()
        foreach ($k in $state.Asr.Keys) { $asrSnapshot += [pscustomobject]@{ id = $k; action = [int]$state.Asr[$k] } }
        $snap = [pscustomobject]@{
            version    = 2
            applied_at = (Get-Date).ToString('o')
            host       = $env:COMPUTERNAME
            strict     = [bool]$Strict
            asr        = $asrSnapshot
            cfa        = $state.Cfa
            cloud      = $state.CloudLevel
            maps          = $state.Maps
            pua           = $state.Pua
            network       = $state.Network
            submit        = $state.SubmitSamples
            cloud_timeout = $state.CloudTimeout
        }
        [System.IO.File]::WriteAllText($StateFile, ($snap | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
        Write-Host ('  ℹ 变更前状态已留档：' + $StateFile) -ForegroundColor DarkGray
    } catch {
        Write-Host ('  ❌ 状态留档失败，已中止 Apply（不能保证 -Revert 可回滚）：' + $_.Exception.Message) -ForegroundColor Red
        Write-NLog 'SNAPSHOT-FAIL' $_.Exception.Message
        Write-NJson ([pscustomobject]@{ ok = $false; skipped = $false; mode = 'apply'; reason = 'snapshot-failed' })
        exit 6
    }
}

$errors = @()

# 1) ASR：合并写入（保留其它来源已有的规则）
try {
    $merged = [ordered]@{}
    foreach ($k in $state.Asr.Keys) { $merged[$k] = [int]$state.Asr[$k] }
    foreach ($r in $selected) { $merged[$r.Id.ToLowerInvariant()] = 1 }
    $ids = @($merged.Keys)
    $acts = @($merged.Keys | ForEach-Object { $merged[$_] })
    Set-MpPreference -AttackSurfaceReductionRules_Ids $ids -AttackSurfaceReductionRules_Actions $acts -ErrorAction Stop
    Write-Host ('  ✅ ASR 已写入 ' + $selected.Count + ' 条（合计 ' + $ids.Count + ' 条规则生效）') -ForegroundColor Green
    Write-NLog 'ASR' ($selected.Count.ToString() + ' rules -> block; total=' + $ids.Count)
} catch {
    $errors += ('ASR: ' + $_.Exception.Message)
    Write-Host ('  ❌ ASR 写入失败：' + $_.Exception.Message) -ForegroundColor Red
    Write-NLog 'ASR-FAIL' $_.Exception.Message
}

# 2) 受控文件夹访问
try {
    Set-MpPreference -EnableControlledFolderAccess $targetCfa -ErrorAction Stop
    Write-Host ('  ✅ 受控文件夹访问 = ' + $targetCfa) -ForegroundColor Green
    Write-NLog 'CFA' $targetCfa
} catch {
    $errors += ('CFA: ' + $_.Exception.Message)
    Write-Host ('  ❌ 受控文件夹访问设置失败：' + $_.Exception.Message) -ForegroundColor Red
}

# 3) 云保护 / 上报 / PUA / 网络保护
try {
    Set-MpPreference -MAPSReporting Advanced -ErrorAction Stop
    Set-MpPreference -CloudBlockLevel High -ErrorAction Stop
    try { Set-MpPreference -CloudExtendedTimeout 50 -ErrorAction Stop } catch {
        Write-Host ('  ⚠ 云保护超时设置失败（继续）：' + $_.Exception.Message) -ForegroundColor Yellow
    }
    if ($AllowSampleSubmission) {
        Set-MpPreference -SubmitSamplesConsent SendSafeSamples -ErrorAction Stop
    }
    Write-Host ('  ✅ 云保护 = High（MAPS=Advanced；样本上报=' + $(if ($AllowSampleSubmission) { 'SendSafeSamples' } else { '保持不变' }) + '）') -ForegroundColor Green
    Write-NLog 'CLOUD' ('High/Advanced; submit=' + $(if ($AllowSampleSubmission) { 'SendSafeSamples' } else { 'unchanged' }))
} catch {
    $errors += ('CLOUD: ' + $_.Exception.Message)
    Write-Host ('  ❌ 云保护设置失败：' + $_.Exception.Message) -ForegroundColor Red
}

try {
    Set-MpPreference -PUAProtection Enabled -ErrorAction Stop
    Write-Host '  ✅ 潜在有害应用（PUA）= Enabled' -ForegroundColor Green
    Write-NLog 'PUA' 'Enabled'
} catch {
    $errors += ('PUA: ' + $_.Exception.Message)
    Write-Host ('  ❌ PUA 设置失败：' + $_.Exception.Message) -ForegroundColor Red
}

try {
    Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction Stop
    Write-Host '  ✅ 网络保护 = Enabled' -ForegroundColor Green
    Write-NLog 'NETWORK' 'Enabled'
} catch {
    $errors += ('NETWORK: ' + $_.Exception.Message)
    Write-Host ('  ❌ 网络保护设置失败：' + $_.Exception.Message) -ForegroundColor Red
}

# 4) 复核
$after = $null
try { $after = Get-MpState } catch { }
$activeAfter = 0
if ($after) {
    foreach ($r in $selected) { if ($after.Asr.Contains($r.Id.ToLowerInvariant()) -and $after.Asr[$r.Id.ToLowerInvariant()] -eq '1') { $activeAfter++ } }
}
Write-Host ''
Write-Host ('  复核：ASR 目标 ' + $selected.Count + ' 条中已生效 ' + $activeAfter + ' 条；PUA=' + $(if ($after) { $after.Pua } else { '?' }) + '；云保护=' + $(if ($after) { $after.CloudLevel } else { '?' }) + '；CFA=' + $(if ($after) { $after.Cfa } else { '?' })) -ForegroundColor $(if ($activeAfter -eq $selected.Count -and $errors.Count -eq 0) { 'Green' } else { 'Yellow' })
Write-Host ('  审计日志：' + $logFile) -ForegroundColor DarkGray

Write-NJson ([pscustomobject]@{
        ok             = ($errors.Count -eq 0)
        skipped        = $false
        mode           = 'apply'
        strict         = [bool]$Strict
        asr_target     = $selected.Count
        asr_active     = $activeAfter
        submit         = $(if ($AllowSampleSubmission) { 'SendSafeSamples' } else { 'unchanged' })
        pua            = $(if ($after) { $after.Pua } else { 'unknown' })
        cloud          = $(if ($after) { $after.CloudLevel } else { 'unknown' })
        cfa            = $(if ($after) { $after.Cfa } else { 'unknown' })
        network        = $(if ($after) { $after.Network } else { 'unknown' })
        errors         = $errors
    })

if ($errors.Count -gt 0) { exit 5 }
exit 0
