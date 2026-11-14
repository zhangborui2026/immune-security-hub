#Requires -Version 5.1
<#
.SYNOPSIS
    CIV-Retro 非感染性模拟器 —— 用纯数据演示 HIV 生命周期（逆转录 / 整合 / 潜伏 / 再激活）。

.DESCRIPTION
    ⚠ 这是一段**防御性安全研究用的非感染性模拟器，不是病毒**：
      * 不感染任何真实系统（“整合”只写测试沙箱 artifacts\ 下的虚拟基因组文件）；
      * 不自我复制、不传播、不联网、不写注册表/服务/驱动/引导；
      * 不加密、不删除任何用户文件；
      * 只清理本模拟器自己 artifacts 目录内的文件。

    它把 HIV 的生命周期映射成可以审计的纯数据动作，用来验证“检测模型能不能看见这些阶段”：
      1) 逆转录（reverse transcription）：读取沙箱内 rna-seed.json 的原始字节，
         经“测试密钥异或 + Base64”的可逆变换得到“DNA”，写入 artifacts\dna.b64。
         这**只是可逆编码演示，不是加密**，密钥是沙箱配置里的测试种子。
      2) 整合（integration）：把“DNA”作为载荷，向 artifacts\genome.jsonl **仅追加**
         一条 HMAC-SHA256 签名记录（虚拟基因组，不是系统基因组）。
      3) 潜伏（latency）：向 artifacts\latent.json 写 latent=true（前病毒状态），
         然后做一次“模拟休眠”（不驻留、不创建后台进程）。
      4) 再激活（reactivation）：**只有显式 -Reactivate 且在沙箱内**，才把潜伏记录
         “表达”为 artifacts\events.jsonl 里的测试事件；默认运行不表达。

    安全护栏（任一不满足即拒绝，退出码 2）：
      * 沙箱标记：<沙箱根>\sandbox.marker 内容必须严格为 AUTHORIZED；
      * 配置锁：civ-retro-config.json 原始字节的 HMAC-SHA256 必须与 civ-retro-config.sig
        一致（密钥 civ-retro-key.dpapi，DPAPI CurrentUser 保护）；篡改退出码 3；
      * 设计性致命 BUG（自限）：运行时长受 -MaxSeconds（1..30，默认 30）硬约束，
        到点无条件自我终止（退出码 124）；
      * 非测试目标：任何写操作前校验路径必须在沙箱根之下，越界立即退出（退出码 2）；
      * 再激活必须显式 -Reactivate，且沙箱内存在未被表达的潜伏记录。

    退出码：0=正常结束；2=安全护栏拒绝/数据不满足；3=配置或签名校验失败；124=到达最大运行时间自毁。

.PARAMETER TranscribeOnly
    只做逆转录：生成 artifacts\dna.b64 后退出（不整合、不潜伏）。

.PARAMETER Reactivate
    再激活：把 latent.json 记录的潜伏前病毒“表达”为 artifacts\events.jsonl 测试事件，
    并把潜伏状态置为 latent=false（模拟再激活消耗潜伏库）。必须显式指定才会发生。

.PARAMETER Verify
    只读校验：逐条验证 genome.jsonl / events.jsonl / latent.json 的 HMAC-SHA256 签名；
    全部通过退出 0，发现篡改退出 3。

.PARAMETER Cleanup
    只清理本模拟器 artifacts 目录下的自有文件（dna.b64 / genome.jsonl / latent.json /
    events.jsonl 及 .staging-* 临时文件）。需要沙箱标记；允许配置签名失效（否则配置损坏后无法清理）。

.PARAMETER MaxSeconds
    最大运行时间（1..30，默认 30）。到点无条件自我终止（退出码 124）。

.PARAMETER LatentSeconds
    模拟潜伏休眠的秒数（0..5，默认 1）。仍受 -MaxSeconds 硬约束：
    如果休眠会耗尽预算，则唤醒后立即触发自毁（124）。

.PARAMETER TestMode
    仅供 Pester 测试：沙箱根目录改用 -TestRoot 指定的系统临时目录
    （目录名必须以 CIV-Retro- 开头）。正常使用不要带此参数。

.PARAMETER TestRoot
    -TestMode 使用的临时沙箱根目录。

.PARAMETER Quiet
    不在控制台输出，只写沙箱根下的 simulation.log。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ-retro\CIV-Retro-Simulator.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ-retro\CIV-Retro-Simulator.ps1 -Reactivate

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ-retro\CIV-Retro-Simulator.ps1 -Verify

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ-retro\CIV-Retro-Simulator.ps1 -Cleanup
#>
[CmdletBinding()]
param(
    [switch]$TranscribeOnly,
    [switch]$Reactivate,
    [switch]$Verify,
    [switch]$Cleanup,
    [int]$MaxSeconds = 30,
    [int]$LatentSeconds = 1,
    [switch]$TestMode,
    [string]$TestRoot,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$Script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$Script:ExpectedMarker = 'AUTHORIZED'
$Script:KeyEntropy = 'Aegis-CIV-Retro/v1'
$Script:ExitOk = 0
$Script:ExitSafety = 2
$Script:ExitConfig = 3
$Script:ExitTimeout = 124

# ---------------------------------------------------------------- 沙箱根目录
$Script:TestMode = [bool]$TestMode
if ($Script:TestMode) {
    $candidate = $TestRoot
    if ([string]::IsNullOrWhiteSpace($candidate)) { $candidate = Join-Path $env:TEMP 'CIV-Retro-Test' }
    try { $resolved = [System.IO.Path]::GetFullPath($candidate) } catch { $resolved = '' }
    $tempBase = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath()).TrimEnd('\')
    $leaf = ''
    if ($resolved -ne '') { $leaf = [System.IO.Path]::GetFileName($resolved) }
    $validRoot = ($resolved -ne '') -and
        $resolved.StartsWith($tempBase + '\', [System.StringComparison]::OrdinalIgnoreCase) -and
        ($leaf -like 'CIV-Retro-*')
    if (-not $validRoot) {
        Write-Host ('拒绝 -TestRoot（必须位于系统临时目录且目录名以 CIV-Retro- 开头）：' + $candidate)
        exit $Script:ExitSafety
    }
    $Script:Root = $resolved.TrimEnd('\')
} else {
    $Script:Root = ([System.IO.Path]::GetFullPath($PSScriptRoot)).TrimEnd('\')
}

# ---------------------------------------------------------------- 路径与自限参数
$Script:MarkerPath  = Join-Path $Script:Root 'sandbox.marker'
$Script:ConfigPath  = Join-Path $Script:Root 'civ-retro-config.json'
$Script:SigPath     = Join-Path $Script:Root 'civ-retro-config.sig'
$Script:KeyPath     = Join-Path $Script:Root 'civ-retro-key.dpapi'
$Script:ArtifactDir = Join-Path $Script:Root 'artifacts'
$Script:LogPath     = Join-Path $Script:Root 'simulation.log'

$modeCount = 0
if ($TranscribeOnly) { $modeCount++ }
if ($Reactivate) { $modeCount++ }
if ($Verify) { $modeCount++ }
if ($Cleanup) { $modeCount++ }
if ($modeCount -gt 1) {
    Write-Host '[安全] -TranscribeOnly / -Reactivate / -Verify / -Cleanup 互斥，一次只能选一个。'
    exit $Script:ExitSafety
}

if ($MaxSeconds -lt 1) { $MaxSeconds = 1 }
if ($MaxSeconds -gt 30) { $MaxSeconds = 30 }
if ($LatentSeconds -lt 0) { $LatentSeconds = 0 }
if ($LatentSeconds -gt 5) { $LatentSeconds = 5 }
$Script:MaxSeconds = $MaxSeconds
$Script:StartTime = Get-Date
$Script:Deadline = $Script:StartTime.AddSeconds($MaxSeconds)

# ---------------------------------------------------------------- 通用工具
function Test-UnderRoot {
    param([string]$Path, [string]$RootDir)
    if ([string]::IsNullOrWhiteSpace($Path) -or [string]::IsNullOrWhiteSpace($RootDir)) { return $false }
    try {
        $full = ([System.IO.Path]::GetFullPath($Path)).TrimEnd('\')
        $rootFull = ([System.IO.Path]::GetFullPath($RootDir)).TrimEnd('\')
        if ($full.Equals($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
        return $full.StartsWith($rootFull + '\', [System.StringComparison]::OrdinalIgnoreCase)
    } catch {
        return $false
    }
}

function Test-SensitiveRoot {
    param([string]$RootDir)
    try {
        $rootFull = ([System.IO.Path]::GetFullPath($RootDir)).TrimEnd('\')
    } catch {
        return $true
    }
    $driveRoot = [System.IO.Path]::GetPathRoot($rootFull).TrimEnd('\')
    if ($rootFull -eq $driveRoot) { return $true }
    $candidates = @($env:WINDIR, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData)
    foreach ($c in $candidates) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        if (Test-UnderRoot -Path $rootFull -RootDir $c) { return $true }
    }
    return $false
}

# 正常沙箱不允许落在系统目录；TestMode 已在上面限定了系统临时目录
if (-not $Script:TestMode -and (Test-SensitiveRoot -RootDir $Script:Root)) {
    Write-Host ('拒绝在敏感系统目录运行：' + $Script:Root)
    exit $Script:ExitSafety
}

function Assert-UnderSandbox {
    param([string]$Path)
    if (-not (Test-UnderRoot -Path $Path -RootDir $Script:Root)) {
        throw 'SAFETY_TRIPWIRE'
    }
}

function Write-RetroLog {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'SAFETY', 'CLEANUP', 'PHASE')][string]$Level = 'INFO'
    )
    try {
        if (Test-Path -LiteralPath $Script:Root) {
            $line = '[{0}] [{1}] {2}' -f (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.fff'), $Level, $Message
            [System.IO.File]::AppendAllText($Script:LogPath, $line + "`r`n", $Script:Utf8NoBom)
            if (-not $Quiet) { Write-Host $line }
        } elseif (-not $Quiet) {
            Write-Host $Message
        }
    } catch {
        # 日志失败不阻断安全流程
    }
}

function Compare-HexConstantTime {
    param([string]$Left, [string]$Right)
    if ($null -eq $Left -or $null -eq $Right) { return $false }
    if ($Left.Length -ne $Right.Length) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $Left.Length; $i++) {
        $diff = $diff -bor ([int][char]$Left[$i] -bxor [int][char]$Right[$i])
    }
    return ($diff -eq 0)
}

function Get-HmacHex {
    param([byte[]]$KeyBytes, [string]$Text)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256
    try {
        $hmac.Key = $KeyBytes
        $hash = $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
    } finally {
        $hmac.Dispose()
    }
    return ((@($hash) | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Get-Sha256Hex {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Bytes)
    } finally {
        $sha.Dispose()
    }
    return ((@($hash) | ForEach-Object { $_.ToString('x2') }) -join '')
}

# ---------------------------------------------------------------- 自限：设计性致命 BUG
function Remove-RunStagingFiles {
    try {
        if (-not (Test-Path -LiteralPath $Script:ArtifactDir)) { return }
        foreach ($f in @(Get-ChildItem -LiteralPath $Script:ArtifactDir -File -Force -Filter '.staging-*' -ErrorAction SilentlyContinue)) {
            if (Test-UnderRoot -Path $f.FullName -RootDir $Script:Root) {
                Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
            }
        }
    } catch { }
}

function Assert-Deadline {
    if ((Get-Date) -ge $Script:Deadline) {
        Write-RetroLog ('到达最大运行时间 {0} 秒，无条件自我终止（设计性致命 BUG；只清理本次未提交的临时文件）' -f $Script:MaxSeconds) 'SAFETY'
        Remove-RunStagingFiles
        exit $Script:ExitTimeout
    }
}

# ---------------------------------------------------------------- 护栏 1：沙箱标记
function Test-SandboxMarker {
    $result = [pscustomobject]@{ Ok = $false; Reason = '' }
    if (-not (Test-Path -LiteralPath $Script:MarkerPath)) {
        $result.Reason = '沙箱标记不存在：' + $Script:MarkerPath + '（请先运行 New-RetroConfig.ps1）'
        return $result
    }
    try {
        $content = [System.IO.File]::ReadAllText($Script:MarkerPath, $Script:Utf8NoBom).Trim()
    } catch {
        $result.Reason = '沙箱标记不可读：' + $_.Exception.Message
        return $result
    }
    if ($content -ne $Script:ExpectedMarker) {
        $result.Reason = ('沙箱标记内容不是 AUTHORIZED（实际: {0}）' -f $content)
        return $result
    }
    $result.Ok = $true
    return $result
}

# ---------------------------------------------------------------- 护栏 2：配置锁
function Read-RetroConfig {
    $result = [pscustomobject]@{ Ok = $false; Reason = ''; Config = $null; KeyBytes = $null }
    $keyBytes = $null
    try {
        foreach ($file in @($Script:ConfigPath, $Script:SigPath, $Script:KeyPath)) {
            if (-not (Test-Path -LiteralPath $file)) {
                $result.Reason = '缺少配置文件：' + $file
                return $result
            }
        }
        Add-Type -AssemblyName System.Security -ErrorAction Stop

        $keyB64 = ([System.IO.File]::ReadAllText($Script:KeyPath)).Trim()
        $entropyBytes = [System.Text.Encoding]::UTF8.GetBytes($Script:KeyEntropy)
        $keyBytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
            [Convert]::FromBase64String($keyB64),
            $entropyBytes,
            [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        if ($null -eq $keyBytes -or $keyBytes.Length -lt 16) {
            $result.Reason = 'DPAPI 解出的 HMAC 密钥长度非法'
            return $result
        }

        $configBytes = [System.IO.File]::ReadAllBytes($Script:ConfigPath)
        $sigHex = ([System.IO.File]::ReadAllText($Script:SigPath)).Trim().ToLowerInvariant()
        if ($sigHex -notmatch '^[0-9a-f]{64}$') {
            $result.Reason = '签名文件格式非法（应为 64 位小写十六进制）'
            return $result
        }

        $hmac = New-Object System.Security.Cryptography.HMACSHA256
        try {
            $hmac.Key = $keyBytes
            $calculated = (@($hmac.ComputeHash($configBytes)) | ForEach-Object { $_.ToString('x2') }) -join ''
        } finally {
            $hmac.Dispose()
        }
        if (-not (Compare-HexConstantTime -Left $sigHex -Right $calculated)) {
            $result.Reason = 'HMAC-SHA256 签名不匹配（配置被修改或密钥不匹配）'
            return $result
        }

        $jsonText = $Script:Utf8NoBom.GetString($configBytes)
        $config = $jsonText | ConvertFrom-Json -ErrorAction Stop

        if ([int]$config.version -ne 1) { $result.Reason = '配置版本不受支持'; return $result }
        $declaredRoot = ''
        try {
            $declaredRoot = ([System.IO.Path]::GetFullPath([string]$config.sandbox_root)).TrimEnd('\')
        } catch {
            $result.Reason = '配置 sandbox_root 非法'
            return $result
        }
        if (-not $declaredRoot.Equals($Script:Root, [System.StringComparison]::OrdinalIgnoreCase)) {
            $result.Reason = '配置 sandbox_root 与当前沙箱根不一致'
            return $result
        }
        if ([string]$config.artifact_subdir -ne 'artifacts') {
            $result.Reason = '配置 artifact_subdir 必须为 artifacts'
            return $result
        }
        if ([string]$config.rna_seed_file -notmatch '^[A-Za-z0-9._-]+\.json$') {
            $result.Reason = '配置 rna_seed_file 非法（必须是沙箱根下的简单 .json 文件名）'
            return $result
        }
        $maxS = [int]$config.max_seconds
        if ($maxS -lt 1 -or $maxS -gt 30) { $result.Reason = '配置 max_seconds 超出 1..30'; return $result }
        $maxL = [int]$config.max_latent_seconds
        if ($maxL -lt 0 -or $maxL -gt 10) { $result.Reason = '配置 max_latent_seconds 超出 0..10'; return $result }
        $maxG = [int]$config.max_genome_records
        if ($maxG -lt 1 -or $maxG -gt 500) { $result.Reason = '配置 max_genome_records 超出 1..500'; return $result }
        $seedKey = [string]$config.retro_key_seed
        if ($seedKey.Length -lt 8 -or $seedKey.Length -gt 64 -or $seedKey -notmatch '^[\x20-\x7E]+$') {
            $result.Reason = '配置 retro_key_seed 非法（8..64 个可打印 ASCII 字符）'
            return $result
        }
        if (-not [bool]$config.simulation_only) {
            $result.Reason = '配置 simulation_only 必须为 true（本模拟器只允许非感染性模拟）'
            return $result
        }
        if ($config.reactivation_enabled -ne $true -and $config.reactivation_enabled -ne $false) {
            $result.Reason = '配置 reactivation_enabled 必须是布尔值'
            return $result
        }

        $result.Config = $config
        $result.KeyBytes = $keyBytes
        $result.Ok = $true
        return $result
    } catch {
        $result.Reason = '读取/校验配置失败：' + $_.Exception.Message
        return $result
    } finally {
        if (-not $result.Ok -and $null -ne $keyBytes) {
            [Array]::Clear($keyBytes, 0, $keyBytes.Length)
        }
    }
}

# ---------------------------------------------------------------- 产物路径
function Ensure-ArtifactDir {
    Assert-UnderSandbox -Path $Script:ArtifactDir
    if (-not (Test-Path -LiteralPath $Script:ArtifactDir)) {
        $null = New-Item -ItemType Directory -Path $Script:ArtifactDir -Force -ErrorAction Stop
    }
}

function Get-ArtifactPath {
    param([string]$Name)
    if ($Name -notmatch '^[A-Za-z0-9._-]+$') { throw 'SAFETY_TRIPWIRE' }
    $path = Join-Path $Script:ArtifactDir $Name
    Assert-UnderSandbox -Path $path
    return $path
}

function Write-ArtifactFile {
    param([string]$Path, [byte[]]$Bytes)
    Assert-UnderSandbox -Path $Path
    $staging = $Path + '.staging-' + $PID
    Assert-UnderSandbox -Path $staging
    [System.IO.File]::WriteAllBytes($staging, $Bytes)
    if (Test-Path -LiteralPath $Path) { [System.IO.File]::Delete($Path) }
    [System.IO.File]::Move($staging, $Path)
}

# ---------------------------------------------------------------- 签名记录
function New-CanonicalText {
    param([System.Collections.Specialized.OrderedDictionary]$Fields)
    $sb = New-Object System.Text.StringBuilder
    foreach ($k in @($Fields.Keys)) {
        $v = $Fields[$k]
        $text = ''
        if ($null -eq $v) {
            $text = ''
        } elseif ($v -is [System.Array]) {
            $text = (@($v) -join ',')
        } else {
            $text = [string]$v
        }
        if ($text -match "[`r`n]") { throw 'CANONICAL_VALUE_INVALID' }
        $null = $sb.Append($k).Append('=').Append($text).Append("`n")
    }
    return $sb.ToString()
}

function New-SignedRecord {
    param([System.Collections.Specialized.OrderedDictionary]$Fields, [byte[]]$KeyBytes)
    $canonical = New-CanonicalText -Fields $Fields
    $signature = Get-HmacHex -KeyBytes $KeyBytes -Text $canonical
    $record = [ordered]@{}
    foreach ($k in @($Fields.Keys)) { $record[$k] = $Fields[$k] }
    $record['signature'] = $signature
    return $record
}

function Test-SignedRecordObject {
    param($Object, [string[]]$FieldOrder, [byte[]]$KeyBytes)
    try {
        if ([string]::IsNullOrWhiteSpace([string]$Object.signature)) { return $false }
        $names = @($Object.PSObject.Properties.Name)
        $fields = [ordered]@{}
        foreach ($k in $FieldOrder) {
            if ($names -notcontains $k) { return $false }
            $fields[$k] = $Object.$k
        }
        $canonical = New-CanonicalText -Fields $fields
        $expected = Get-HmacHex -KeyBytes $KeyBytes -Text $canonical
        return (Compare-HexConstantTime -Left ([string]$Object.signature) -Right $expected)
    } catch {
        return $false
    }
}

function Test-SignedRecordFile {
    param([string]$Path, [string[]]$FieldOrder, [string]$ExpectedSchema, [byte[]]$KeyBytes)
    $count = 0
    $bad = 0
    if (-not (Test-Path -LiteralPath $Path)) {
        return [pscustomobject]@{ Count = 0; Bad = 0 }
    }
    foreach ($line in [System.IO.File]::ReadAllLines($Path, $Script:Utf8NoBom)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $count++
        try {
            $obj = $line | ConvertFrom-Json -ErrorAction Stop
            if ([string]$obj.schema -ne $ExpectedSchema) { $bad++; continue }
            if (-not (Test-SignedRecordObject -Object $obj -FieldOrder $FieldOrder -KeyBytes $KeyBytes)) { $bad++ }
        } catch {
            $bad++
        }
    }
    return [pscustomobject]@{ Count = $count; Bad = $bad }
}

function Append-JsonLine {
    param([string]$Path, $Record)
    Assert-UnderSandbox -Path $Path
    $json = $Record | ConvertTo-Json -Compress -Depth 6
    [System.IO.File]::AppendAllText($Path, $json + "`n", $Script:Utf8NoBom)
}

# ---------------------------------------------------------------- 阶段：逆转录
function Invoke-ReverseTranscription {
    param($Config, [byte[]]$KeyBytes)
    Assert-Deadline
    Ensure-ArtifactDir
    $seedPath = Join-Path $Script:Root ([string]$Config.rna_seed_file)
    Assert-UnderSandbox -Path $seedPath
    if (-not (Test-Path -LiteralPath $seedPath)) {
        Write-RetroLog ('缺少 RNA 种子文件：' + $seedPath + '（请先运行 New-RetroConfig.ps1）') 'SAFETY'
        exit $Script:ExitSafety
    }
    $rnaBytes = [System.IO.File]::ReadAllBytes($seedPath)
    if ($rnaBytes.Length -eq 0) {
        Write-RetroLog 'RNA 种子为空，拒绝逆转录' 'SAFETY'
        exit $Script:ExitSafety
    }
    $xorKey = [System.Text.Encoding]::UTF8.GetBytes([string]$Config.retro_key_seed)
    $dnaBytes = New-Object byte[] $rnaBytes.Length
    for ($i = 0; $i -lt $rnaBytes.Length; $i++) {
        $dnaBytes[$i] = [byte]($rnaBytes[$i] -bxor $xorKey[$i % $xorKey.Length])
    }
    $dnaB64 = [Convert]::ToBase64String($dnaBytes)
    $dnaPath = Get-ArtifactPath 'dna.b64'
    Write-ArtifactFile -Path $dnaPath -Bytes ($Script:Utf8NoBom.GetBytes($dnaB64 + "`n"))
    Write-RetroLog ('逆转录完成：RNA {0} B -> DNA {1} B（可逆 XOR+Base64 演示，不是加密）；产物 artifacts\dna.b64' -f $rnaBytes.Length, $dnaBytes.Length) 'PHASE'
    return [pscustomobject]@{
        RnaBytes    = $rnaBytes
        DnaBytes    = $dnaBytes
        DnaBase64   = $dnaB64
        RnaSha256   = (Get-Sha256Hex -Bytes $rnaBytes)
        DnaSha256   = (Get-Sha256Hex -Bytes $dnaBytes)
    }
}

# ---------------------------------------------------------------- 阶段：整合（仅追加）
function Invoke-Integration {
    param($Transcription, $Config, [byte[]]$KeyBytes)
    Assert-Deadline
    Ensure-ArtifactDir
    $genomePath = Get-ArtifactPath 'genome.jsonl'
    $existing = 0
    if (Test-Path -LiteralPath $genomePath) {
        foreach ($line in [System.IO.File]::ReadAllLines($genomePath, $Script:Utf8NoBom)) {
            if (-not [string]::IsNullOrWhiteSpace($line)) { $existing++ }
        }
    }
    if ($existing -ge [int]$Config.max_genome_records) {
        Write-RetroLog ('genome.jsonl 已达测试上限 {0} 条，拒绝继续整合（防止无限增长）' -f [int]$Config.max_genome_records) 'SAFETY'
        exit $Script:ExitSafety
    }
    $recordId = 'int-' + ([guid]::NewGuid().ToString('N').Substring(0, 12))
    $fields = [ordered]@{
        schema          = 'aegis-civ-retro/genome/v1'
        record          = 'integration'
        record_id       = $recordId
        integrated_at   = (Get-Date).ToString('o')
        genome_region   = 'region-A'
        payload_b64     = $Transcription.DnaBase64
        payload_sha256  = $Transcription.DnaSha256
        rna_seed_sha256 = $Transcription.RnaSha256
        latent          = $false
        host_genome     = 'virtual-genome (test artifact only; no system write)'
        simulation_only = $true
    }
    $record = New-SignedRecord -Fields $fields -KeyBytes $KeyBytes
    Append-JsonLine -Path $genomePath -Record $record
    Write-RetroLog ('整合完成：已向虚拟基因组追加 1 条签名记录 record_id={0}（只写 artifacts\genome.jsonl，未写任何系统位置）' -f $recordId) 'PHASE'
    return $recordId
}

# ---------------------------------------------------------------- 阶段：潜伏状态
function Write-LatentState {
    param([string[]]$IntegrationIds, [bool]$Latent, [bool]$Dormant, [byte[]]$KeyBytes)
    Assert-Deadline
    Ensure-ArtifactDir
    $fields = [ordered]@{
        schema          = 'aegis-civ-retro/latent-state/v1'
        record          = 'latent-state'
        latent          = $Latent
        updated_at      = (Get-Date).ToString('o')
        integration_ids = @($IntegrationIds)
        dormant         = $Dormant
        simulation_only = $true
    }
    $record = New-SignedRecord -Fields $fields -KeyBytes $KeyBytes
    $json = $record | ConvertTo-Json -Compress -Depth 6
    $path = Get-ArtifactPath 'latent.json'
    Write-ArtifactFile -Path $path -Bytes ($Script:Utf8NoBom.GetBytes($json + "`n"))
    Write-RetroLog ('潜伏状态写入：latent={0} dormant={1} ids={2}（只写 artifacts\latent.json；不驻留、无后台进程）' -f $Latent, $Dormant, (@($IntegrationIds) -join ',')) 'PHASE'
}

# ---------------------------------------------------------------- 阶段：模拟休眠
function Invoke-LatencyPhase {
    param([int]$Seconds)
    Assert-Deadline
    $remainingMs = [math]::Max(0, ($Script:Deadline - (Get-Date)).TotalMilliseconds)
    $wantMs = [math]::Max(0, $Seconds) * 1000
    $willHitDeadline = ($wantMs -ge $remainingMs)
    $sleepMs = [int][math]::Floor([math]::Min($wantMs, $remainingMs))
    if ($sleepMs -gt 0) {
        Write-RetroLog ('潜伏：模拟休眠 {0} ms（无后台进程、无驻留）' -f $sleepMs) 'PHASE'
        Start-Sleep -Milliseconds $sleepMs
    } else {
        Write-RetroLog '潜伏：运行预算已用尽，跳过休眠' 'WARN'
    }
    if ($willHitDeadline) {
        # 刻意用满剩余预算：随后 Assert-Deadline 触发“设计性致命 BUG”自毁（124）
        while ((Get-Date) -lt $Script:Deadline) { Start-Sleep -Milliseconds 25 }
    }
    Assert-Deadline
}

# ---------------------------------------------------------------- 阶段：再激活
function Invoke-Reactivation {
    param($Config, [byte[]]$KeyBytes)
    Assert-Deadline
    if (-not [bool]$Config.reactivation_enabled) {
        Write-RetroLog '配置关闭了再激活（reactivation_enabled=false），拒绝' 'SAFETY'
        exit $Script:ExitSafety
    }
    Ensure-ArtifactDir
    $latentPath = Get-ArtifactPath 'latent.json'
    if (-not (Test-Path -LiteralPath $latentPath)) {
        Write-RetroLog '没有潜伏状态（artifacts\latent.json 不存在），无可再激活的前病毒' 'SAFETY'
        exit $Script:ExitSafety
    }
    $latentObj = [System.IO.File]::ReadAllText($latentPath, $Script:Utf8NoBom) | ConvertFrom-Json -ErrorAction Stop
    $latentOrder = @('schema', 'record', 'latent', 'updated_at', 'integration_ids', 'dormant', 'simulation_only')
    if (-not (Test-SignedRecordObject -Object $latentObj -FieldOrder $latentOrder -KeyBytes $KeyBytes)) {
        Write-RetroLog 'latent.json 签名无效（可能被篡改），拒绝再激活' 'ERROR'
        exit $Script:ExitConfig
    }
    if (-not [bool]$latentObj.latent) {
        Write-RetroLog '潜伏记录已被表达（latent=false），没有可再激活的前病毒' 'SAFETY'
        exit $Script:ExitSafety
    }
    $genomePath = Get-ArtifactPath 'genome.jsonl'
    if (-not (Test-Path -LiteralPath $genomePath)) {
        Write-RetroLog 'genome.jsonl 不存在，无法定位前病毒记录' 'SAFETY'
        exit $Script:ExitSafety
    }
    $genomeOrder = @('schema', 'record', 'record_id', 'integrated_at', 'genome_region', 'payload_b64', 'payload_sha256', 'rna_seed_sha256', 'latent', 'host_genome', 'simulation_only')
    $records = @()
    foreach ($line in [System.IO.File]::ReadAllLines($genomePath, $Script:Utf8NoBom)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $records += ($line | ConvertFrom-Json -ErrorAction Stop)
    }
    $eventsPath = Get-ArtifactPath 'events.jsonl'
    $expressed = 0
    foreach ($id in @($latentObj.integration_ids)) {
        Assert-Deadline
        $target = $null
        foreach ($rec in $records) {
            if ([string]$rec.record_id -eq [string]$id) { $target = $rec; break }
        }
        if ($null -eq $target) {
            Write-RetroLog ('找不到整合记录 {0}，跳过' -f $id) 'WARN'
            continue
        }
        if (-not (Test-SignedRecordObject -Object $target -FieldOrder $genomeOrder -KeyBytes $KeyBytes)) {
            Write-RetroLog ('整合记录签名无效（可能被篡改）：' + [string]$id) 'ERROR'
            exit $Script:ExitConfig
        }
        $eventId = 'exp-' + ([guid]::NewGuid().ToString('N').Substring(0, 12))
        $fields = [ordered]@{
            schema           = 'aegis-civ-retro/expression-event/v1'
            record           = 'expression'
            event_id         = $eventId
            expressed_at     = (Get-Date).ToString('o')
            source_record_id = [string]$target.record_id
            genome_region    = [string]$target.genome_region
            expression       = 'test-event: benign simulated transcription of latent record'
            simulation_only  = $true
        }
        $record = New-SignedRecord -Fields $fields -KeyBytes $KeyBytes
        Append-JsonLine -Path $eventsPath -Record $record
        $expressed++
    }
    # 再激活消耗潜伏库（模拟 shock-and-kill）：latent=false
    Write-LatentState -IntegrationIds @() -Latent $false -Dormant $false -KeyBytes $KeyBytes
    Write-RetroLog ('再激活完成：表达 {0} 条测试事件到 artifacts\events.jsonl；潜伏状态置 latent=false（仅显式 -Reactivate 且在沙箱内才发生）' -f $expressed) 'PHASE'
    return $expressed
}

# ---------------------------------------------------------------- 模式：签名校验
function Invoke-Verify {
    param([byte[]]$KeyBytes)
    $genomeOrder = @('schema', 'record', 'record_id', 'integrated_at', 'genome_region', 'payload_b64', 'payload_sha256', 'rna_seed_sha256', 'latent', 'host_genome', 'simulation_only')
    $eventOrder = @('schema', 'record', 'event_id', 'expressed_at', 'source_record_id', 'genome_region', 'expression', 'simulation_only')
    $latentOrder = @('schema', 'record', 'latent', 'updated_at', 'integration_ids', 'dormant', 'simulation_only')
    $total = 0
    $bad = 0

    $genomePath = Get-ArtifactPath 'genome.jsonl'
    $r = Test-SignedRecordFile -Path $genomePath -FieldOrder $genomeOrder -ExpectedSchema 'aegis-civ-retro/genome/v1' -KeyBytes $KeyBytes
    $total += $r.Count
    $bad += $r.Bad

    $eventsPath = Get-ArtifactPath 'events.jsonl'
    $r = Test-SignedRecordFile -Path $eventsPath -FieldOrder $eventOrder -ExpectedSchema 'aegis-civ-retro/expression-event/v1' -KeyBytes $KeyBytes
    $total += $r.Count
    $bad += $r.Bad

    $latentPath = Get-ArtifactPath 'latent.json'
    if (Test-Path -LiteralPath $latentPath) {
        $total++
        try {
            $obj = [System.IO.File]::ReadAllText($latentPath, $Script:Utf8NoBom) | ConvertFrom-Json -ErrorAction Stop
            if ([string]$obj.schema -ne 'aegis-civ-retro/latent-state/v1') {
                $bad++
            } elseif (-not (Test-SignedRecordObject -Object $obj -FieldOrder $latentOrder -KeyBytes $KeyBytes)) {
                $bad++
            }
        } catch {
            $bad++
        }
    }

    if ($bad -gt 0) {
        Write-RetroLog ('签名校验失败：{0} 条记录无效（共 {1} 条）' -f $bad, $total) 'ERROR'
        return $Script:ExitConfig
    }
    Write-RetroLog ('签名校验通过：共 {0} 条记录全部有效（只读操作，未修改任何文件）' -f $total) 'INFO'
    return $Script:ExitOk
}

# ---------------------------------------------------------------- 模式：清理（只删自有 artifacts）
function Invoke-RetroCleanup {
    param([string]$Reason = 'manual')
    Write-RetroLog ('开始清理自有 artifacts；原因=' + $Reason) 'CLEANUP'
    $removed = 0
    if (Test-Path -LiteralPath $Script:ArtifactDir) {
        Assert-UnderSandbox -Path $Script:ArtifactDir
        foreach ($name in @('dna.b64', 'genome.jsonl', 'latent.json', 'events.jsonl')) {
            $path = Join-Path $Script:ArtifactDir $name
            if (Test-Path -LiteralPath $path) {
                Assert-UnderSandbox -Path $path
                Remove-Item -LiteralPath $path -Force -ErrorAction Stop
                $removed++
                Write-RetroLog ('已删除自有产物：' + $name) 'CLEANUP'
            }
        }
        foreach ($f in @(Get-ChildItem -LiteralPath $Script:ArtifactDir -File -Force -Filter '.staging-*' -ErrorAction SilentlyContinue)) {
            Assert-UnderSandbox -Path $f.FullName
            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
            $removed++
        }
        $left = @(Get-ChildItem -LiteralPath $Script:ArtifactDir -Force -ErrorAction SilentlyContinue)
        if ($left.Count -eq 0) {
            Remove-Item -LiteralPath $Script:ArtifactDir -Force -ErrorAction SilentlyContinue
        }
    }
    Write-RetroLog ('清理完成：共删除 {0} 项（只删本模拟器 artifacts，不动 marker/config/key/RNA 种子/日志）' -f $removed) 'CLEANUP'
    return $removed
}

# ================================================================ 主流程
if (-not $Quiet) {
    Write-Host ''
    Write-Host '  CIV-Retro 非感染性模拟器（不是病毒；不感染 / 不复制 / 不传播；无网络；只写测试产物）'
    Write-Host ('  沙箱：{0}' -f $Script:Root)
    Write-Host ''
}

try {
    Write-RetroLog ('模拟器启动；版本=1.0.0；PID={0}；用户={1}；MaxSeconds={2}；LatentSeconds={3}；TestMode={4}；Root={5}' -f
        $PID, ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME), $Script:MaxSeconds, $LatentSeconds, [bool]$Script:TestMode, $Script:Root) 'INFO'

    # 护栏 1：沙箱标记（任何动作之前）
    $marker = Test-SandboxMarker
    if (-not $marker.Ok) {
        Write-RetroLog ('拒绝运行：' + $marker.Reason) 'SAFETY'
        Write-RetroLog '未执行任何模拟动作；未写任何测试产物。' 'SAFETY'
        exit $Script:ExitSafety
    }
    Write-RetroLog '护栏 1 通过：沙箱标记 AUTHORIZED' 'INFO'

    # -Cleanup：需要标记；允许配置失效（否则配置损坏后无法清理）
    if ($Cleanup) {
        $cfgProbe = Read-RetroConfig
        if (-not $cfgProbe.Ok) {
            Write-RetroLog ('清理模式：配置校验未通过（{0}），仍只删除 CIV-Retro 自有 artifacts' -f $cfgProbe.Reason) 'WARN'
        }
        $null = Invoke-RetroCleanup -Reason 'explicit-cleanup'
        Write-RetroLog '清理模式结束（退出码 0）' 'INFO'
        exit $Script:ExitOk
    }

    # 护栏 2：配置锁
    $configResult = Read-RetroConfig
    if (-not $configResult.Ok) {
        Write-RetroLog ('配置/签名校验失败，中止（不执行任何模拟动作）：' + $configResult.Reason) 'ERROR'
        exit $Script:ExitConfig
    }
    $config = $configResult.Config
    $keyBytes = $configResult.KeyBytes
    Write-RetroLog ('护栏 2 通过：配置 HMAC 校验成功；config.max_seconds={0}；reactivation_enabled={1}' -f
        [int]$config.max_seconds, [bool]$config.reactivation_enabled) 'INFO'

    # 配置可以更严格地收紧运行时长
    if ([int]$config.max_seconds -lt $Script:MaxSeconds) {
        $Script:MaxSeconds = [int]$config.max_seconds
        $Script:Deadline = $Script:StartTime.AddSeconds($Script:MaxSeconds)
        Write-RetroLog ('按已签名配置收敛最大运行时间到 {0} 秒' -f $Script:MaxSeconds) 'INFO'
    }
    # 潜伏秒数同样被配置收紧
    $maxLatent = [int]$config.max_latent_seconds
    if ($LatentSeconds -gt $maxLatent) {
        $LatentSeconds = $maxLatent
        Write-RetroLog ('按已签名配置收敛模拟潜伏时间到 {0} 秒' -f $LatentSeconds) 'INFO'
    }
    Assert-Deadline

    if ($Verify) {
        Write-RetroLog '签名校验模式（-Verify，只读）' 'PHASE'
        $verifyCode = Invoke-Verify -KeyBytes $keyBytes
        [Array]::Clear($keyBytes, 0, $keyBytes.Length)
        exit $verifyCode
    }

    if ($Reactivate) {
        Write-RetroLog '再激活模式（显式 -Reactivate；仅在测试沙箱内）' 'PHASE'
        $expressed = Invoke-Reactivation -Config $config -KeyBytes $keyBytes
        Write-RetroLog ('再激活结束（退出码 0）：表达 {0} 条测试事件' -f $expressed) 'INFO'
        [Array]::Clear($keyBytes, 0, $keyBytes.Length)
        exit $Script:ExitOk
    }

    $transcription = Invoke-ReverseTranscription -Config $config -KeyBytes $keyBytes
    Assert-Deadline

    if ($TranscribeOnly) {
        Write-RetroLog '逆转录模式结束（退出码 0）：只生成 artifacts\dna.b64，未整合、未潜伏' 'INFO'
        [Array]::Clear($keyBytes, 0, $keyBytes.Length)
        exit $Script:ExitOk
    }

    $recordId = Invoke-Integration -Transcription $transcription -Config $config -KeyBytes $keyBytes
    Assert-Deadline

    Write-LatentState -IntegrationIds @($recordId) -Latent $true -Dormant $true -KeyBytes $keyBytes
    Assert-Deadline

    Invoke-LatencyPhase -Seconds $LatentSeconds

    Write-RetroLog '模拟结束（正常，退出码 0）：逆转录 -> 整合 -> 潜伏 已完成；默认不表达，再激活需显式 -Reactivate' 'INFO'
    Write-RetroLog '边界声明：未写注册表/服务/驱动/引导；未联网；未复制自身；未加密/删除用户文件。' 'INFO'
    [Array]::Clear($keyBytes, 0, $keyBytes.Length)
    exit $Script:ExitOk
} catch {
    $message = $_.Exception.Message
    if ($message -like 'SAFETY_TRIPWIRE*') {
        Write-RetroLog '安全护栏触发：目标路径不在测试沙箱内，立即终止（不做任何清理）' 'SAFETY'
        exit $Script:ExitSafety
    }
    Write-RetroLog ('未预期错误，立即终止（未执行任何系统写操作）：' + $message) 'ERROR'
    exit $Script:ExitSafety
}
