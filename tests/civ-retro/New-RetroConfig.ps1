#Requires -Version 5.1
<#
.SYNOPSIS
    CIV-Retro 非感染性模拟器 —— 生成沙箱材料（配置 / HMAC 签名 / DPAPI 密钥 / 授权标记 / RNA 种子）。

.DESCRIPTION
    安全声明：本脚本只写**测试沙箱**内的纯文本文件，不碰注册表/服务/驱动/引导，
    不联网，不加密或删除用户文件。它本身不执行任何模拟动作（模拟动作由
    CIV-Retro-Simulator.ps1 执行），只负责“把测试材料准备好”。

    生成物（默认在脚本所在目录 tests\civ-retro\）：
      sandbox.marker        内容 AUTHORIZED：模拟器的运行授权开关
      civ-retro-config.json 沙箱根 / artifacts 子目录 / 上限 / 测试密钥种子（原始字节被签名）
      civ-retro-config.sig  对 config 原始字节的 HMAC-SHA256（64 位小写 hex）
      civ-retro-key.dpapi   32 字节 HMAC 密钥，DPAPI(CurrentUser) 保护后落盘
      rna-seed.json         模拟用“RNA 种子”（固定测试载荷，无恶意内容）
      artifacts\            模拟器产物目录（genome.jsonl 等，由模拟器写入）
      setup.log             本脚本的生成日志

    诚实限制（不美化）：
      * DPAPI CurrentUser 只防“其他用户/离线拷贝”，不能防御同一登录用户；
      * ACL 收紧（去掉继承、配置只读）只防误操作与非授权用户，管理员可绕过；
      * 这不是防篡改硬件，只是把“误运行/误改配置”的门槛抬高；
      * 生成物不得提交到仓库；运行 git status 确认未被跟踪。

.PARAMETER Force
    覆盖已有生成物（会先解锁只读 ACL，再重写）。

.PARAMETER TestMode
    仅供 Pester 测试：沙箱材料写入 -TestRoot 指定的系统临时目录，
    目录名必须以 CIV-Retro- 开头；正常使用不要带此参数。

.PARAMETER TestRoot
    -TestMode 使用的临时沙箱根目录。

.PARAMETER Quiet
    不在控制台输出，只写 setup.log。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ-retro\New-RetroConfig.ps1 -Force

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ-retro\New-RetroConfig.ps1 -TestMode -TestRoot $env:TEMP\CIV-Retro-Test -Force
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$TestMode,
    [string]$TestRoot,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$Script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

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
        exit 2
    }
    $Script:Root = $resolved.TrimEnd('\')
} else {
    $Script:Root = ([System.IO.Path]::GetFullPath($PSScriptRoot)).TrimEnd('\')
}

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

if (Test-SensitiveRoot -RootDir $Script:Root) {
    Write-Host ('拒绝在敏感系统目录创建沙箱：' + $Script:Root)
    exit 2
}

$Script:MarkerPath    = Join-Path $Script:Root 'sandbox.marker'
$Script:ConfigPath    = Join-Path $Script:Root 'civ-retro-config.json'
$Script:SigPath       = Join-Path $Script:Root 'civ-retro-config.sig'
$Script:KeyPath       = Join-Path $Script:Root 'civ-retro-key.dpapi'
$Script:SeedPath      = Join-Path $Script:Root 'rna-seed.json'
$Script:ArtifactDir   = Join-Path $Script:Root 'artifacts'
$Script:LogPath       = Join-Path $Script:Root 'setup.log'
$Script:KeyEntropy    = 'Aegis-CIV-Retro/v1'
$Script:UserName      = ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME)

# ---------------------------------------------------------------- 日志
function Write-SetupLog {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    try {
        $line = '[{0}] [{1}] [setup] {2}' -f (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.fff'), $Level, $Message
        [System.IO.File]::AppendAllText($Script:LogPath, $line + "`r`n", $Script:Utf8NoBom)
        if (-not $Quiet) { Write-Host $line }
    } catch {
        # 日志失败不阻断生成流程
    }
}

# ---------------------------------------------------------------- ACL（有限保护）
function Invoke-Icacls {
    param([string]$Path, [string[]]$Arguments)
    try {
        $null = & icacls.exe $Path @Arguments 2>&1
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

function Unlock-File {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $null = Invoke-Icacls -Path $Path -Arguments @('/inheritance:r', '/grant:r', ('{0}:F' -f $Script:UserName))
    }
}

function Set-PrivateAcl {
    $ok = $true

    # 沙箱根与 artifacts：去掉继承，仅当前用户可读写；SYSTEM 只读
    $ok = (Invoke-Icacls -Path $Script:Root -Arguments @(
            '/inheritance:r',
            '/grant:r', ('{0}:(OI)(CI)F' -f $Script:UserName),
            '/grant:r', 'SYSTEM:(OI)(CI)R')) -and $ok
    $ok = (Invoke-Icacls -Path $Script:ArtifactDir -Arguments @(
            '/inheritance:r',
            '/grant:r', ('{0}:(OI)(CI)F' -f $Script:UserName),
            '/grant:r', 'SYSTEM:(OI)(CI)R')) -and $ok

    # 配置/签名/密钥/RNA 种子：只读（当前用户 + SYSTEM）
    foreach ($file in @($Script:ConfigPath, $Script:SigPath, $Script:KeyPath, $Script:SeedPath)) {
        $ok = (Invoke-Icacls -Path $file -Arguments @(
                '/inheritance:r',
                '/grant:r', ('{0}:R' -f $Script:UserName),
                '/grant:r', 'SYSTEM:R')) -and $ok
    }

    # 授权标记：当前用户可读写（便于切换授权状态）
    $ok = (Invoke-Icacls -Path $Script:MarkerPath -Arguments @(
            '/inheritance:r',
            '/grant:r', ('{0}:F' -f $Script:UserName),
            '/grant:r', 'SYSTEM:R')) -and $ok

    return $ok
}

# ---------------------------------------------------------------- 随机
function Get-RandomHex {
    param([int]$ByteCount)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] $ByteCount
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ((@($bytes) | ForEach-Object { $_.ToString('x2') }) -join '')
}

# ---------------------------------------------------------------- 主流程
try {
    if (-not (Test-Path -LiteralPath $Script:Root)) {
        $null = New-Item -ItemType Directory -Path $Script:Root -Force -ErrorAction Stop
    }
    Write-SetupLog ('开始生成 CIV-Retro 沙箱材料；用户={0}；Force={1}；TestMode={2}；Root={3}' -f
        $Script:UserName, [bool]$Force, [bool]$Script:TestMode, $Script:Root)
    if (-not (Test-Path -LiteralPath $Script:ArtifactDir)) {
        $null = New-Item -ItemType Directory -Path $Script:ArtifactDir -Force -ErrorAction Stop
    }

    $existing = @($Script:MarkerPath, $Script:ConfigPath, $Script:SigPath, $Script:KeyPath, $Script:SeedPath) |
        Where-Object { Test-Path -LiteralPath $_ }
    if ($existing.Count -gt 0 -and -not $Force) {
        Write-SetupLog ('已存在生成物，未指定 -Force，停止：' + ($existing -join ', ')) 'WARN'
        exit 1
    }

    # -Force 覆盖前先解锁
    foreach ($file in @($Script:MarkerPath, $Script:ConfigPath, $Script:SigPath, $Script:KeyPath, $Script:SeedPath)) {
        if (Test-Path -LiteralPath $file) {
            Unlock-File -Path $file
            Remove-Item -LiteralPath $file -Force -ErrorAction Stop
        }
    }

    Add-Type -AssemblyName System.Security -ErrorAction Stop

    # 1) 随机 32 字节 HMAC 密钥 → DPAPI(CurrentUser) 保护
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $keyBytes = New-Object byte[] 32
    try {
        $rng.GetBytes($keyBytes)
    } finally {
        $rng.Dispose()
    }
    $entropyBytes = [System.Text.Encoding]::UTF8.GetBytes($Script:KeyEntropy)
    $protectedBytes = [System.Security.Cryptography.ProtectedData]::Protect(
        $keyBytes, $entropyBytes, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    [System.IO.File]::WriteAllText(
        $Script:KeyPath,
        [Convert]::ToBase64String($protectedBytes),
        $Script:Utf8NoBom)

    # 2) 配置（原始字节被签名；模拟器对原始字节重算 HMAC，避免 JSON 规范化歧义）
    $retroKeySeed = Get-RandomHex -ByteCount 16
    $config = [ordered]@{
        version             = 1
        kind                = 'aegis-civ-retro-config'
        generated_by        = 'New-RetroConfig.ps1'
        generated_at        = (Get-Date).ToString('o')
        sandbox_root        = $Script:Root
        artifact_subdir     = 'artifacts'
        rna_seed_file       = 'rna-seed.json'
        retro_key_seed      = $retroKeySeed
        max_seconds         = 30
        max_latent_seconds  = 5
        max_genome_records  = 64
        reactivation_enabled = $true
        simulation_only     = $true
    }
    $configJson = $config | ConvertTo-Json -Compress -Depth 5
    $configBytes = $Script:Utf8NoBom.GetBytes($configJson)
    [System.IO.File]::WriteAllBytes($Script:ConfigPath, $configBytes)

    # 3) HMAC-SHA256 签名（小写 hex，无换行）
    $hmac = New-Object System.Security.Cryptography.HMACSHA256
    try {
        $hmac.Key = $keyBytes
        $sig = (@($hmac.ComputeHash($configBytes)) | ForEach-Object { $_.ToString('x2') }) -join ''
    } finally {
        $hmac.Dispose()
        [Array]::Clear($keyBytes, 0, $keyBytes.Length)
    }
    [System.IO.File]::WriteAllText($Script:SigPath, $sig, $Script:Utf8NoBom)

    # 4) RNA 种子（纯测试载荷；不含任何恶意内容）
    $seed = [ordered]@{
        schema    = 'aegis-civ-retro/rna-seed/v1'
        test_only = $true
        message   = 'CIV-RETRO benign test payload; non-infectious simulation; not a virus'
        nonce     = (Get-RandomHex -ByteCount 16)
    }
    $seedJson = $seed | ConvertTo-Json -Compress -Depth 5
    [System.IO.File]::WriteAllBytes($Script:SeedPath, $Script:Utf8NoBom.GetBytes($seedJson))

    # 5) 授权标记
    [System.IO.File]::WriteAllText($Script:MarkerPath, 'AUTHORIZED', $Script:Utf8NoBom)

    # 6) ACL 收紧（TestMode 临时目录跳过，避免改动临时目录权限）
    if ($Script:TestMode) {
        $aclOk = 'skipped(testmode)'
        Write-SetupLog 'TestMode：跳过 ACL 收紧（临时沙箱目录），仅用于测试。' 'INFO'
    } else {
        $aclOk = Set-PrivateAcl
        if (-not $aclOk) {
            Write-SetupLog 'ACL 收紧未完全成功（可能因权限不足）；已记录为限制，不影响功能。' 'WARN'
        }
    }

    Write-SetupLog ('生成完成：config={0}；sig={1}；key={2}；seed={3}；marker={4}；ACL={5}' -f
        $Script:ConfigPath, $Script:SigPath, $Script:KeyPath, $Script:SeedPath, $Script:MarkerPath, $aclOk)
    Write-SetupLog '提示：DPAPI/ACL 不能防御同一登录用户与管理员；请勿提交生成物。' 'WARN'
    Write-SetupLog '范围声明：仅用于隔离 VM / 授权实验室；这是测试材料，不是病毒，不感染/不复制/不传播。' 'INFO'
    exit 0
} catch {
    Write-SetupLog ('生成失败：' + $_.Exception.Message) 'ERROR'
    exit 2
}
