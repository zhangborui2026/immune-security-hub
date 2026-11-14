#Requires -Version 5.1
<#
.SYNOPSIS
    为 CIV 测试样本模拟器生成沙箱材料（配置 / HMAC 签名 / DPAPI 密钥 / 授权标记）。

.DESCRIPTION
    ⚠ 仅用于**授权的隔离测试环境**。本脚本不执行任何模拟动作，只生成文件与收紧 ACL。

    生成物（默认位于 C:\Ops\tests\civ\）：
      sandbox.marker   —— 内容 AUTHORIZED；模拟器启动的唯一授权开关
      civ-config.json  —— 允许的场景、固定路径、最大运行秒数（只读）
      civ-config.sig   —— 对 civ-config.json **原始字节**的 HMAC-SHA256（小写 hex，只读）
      civ-key.dpapi    —— 32 字节 HMAC 密钥，经 Windows DPAPI（CurrentUser）保护（只读）
      artifacts\       —— 测试产物目录（模拟器创建/清理测试文件用）

    安全说明（诚实限制）：
      * DPAPI CurrentUser 只保证“其他用户/离线拷贝无法解密”，**不能**防御同一登录用户；
      * 目录 ACL 收紧为“仅当前用户可写、配置只读”，但管理员与同一用户仍可通过 ACL/所有权修改；
      * 这不是 DRM，也不是防篡改硬件；它只是把“误运行/误改配置”的门槛抬高。
      * 生成物不得提交到仓库；运行 `git status` 确认未被跟踪。

.PARAMETER Force
    覆盖已存在的生成物（会先解锁只读 ACL，再重写）。

.PARAMETER Quiet
    不在控制台输出，只写日志 C:\Logs\CIV-Simulator.log。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ\New-CIVConfig.ps1 -Force
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$TestMode,
    [string]$TestRoot,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'

# ---------------------------------------------------------------- 路径解析
# 正常模式使用固定路径；-TestMode 仅供 Pester 使用：只写入系统临时目录下以 AegisCIV- 开头的目录。
$Script:TestMode = [bool]$TestMode
$Script:CivRoot = 'C:\Ops\tests\civ'
if ($Script:TestMode) {
    $candidate = $TestRoot
    if ([string]::IsNullOrWhiteSpace($candidate)) { $candidate = Join-Path $env:TEMP 'AegisCIV-Test' }
    try { $resolved = [System.IO.Path]::GetFullPath($candidate) } catch { $resolved = '' }
    $tempBase = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath()).TrimEnd('\')
    $validRoot = ($resolved -ne '') -and
        $resolved.StartsWith($tempBase + '\', [System.StringComparison]::OrdinalIgnoreCase) -and
        ([System.IO.Path]::GetFileName($resolved) -like 'AegisCIV-*')
    if (-not $validRoot) {
        Write-Host ('拒绝 -TestRoot（必须位于系统临时目录且目录名以 AegisCIV- 开头）：' + $candidate)
        exit 2
    }
    $Script:CivRoot = $resolved
    if (-not (Test-Path -LiteralPath $Script:CivRoot)) {
        $null = New-Item -ItemType Directory -Path $Script:CivRoot -Force -ErrorAction Stop
    }
}
$Script:MarkerPath = Join-Path $Script:CivRoot 'sandbox.marker'
$Script:ConfigPath = Join-Path $Script:CivRoot 'civ-config.json'
$Script:SigPath    = Join-Path $Script:CivRoot 'civ-config.sig'
$Script:KeyPath    = Join-Path $Script:CivRoot 'civ-key.dpapi'
$Script:ArtifactDir = Join-Path $Script:CivRoot 'artifacts'
if ($Script:TestMode) {
    $Script:LogPath = Join-Path $Script:CivRoot 'CIV-Simulator.log'
} else {
    $Script:LogPath = 'C:\Logs\CIV-Simulator.log'
}
$Script:KeyEntropy = 'Aegis-CIV-Simulator/v1'
$Script:UserName   = ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME)

# ---------------------------------------------------------------- 日志
function Write-SetupLog {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    try {
        $logDir = Split-Path -Parent $Script:LogPath
        if ($logDir -and -not (Test-Path -LiteralPath $logDir)) {
            $null = New-Item -ItemType Directory -Path $logDir -Force -ErrorAction Stop
        }
        $line = '[{0}] [{1}] [setup] {2}' -f (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.fff'), $Level, $Message
        Add-Content -LiteralPath $Script:LogPath -Value $line -Encoding UTF8 -ErrorAction Stop
        if (-not $Quiet) { Write-Host $line }
    } catch {
        # 日志失败不阻断（但会让审计缺失；正常目录均可写）
    }
}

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

    # 目录：去掉继承，仅当前用户可读写执行；SYSTEM 只读（便于系统任务读取）
    $ok = (Invoke-Icacls -Path $Script:CivRoot -Arguments @(
            '/inheritance:r',
            '/grant:r', ('{0}:(OI)(CI)F' -f $Script:UserName),
            '/grant:r', 'SYSTEM:(OI)(CI)R')) -and $ok
    $ok = (Invoke-Icacls -Path $Script:ArtifactDir -Arguments @(
            '/inheritance:r',
            '/grant:r', ('{0}:(OI)(CI)F' -f $Script:UserName),
            '/grant:r', 'SYSTEM:(OI)(CI)R')) -and $ok

    # 配置 / 签名 / 密钥：只读（当前用户 + SYSTEM）
    foreach ($file in @($Script:ConfigPath, $Script:SigPath, $Script:KeyPath)) {
        $ok = (Invoke-Icacls -Path $file -Arguments @(
                '/inheritance:r',
                '/grant:r', ('{0}:R' -f $Script:UserName),
                '/grant:r', 'SYSTEM:R')) -and $ok
    }

    # 授权标记：当前用户可读写（便于测试切换授权状态）
    $ok = (Invoke-Icacls -Path $Script:MarkerPath -Arguments @(
            '/inheritance:r',
            '/grant:r', ('{0}:F' -f $Script:UserName),
            '/grant:r', 'SYSTEM:R')) -and $ok

    return $ok
}

# ---------------------------------------------------------------- 主流程
Write-SetupLog ('开始生成 CIV 沙箱材料；用户={0}；Force={1}；TestMode={2}；Root={3}' -f
    $Script:UserName, [bool]$Force, [bool]$Script:TestMode, $Script:CivRoot)

try {
    if (-not (Test-Path -LiteralPath $Script:CivRoot)) {
        $null = New-Item -ItemType Directory -Path $Script:CivRoot -Force -ErrorAction Stop
    }
    if (-not (Test-Path -LiteralPath $Script:ArtifactDir)) {
        $null = New-Item -ItemType Directory -Path $Script:ArtifactDir -Force -ErrorAction Stop
    }

    $existing = @($Script:MarkerPath, $Script:ConfigPath, $Script:SigPath, $Script:KeyPath) |
        Where-Object { Test-Path -LiteralPath $_ }
    if ($existing.Count -gt 0 -and -not $Force) {
        Write-SetupLog ('已存在生成物，未指定 -Force，停止：' + ($existing -join ', ')) 'WARN'
        exit 1
    }

    # -Force 覆盖前先解锁
    foreach ($file in @($Script:MarkerPath, $Script:ConfigPath, $Script:SigPath, $Script:KeyPath)) {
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
        (New-Object System.Text.UTF8Encoding($false)))

    # 2) 配置（原始字节将被签名；模拟器对原始字节重算 HMAC，避免 JSON 规范化的歧义）
    $config = [ordered]@{
        version            = 1
        kind               = 'aegis-civ-config'
        generated_by       = 'New-CIVConfig.ps1'
        generated_at       = (Get-Date).ToString('o')
        test_root          = $Script:CivRoot
        artifact_subdir    = 'artifacts'
        allowed_hive       = 'HKCU'
        system32_dir       = 'C:\Windows\System32'
        allowed_scenarios  = @('T1218-regsvr32', 'T1053-schtasks', 'T1059-powershell')
        max_seconds        = 30
    }
    $configJson = $config | ConvertTo-Json -Compress -Depth 5
    $configBytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($configJson)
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
    [System.IO.File]::WriteAllText($Script:SigPath, $sig, (New-Object System.Text.UTF8Encoding($false)))

    # 4) 授权标记
    [System.IO.File]::WriteAllText($Script:MarkerPath, 'AUTHORIZED', (New-Object System.Text.UTF8Encoding($false)))

    # 5) 收紧 ACL（TestMode 临时目录不需要，也不应修改临时目录权限）
    if ($Script:TestMode) {
        $aclOk = 'skipped(testmode)'
        Write-SetupLog 'TestMode：跳过 ACL 收紧（临时沙箱目录）' 'INFO'
    } else {
        $aclOk = Set-PrivateAcl
        if (-not $aclOk) {
            Write-SetupLog 'ACL 收紧未完全成功（可能因权限不足）；已记录为限制，不影响功能' 'WARN'
        }
    }

    Write-SetupLog ('生成完成：config={0}；sig={1}；key={2}；marker={3}；ACL={4}' -f
        $Script:ConfigPath, $Script:SigPath, $Script:KeyPath, $Script:MarkerPath, $aclOk)
    Write-SetupLog '提示：管理员与同一登录用户仍可修改这些文件；请勿提交生成物。' 'WARN'
    exit 0
} catch {
    Write-SetupLog ('生成失败：' + $_.Exception.Message) 'ERROR'
    exit 2
}
