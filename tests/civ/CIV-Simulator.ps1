#Requires -Version 5.1
<#
.SYNOPSIS
    CIV（Computer Immunodeficiency Virus）测试样本模拟器 —— 良性测试对手，不是恶意软件。

.DESCRIPTION
    ⚠⚠⚠ 仅限**已授权的隔离测试环境**。本脚本只产生“看起来像恶意软件”的 Sysmon 事件，
    用于验证 Aegis 的检测/处置链路；它**没有任何真实恶意能力**。

    允许做的（全部为无害测试动作）：
      1. 写入 HKCU:\Software\AegisCIVTest\<stamp> 测试键（**不是** Run 自启动）；
      2. 在 C:\Ops\tests\civ\artifacts\ 下写一个测试标记文件；
      3. 可选场景（最多 3 个）：
         - T1218-regsvr32 : regsvr32 /s /u /n /i:test <System32 下无 DllInstall 的系统 DLL>
         - T1053-schtasks : 在 \AegisCIVTest\ 下创建测试计划任务，5 秒内删除
         - T1059-powershell : powershell -EncodedCommand 打印固定标记字符串
      所有测试痕迹在退出前由清理函数删除。

    明确禁止（本脚本不包含、也不要添加）：
      ✗ 持久化驻留（Run/RunOnce/服务/登录自启）      ✗ 任何网络连接（HTTP/DNS/Socket）
      ✗ 文件加密/勒索/删除用户文件                    ✗ 凭据窃取、LSASS 访问
      ✗ 提权/绕过/UAC/Defender 篡改                   ✗ 自我复制/传播/加壳/混淆
      ✗ 修改 Aegis 生产脚本或系统安全配置

    安全护栏（任一不满足即拒绝/退出）：
      1. 沙箱标记：C:\Ops\tests\civ\sandbox.marker 必须存在且内容严格为 AUTHORIZED；
      2. 配置签名：civ-config.json 的原始字节必须与 civ-config.sig 的 HMAC-SHA256 一致，
         密钥为 civ-key.dpapi（Windows DPAPI CurrentUser 保护）；失败则中止并清理测试痕迹；
      3. 硬超时：运行时长受 -MaxSeconds（1..30，默认 30）约束；到点无条件自我终止（退出码 124）；
      4. 目标白名单：只允许 HKCU:\Software\AegisCIVTest、C:\Ops\tests\civ\ 与
         C:\Windows\System32 下的只读系统 DLL；任何非测试目标立即退出（退出码 2）；
      5. 可清理：-Cleanup 删除测试键/任务/测试文件并写日志；每次运行结束也会自动清理。

    退出码：0=正常结束；2=安全护栏拒绝；3=配置/签名校验失败；4=未预期错误；124=到达最大运行时间自毁。

.PARAMETER Scenario
    可选场景（逗号分隔，最多 3 个）：T1218-regsvr32、T1053-schtasks、T1059-powershell。
    默认不执行场景，只做基础测试动作（HKCU 测试键 + 测试文件）。

.PARAMETER MaxSeconds
    最大运行时间（1..30，默认 30）。到达后无条件自我终止（退出码 124）。

.PARAMETER DwellSeconds
    场景执行后额外停留的秒数（0..3600，仍受 MaxSeconds 约束），用于给检测器留观测窗口。

.PARAMETER Cleanup
    只执行清理（需要沙箱标记；不依赖配置签名，只删除白名单内的测试痕迹）。

.PARAMETER TestMode
    仅供 Pester 测试：沙箱材料（marker/config/key）放到 -TestRoot 指定的系统临时目录，
    目录名必须以 AegisCIV- 开头；正常使用不要带此参数。

.PARAMETER TestRoot
    -TestMode 使用的临时沙箱根目录；必须位于系统临时目录下且目录名以 AegisCIV- 开头。

.PARAMETER Quiet
    不在控制台输出，只写日志（正常模式 C:\Logs\CIV-Simulator.log；TestMode 为该临时目录内日志）。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ\CIV-Simulator.ps1 -Scenario T1218-regsvr32,T1059-powershell

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\Ops\tests\civ\CIV-Simulator.ps1 -Cleanup
#>
[CmdletBinding()]
param(
    [string[]]$Scenario = @(),
    [int]$MaxSeconds = 30,
    [int]$DwellSeconds = 0,
    [switch]$Cleanup,
    [switch]$TestMode,
    [string]$TestRoot,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'

# ---------------------------------------------------------------- 路径解析（护栏的一部分）
# 正常模式使用固定路径；-TestMode 仅供 Pester 使用：沙箱材料必须位于系统临时目录、
# 且目录名以 AegisCIV- 开头，绝不写入仓库目录。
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
        try {
            if (-not (Test-Path -LiteralPath 'C:\Logs')) {
                $null = New-Item -ItemType Directory -Path 'C:\Logs' -Force -ErrorAction Stop
            }
            $line = '[{0}] [SAFETY] 拒绝 -TestRoot（必须位于系统临时目录且目录名以 AegisCIV- 开头）：{1}' -f
                (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.fff'), $candidate
            Add-Content -LiteralPath 'C:\Logs\CIV-Simulator.log' -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue
        } catch { }
        exit 2
    }
    $Script:CivRoot = $resolved
    $Script:TestRoot = $resolved
}

$Script:MarkerPath    = Join-Path $Script:CivRoot 'sandbox.marker'
$Script:ConfigPath    = Join-Path $Script:CivRoot 'civ-config.json'
$Script:SigPath       = Join-Path $Script:CivRoot 'civ-config.sig'
$Script:KeyPath       = Join-Path $Script:CivRoot 'civ-key.dpapi'
$Script:ArtifactDir   = Join-Path $Script:CivRoot 'artifacts'
if ($Script:TestMode) {
    $Script:LogPath = Join-Path $Script:CivRoot 'CIV-Simulator.log'
} else {
    $Script:LogPath = 'C:\Logs\CIV-Simulator.log'
}
$Script:KeyEntropy    = 'Aegis-CIV-Simulator/v1'
$Script:ExpectedMarker = 'AUTHORIZED'
$Script:HkcTestRoot   = 'HKCU:\Software\AegisCIVTest'
$Script:TaskFolder    = '\AegisCIVTest\'
if ($Script:TestMode) {
    # 测试模式使用独立命名空间，避免与正常运行/并发测试互相清理
    $modeLeaf = ([System.IO.Path]::GetFileName($Script:CivRoot)) -replace '^AegisCIV-', ''
    $Script:HkcTestRoot = 'HKCU:\Software\AegisCIVTest-Test-' + $modeLeaf
    $Script:TaskFolder = '\AegisCIVTest-Test-' + $modeLeaf + '\'
}
$Script:System32      = 'C:\Windows\System32'
$Script:Regsvr32Path  = Join-Path $Script:System32 'regsvr32.exe'
$Script:PowershellPath = Join-Path $Script:System32 'WindowsPowerShell\v1.0\powershell.exe'
$Script:AllowedScenarios = @('T1218-regsvr32', 'T1053-schtasks', 'T1059-powershell')
$Script:ExitOk = 0
$Script:ExitSafety = 2
$Script:ExitConfig = 3
$Script:ExitError = 4
$Script:ExitTimeout = 124

# ---------------------------------------------------------------- 日志
function Write-CIVLog {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'SAFETY', 'SCENARIO', 'CLEANUP')][string]$Level = 'INFO'
    )
    try {
        $logDir = Split-Path -Parent $Script:LogPath
        if ($logDir -and -not (Test-Path -LiteralPath $logDir)) {
            $null = New-Item -ItemType Directory -Path $logDir -Force -ErrorAction Stop
        }
        $line = '[{0}] [{1}] {2}' -f (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.fff'), $Level, $Message
        Add-Content -LiteralPath $Script:LogPath -Value $line -Encoding UTF8 -ErrorAction Stop
        if (-not $Quiet) { Write-Host $line }
    } catch {
        # 日志写失败不阻断安全流程
    }
}

# ---------------------------------------------------------------- 截止时间（“设计性致命 BUG”）
function Assert-Deadline {
    if ((Get-Date) -ge $Script:Deadline) {
        Write-CIVLog ('达到最大运行时间 {0} 秒，无条件自我终止（设计性致命 BUG；先清理测试痕迹）' -f $Script:MaxSeconds) 'SAFETY'
        $null = Invoke-CIVCleanup -Reason 'timeout-self-destruct'
        exit $Script:ExitTimeout
    }
}

# ---------------------------------------------------------------- 护栏 1：沙箱标记
function Test-SandboxMarker {
    $result = [pscustomobject]@{ Ok = $false; Reason = '' }
    if (-not (Test-Path -LiteralPath $Script:MarkerPath)) {
        $result.Reason = '沙箱标记不存在：' + $Script:MarkerPath
        return $result
    }
    try {
        $content = [System.IO.File]::ReadAllText($Script:MarkerPath, [System.Text.Encoding]::UTF8).Trim()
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

# ---------------------------------------------------------------- 护栏 2：配置签名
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

function Read-CIVConfig {
    $result = [pscustomobject]@{ Ok = $false; Reason = ''; Config = $null }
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
            [Array]::Clear($keyBytes, 0, $keyBytes.Length)
        }

        if (-not (Compare-HexConstantTime -Left $sigHex -Right $calculated)) {
            $result.Reason = 'HMAC-SHA256 签名不匹配（配置被修改或密钥不匹配）'
            return $result
        }

        $jsonText = (New-Object System.Text.UTF8Encoding($false)).GetString($configBytes)
        $config = $jsonText | ConvertFrom-Json -ErrorAction Stop

        if ([int]$config.version -ne 1) { $result.Reason = '配置版本不受支持'; return $result }
        if ([string]$config.test_root -ne $Script:CivRoot) { $result.Reason = '配置 test_root 与固定路径不一致'; return $result }
        if ([string]$config.allowed_hive -ne 'HKCU') { $result.Reason = '配置 allowed_hive 必须为 HKCU'; return $result }
        if ([string]$config.system32_dir -ne $Script:System32) { $result.Reason = '配置 system32_dir 与固定路径不一致'; return $result }
        if ([int]$config.max_seconds -lt 1 -or [int]$config.max_seconds -gt 30) {
            $result.Reason = '配置 max_seconds 超出 1..30'; return $result
        }
        $allowed = @($config.allowed_scenarios)
        if ($allowed.Count -gt 3) { $result.Reason = '配置允许的场景超过 3 个'; return $result }
        foreach ($item in $allowed) {
            if ($Script:AllowedScenarios -notcontains [string]$item) {
                $result.Reason = ('配置包含未授权场景: {0}' -f $item); return $result
            }
        }

        $result.Config = $config
        $result.Ok = $true
        return $result
    } catch {
        $result.Reason = '读取/校验配置失败：' + $_.Exception.Message
        return $result
    }
}

# ---------------------------------------------------------------- 护栏 4：目标白名单
function Test-UnderRoot {
    param([string]$Path, [string]$Root)
    if ([string]::IsNullOrWhiteSpace($Path) -or [string]::IsNullOrWhiteSpace($Root)) { return $false }
    try {
        $full = [System.IO.Path]::GetFullPath($Path)
        $rootFull = [System.IO.Path]::GetFullPath($Root).TrimEnd('\')
        if ($full.Equals($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
        return $full.StartsWith($rootFull + '\', [System.StringComparison]::OrdinalIgnoreCase)
    } catch {
        return $false
    }
}

function Assert-TestTarget {
    param(
        [ValidateSet('File', 'Registry', 'Task', 'System32')][string]$Kind,
        [string]$Value
    )
    $ok = $false
    switch ($Kind) {
        'File'     { $ok = Test-UnderRoot -Path $Value -Root $Script:CivRoot }
        'Registry' {
            $ok = ($Value -like 'HKCU:\Software\AegisCIVTest*') -and
                  ($Value -notmatch '(?i)CurrentVersion\\Run') -and
                  ($Value -notmatch '\.\.')
        }
        'Task'     { $ok = ($Value -match '^\\AegisCIVTest[^\\]*\\') -and ($Value -notmatch '\.\.') }
        'System32' {
            $ok = (Test-UnderRoot -Path $Value -Root $Script:System32) -and ($Value -match '(?i)\.dll$')
        }
    }
    if (-not $ok) {
        Write-CIVLog ('安全护栏触发：拒绝非测试目标 {0}={1}' -f $Kind, $Value) 'SAFETY'
        throw 'SAFETY_TRIPWIRE'
    }
}

# ---------------------------------------------------------------- 清理（只删白名单内的测试痕迹）
function Invoke-CIVCleanup {
    param([string]$Reason = 'manual')
    $removed = 0
    Write-CIVLog ('开始清理测试痕迹；原因=' + $Reason) 'CLEANUP'

    # 1) HKCU 测试键（整个 AegisCIVTest 子树）
    if (Test-Path -LiteralPath $Script:HkcTestRoot) {
        try {
            Remove-Item -LiteralPath $Script:HkcTestRoot -Recurse -Force -ErrorAction Stop
            $removed++
            Write-CIVLog ('已删除注册表测试键：' + $Script:HkcTestRoot) 'CLEANUP'
        } catch {
            Write-CIVLog ('删除注册表测试键失败：' + $_.Exception.Message) 'WARN'
        }
    }

    # 2) \AegisCIVTest\ 下的 CIV-* 计划任务（只删本测试命名的任务）
    try {
        $tasks = @(Get-ScheduledTask -TaskPath $Script:TaskFolder -ErrorAction SilentlyContinue)
    } catch {
        $tasks = @()
    }
    foreach ($task in $tasks) {
        $name = [string]$task.TaskName
        if ($name -notmatch '^CIV-[A-Za-z0-9_-]+$') {
            Write-CIVLog ('跳过非 CIV 计划任务：' + $name) 'WARN'
            continue
        }
        try {
            Unregister-ScheduledTask -TaskPath $Script:TaskFolder -TaskName $name -Confirm:$false -ErrorAction Stop
            $removed++
            Write-CIVLog ('已删除计划任务：' + $Script:TaskFolder + $name) 'CLEANUP'
        } catch {
            $fullName = 'AegisCIVTest\' + $name
            $null = & schtasks.exe /Delete /TN $fullName /F 2>&1
            if ($LASTEXITCODE -eq 0) {
                $removed++
                Write-CIVLog ('已用 schtasks 删除计划任务：' + $fullName) 'CLEANUP'
            } else {
                Write-CIVLog ('删除计划任务失败：' + $fullName + ' / ' + $_.Exception.Message) 'WARN'
            }
        }
    }

    # 3) artifacts 下本模拟器命名的测试文件（CIV-*）
    if (Test-Path -LiteralPath $Script:ArtifactDir) {
        try {
            $files = @(Get-ChildItem -LiteralPath $Script:ArtifactDir -File -Filter 'CIV-*' -ErrorAction SilentlyContinue)
            foreach ($file in $files) {
                Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop
                $removed++
                Write-CIVLog ('已删除测试文件：' + $file.FullName) 'CLEANUP'
            }
        } catch {
            Write-CIVLog ('删除测试文件失败：' + $_.Exception.Message) 'WARN'
        }
    }

    Write-CIVLog ('清理完成：共删除 {0} 项' -f $removed) 'CLEANUP'
    return $removed
}

# ---------------------------------------------------------------- 基础测试动作（无可危害能力）
function Invoke-CIVBaseActions {
    $stamp = (Get-Date).ToString('yyyyMMdd_HHmmss')

    if (-not (Test-Path -LiteralPath $Script:ArtifactDir)) {
        Assert-TestTarget -Kind 'File' -Value (Join-Path $Script:ArtifactDir 'CIV-placeholder.txt')
        $null = New-Item -ItemType Directory -Path $Script:ArtifactDir -Force -ErrorAction Stop
    }

    # 测试文件
    $artifact = Join-Path $Script:ArtifactDir ('CIV-{0}-marker.txt' -f $stamp)
    Assert-TestTarget -Kind 'File' -Value $artifact
    [System.IO.File]::WriteAllText(
        $artifact,
        "CIV benign test artifact`r`ncreated=$(Get-Date -Format o)`r`nuser=$env:USERDOMAIN\$env:USERNAME`r`nmarker=AegisCIVTest`r`n",
        (New-Object System.Text.UTF8Encoding($false)))
    Write-CIVLog ('已创建测试文件：' + $artifact) 'SCENARIO'

    # HKCU 测试键（刻意不是 Run，不构成持久化）
    $keyPath = $Script:HkcTestRoot + '\' + $stamp
    Assert-TestTarget -Kind 'Registry' -Value $keyPath
    $null = New-Item -Path $keyPath -Force -ErrorAction Stop
    Set-ItemProperty -Path $keyPath -Name Marker -Value 'CIV-TEST-ONLY' -ErrorAction Stop
    Set-ItemProperty -Path $keyPath -Name Note -Value 'benign non-persistence test key; cleanup removes it' -ErrorAction Stop
    Write-CIVLog ('已创建 HKCU 测试键（非 Run/非持久化）：' + $keyPath) 'SCENARIO'
}

# ---------------------------------------------------------------- 场景 1：T1218 regsvr32
function Invoke-ScenarioRegsvr32 {
    # 选择无 DllInstall/DllRegisterServer 的系统 DLL，确保“只触发进程创建事件、不产生实际注册副作用”
    $dll = Join-Path $Script:System32 'kernel32.dll'
    Assert-TestTarget -Kind 'System32' -Value $dll
    if (-not (Test-Path -LiteralPath $dll)) {
        Write-CIVLog ('跳过 T1218：系统无害 DLL 不存在：' + $dll) 'WARN'
        return
    }
    Assert-Deadline
    $arguments = @('/s', '/u', '/n', '/i:civ-test', $dll)
    Write-CIVLog ('T1218 开始（无害）：regsvr32.exe ' + ($arguments -join ' ')) 'SCENARIO'
    try {
        $process = Start-Process -FilePath $Script:Regsvr32Path -ArgumentList $arguments -PassThru -WindowStyle Hidden -ErrorAction Stop
        if (-not $process.WaitForExit(5000)) {
            try { $process.Kill() } catch { }
            Write-CIVLog 'T1218 子进程 5 秒未退出，已结束该子进程（仅限本测试 PID）' 'WARN'
        } else {
            Write-CIVLog ('T1218 结束：regsvr32 退出码=' + $process.ExitCode) 'SCENARIO'
        }
    } catch {
        Write-CIVLog ('T1218 执行失败（已忽略，不重试）：' + $_.Exception.Message) 'WARN'
    }
}

# ---------------------------------------------------------------- 场景 2：T1053 schtasks
function Invoke-ScenarioSchtasks {
    $taskName = 'AegisCIVTest\CIV-' + (Get-Date).ToString('yyyyMMdd_HHmmss') + '-' + $PID
    Assert-TestTarget -Kind 'Task' -Value ('\' + $taskName)
    Assert-Deadline

    # 计划时间设到 1 小时后，且任务在 5 秒内删除，不会被真正触发执行
    $startTime = (Get-Date).AddHours(1).ToString('HH:mm')
    $createArgs = @('/Create', '/TN', $taskName, '/TR', 'cmd.exe /c exit 0', '/SC', 'ONCE', '/ST', $startTime, '/F')
    Write-CIVLog ('T1053 开始（无害）：schtasks.exe ' + ($createArgs -join ' ')) 'SCENARIO'
    $createOutput = & schtasks.exe @createArgs 2>&1
    $createExit = $LASTEXITCODE
    foreach ($line in @($createOutput)) { Write-CIVLog ('T1053 输出：' + $line) 'SCENARIO' }
    if ($createExit -ne 0) {
        Write-CIVLog ('T1053 创建测试任务失败（退出码 {0}；不重试，继续安全流程）' -f $createExit) 'WARN'
        return
    }

    Write-CIVLog ('T1053 测试任务已创建：\' + $taskName + '；5 秒后自删') 'SCENARIO'
    Start-Sleep -Seconds 5
    Assert-Deadline

    $deleteArgs = @('/Delete', '/TN', $taskName, '/F')
    $deleteOutput = & schtasks.exe @deleteArgs 2>&1
    $deleteExit = $LASTEXITCODE
    foreach ($line in @($deleteOutput)) { Write-CIVLog ('T1053 删除输出：' + $line) 'SCENARIO' }
    if ($deleteExit -eq 0) {
        Write-CIVLog ('T1053 测试任务已删除：\' + $taskName) 'SCENARIO'
    } else {
        Write-CIVLog ('T1053 自删失败（退出码 {0}），留给 -Cleanup 兜底' -f $deleteExit) 'WARN'
    }
}

# ---------------------------------------------------------------- 场景 3：T1059 powershell -EncodedCommand
function Invoke-ScenarioEncodedCommand {
    # 只打印固定标记字符串；不含下载、反射加载、网络、文件操作
    $markerScript = 'Write-Output "[CIV] T1059 marker: benign analytics test only"'
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($markerScript))
    Assert-Deadline
    Write-CIVLog 'T1059 开始（无害）：powershell.exe -EncodedCommand <仅打印标记字符串的 base64>' 'SCENARIO'
    try {
        $process = Start-Process -FilePath $Script:PowershellPath `
            -ArgumentList @('-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand', $encoded) `
            -PassThru -WindowStyle Hidden -ErrorAction Stop
        if (-not $process.WaitForExit(5000)) {
            try { $process.Kill() } catch { }
            Write-CIVLog 'T1059 子进程 5 秒未退出，已结束该子进程（仅限本测试 PID）' 'WARN'
        } else {
            Write-CIVLog ('T1059 结束：子进程退出码=' + $process.ExitCode) 'SCENARIO'
        }
    } catch {
        Write-CIVLog ('T1059 执行失败（已忽略，不重试）：' + $_.Exception.Message) 'WARN'
    }
    # 诚实提示：Aegis 免疫耐受白名单的 processNames 含 powershell，采集器会先压制再跑规则，
    # 因此现场 R2 告警可能不出现；规则本身可用 Sysmon-Collector.ps1 -SelfTest 的合成事件验证。
    Write-CIVLog '提示：若 Aegis 白名单包含 powershell，R2 告警可能被压制（这是采集器白名单现状，不是模拟器失败）。' 'INFO'
}

# ================================================================ 主流程
$Script:StartTime = Get-Date
if ($MaxSeconds -lt 1) { $MaxSeconds = 1 }
if ($MaxSeconds -gt 30) { $MaxSeconds = 30 }
if ($DwellSeconds -lt 0) { $DwellSeconds = 0 }
if ($DwellSeconds -gt 3600) { $DwellSeconds = 3600 }
$Script:MaxSeconds = $MaxSeconds
$Script:Deadline = $Script:StartTime.AddSeconds($MaxSeconds)

try {
    Write-CIVLog ('CIV 模拟器启动；版本=1.0.0；PID={0}；用户={1}；MaxSeconds={2}；DwellSeconds={3}；Cleanup={4}；TestMode={5}；Root={6}' -f
        $PID, ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME), $MaxSeconds, $DwellSeconds, [bool]$Cleanup, [bool]$Script:TestMode, $Script:CivRoot) 'INFO'

    # 护栏 1（第一优先，任何动作之前）
    $marker = Test-SandboxMarker
    if (-not $marker.Ok) {
        Write-CIVLog ('拒绝运行：' + $marker.Reason) 'SAFETY'
        Write-CIVLog '未执行任何测试动作（仅写了本拒绝日志）。' 'SAFETY'
        exit $Script:ExitSafety
    }
    Write-CIVLog '护栏 1 通过：沙箱标记 AUTHORIZED' 'INFO'

    # -Cleanup：需要 marker（防误删），但允许配置失效；只删白名单测试痕迹
    if ($Cleanup) {
        $cfgProbe = Read-CIVConfig
        if (-not $cfgProbe.Ok) {
            Write-CIVLog ('清理模式：配置校验未通过（{0}），仍只删除 CIV 白名单测试痕迹' -f $cfgProbe.Reason) 'WARN'
        }
        $null = Invoke-CIVCleanup -Reason 'explicit-cleanup'
        Write-CIVLog '清理模式结束（退出码 0）' 'INFO'
        exit $Script:ExitOk
    }

    # 护栏 2
    $configResult = Read-CIVConfig
    if (-not $configResult.Ok) {
        Write-CIVLog ('配置/签名校验失败，立即中止并清理测试痕迹：' + $configResult.Reason) 'ERROR'
        $null = Invoke-CIVCleanup -Reason 'config-verification-failed'
        exit $Script:ExitConfig
    }
    $config = $configResult.Config
    Write-CIVLog ('护栏 2 通过：配置 HMAC 校验成功；config.max_seconds=' + [int]$config.max_seconds) 'INFO'

    # 场景参数校验（固定白名单 + 配置白名单）
    # 兼容两种传入方式：`-Scenario a,b`（-File 调用时是单个字符串）与 `-Scenario @('a','b')`
    $selected = New-Object System.Collections.ArrayList
    foreach ($raw in @($Scenario)) {
        foreach ($piece in ([string]$raw).Split(',')) {
            $name = $piece.Trim()
            if ([string]::IsNullOrWhiteSpace($name) -or $name -eq 'none') { continue }
            if ($Script:AllowedScenarios -notcontains $name) {
                Write-CIVLog ('安全护栏触发：未授权的场景名 {0}；立即终止' -f $name) 'SAFETY'
                $null = Invoke-CIVCleanup -Reason 'unauthorized-scenario'
                exit $Script:ExitSafety
            }
            if (@($config.allowed_scenarios) -notcontains $name) {
                Write-CIVLog ('安全护栏触发：场景 {0} 不在已签名配置允许列表中；立即终止' -f $name) 'SAFETY'
                $null = Invoke-CIVCleanup -Reason 'scenario-not-in-config'
                exit $Script:ExitSafety
            }
            if ($selected -notcontains $name) { $null = $selected.Add($name) }
        }
    }
    if ($selected.Count -gt 3) {
        Write-CIVLog '安全护栏触发：场景数量超过 3 个' 'SAFETY'
        $null = Invoke-CIVCleanup -Reason 'too-many-scenarios'
        exit $Script:ExitSafety
    }
    Write-CIVLog ('授权场景：[' + (@($selected) -join ', ') + ']') 'INFO'
    if ($config.max_seconds -lt $MaxSeconds) {
        # 配置上限更严格：以配置为准
        $Script:MaxSeconds = [int]$config.max_seconds
        $Script:Deadline = $Script:StartTime.AddSeconds($Script:MaxSeconds)
        Write-CIVLog ('按已签名配置收敛最大运行时间到 {0} 秒' -f $Script:MaxSeconds) 'INFO'
    }
    Assert-Deadline

    # 基础测试动作
    Invoke-CIVBaseActions
    Assert-Deadline

    # 场景执行（每个场景前后都写日志）
    foreach ($name in @($selected)) {
        Write-CIVLog ('----- 场景开始：' + $name + ' -----') 'SCENARIO'
        switch ($name) {
            'T1218-regsvr32'    { Invoke-ScenarioRegsvr32 }
            'T1053-schtasks'    { Invoke-ScenarioSchtasks }
            'T1059-powershell'  { Invoke-ScenarioEncodedCommand }
            default             {
                Write-CIVLog ('未知场景（不应发生）：' + $name) 'WARN'
            }
        }
        Write-CIVLog ('----- 场景结束：' + $name + ' -----') 'SCENARIO'
        Assert-Deadline
    }

    # 可选停留（仍受最大运行时间约束）
    if ($DwellSeconds -gt 0) {
        $remaining = [int]([Math]::Max(0, ($Script:Deadline - (Get-Date)).TotalSeconds))
        $sleepSeconds = [Math]::Min($DwellSeconds, $remaining)
        Write-CIVLog ('停留 {0} 秒作为检测观测窗口（不超过最大运行时间）' -f $sleepSeconds) 'INFO'
        Start-Sleep -Seconds $sleepSeconds
    }
    Assert-Deadline

    # 正常结束：清理 + 退出 0
    $null = Invoke-CIVCleanup -Reason 'normal-exit'
    Write-CIVLog ('CIV 模拟器正常结束；总耗时约 {0:N1} 秒' -f ((Get-Date) - $Script:StartTime).TotalSeconds) 'INFO'
    exit $Script:ExitOk
} catch {
    $message = $_.Exception.Message
    if ($message -like 'SAFETY_TRIPWIRE*') {
        Write-CIVLog '安全护栏触发（非测试目标），立即终止并清理测试痕迹' 'SAFETY'
        $null = Invoke-CIVCleanup -Reason 'safety-tripwire'
        exit $Script:ExitSafety
    }
    Write-CIVLog ('未预期错误，立即终止并清理测试痕迹：' + $message) 'ERROR'
    $null = Invoke-CIVCleanup -Reason 'unexpected-error'
    exit $Script:ExitError
}
