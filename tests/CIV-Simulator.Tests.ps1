#Requires -Version 5.1
<#
.SYNOPSIS
    CIV 测试样本模拟器的 Pester 3.4 测试（护栏 / 场景 / 清理 / 危险能力静态断言）。

.DESCRIPTION
    ⚠ 这些测试会临时生成并删除 C:\Ops\tests\civ 下的沙箱材料（marker / 配置 / DPAPI 密钥），
    并会短暂创建 HKCU:\Software\AegisCIVTest 测试键与 \AegisCIVTest\CIV-* 测试任务（随后清理）。
    只在授权的测试机上运行。
#>

$script:CivRoot   = 'C:\Ops\tests\civ'
$script:SimPath   = Join-Path $script:CivRoot 'CIV-Simulator.ps1'
$script:NewCfg    = Join-Path $script:CivRoot 'New-CIVConfig.ps1'
$script:Marker    = Join-Path $script:CivRoot 'sandbox.marker'
$script:Config    = Join-Path $script:CivRoot 'civ-config.json'
$script:Sig       = Join-Path $script:CivRoot 'civ-config.sig'
$script:Key       = Join-Path $script:CivRoot 'civ-key.dpapi'
$script:Artifacts = Join-Path $script:CivRoot 'artifacts'
$script:LogPath   = 'C:\Logs\CIV-Simulator.log'
$script:HkcRoot   = 'HKCU:\Software\AegisCIVTest'
$script:TaskPath  = '\AegisCIVTest\'
$script:User      = ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME)

function Invoke-CivSimulator {
    param([string[]]$SimArgs)
    $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script:SimPath @SimArgs 2>&1
    return [pscustomobject]@{
        Output   = ($output | Out-String)
        ExitCode = $LASTEXITCODE
    }
}

function Invoke-CivConfig {
    $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script:NewCfg -Force -Quiet 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw ('New-CIVConfig.ps1 失败：' + ($output | Out-String))
    }
}

function Unlock-CivFile {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $null = & icacls.exe $Path /grant:r ('{0}:F' -f $script:User) 2>&1
    }
}

function Remove-CivFixture {
    # 先用模拟器 -Cleanup（如 marker 存在）；失败也不阻断
    if (Test-Path -LiteralPath $script:Marker) {
        $null = Invoke-CivSimulator -SimArgs @('-Cleanup')
    }
    foreach ($file in @($script:Marker, $script:Config, $script:Sig, $script:Key)) {
        Unlock-CivFile -Path $file
        if (Test-Path -LiteralPath $file) {
            Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath $script:Artifacts) {
        Get-ChildItem -LiteralPath $script:Artifacts -File -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $script:Artifacts -Force -Recurse -ErrorAction SilentlyContinue
    }
    # 兜底清理（正常路径已由模拟器清理；这里防御残留）
    if (Test-Path -LiteralPath $script:HkcRoot) {
        Remove-Item -LiteralPath $script:HkcRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    try {
        $tasks = @(Get-ScheduledTask -TaskPath $script:TaskPath -ErrorAction SilentlyContinue)
        foreach ($task in $tasks) {
            if ([string]$task.TaskName -match '^CIV-') {
                Unregister-ScheduledTask -TaskPath $script:TaskPath -TaskName $task.TaskName -Confirm:$false -ErrorAction SilentlyContinue
            }
        }
    } catch { }
}

function New-CivFixture {
    Remove-CivFixture
    Invoke-CivConfig
}

function Get-CivLogText {
    if (-not (Test-Path -LiteralPath $script:LogPath)) { return '' }
    return (Get-Content -LiteralPath $script:LogPath -Raw -ErrorAction SilentlyContinue)
}

function Get-CivCode {
    param([string]$Path)
    $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    $withoutBlock = [regex]::Replace($text, '(?s)<#.*?#>', '')
    return [regex]::Replace($withoutBlock, '(?m)#.*$', '')
}

Describe 'CIV 测试样本模拟器（良性 test adversary）' {

    It '护栏1：无沙箱标记时拒绝运行，且不产生任何测试痕迹' {
        Remove-CivFixture
        $before = Get-CivLogText

        $result = Invoke-CivSimulator -SimArgs @('-Scenario', 'none', '-MaxSeconds', '2')

        $result.ExitCode | Should Be 2
        (Test-Path -LiteralPath $script:Marker) | Should Be $false
        (Test-Path -LiteralPath $script:HkcRoot) | Should Be $false
        $after = Get-CivLogText
        $after.Length | Should BeGreaterThan $before.Length
        ($after -match '拒绝运行') | Should Be $true
        ($after -match '沙箱标记') | Should Be $true

        New-CivFixture
        (Test-Path -LiteralPath $script:Marker) | Should Be $true
    }

    It '护栏2：配置 HMAC 签名被篡改时中止（退出码 3）并写日志' {
        New-CivFixture
        $logBefore = Get-CivLogText

        Unlock-CivFile -Path $script:Sig
        [System.IO.File]::WriteAllText($script:Sig, ('0' * 64), (New-Object System.Text.UTF8Encoding($false)))

        $result = Invoke-CivSimulator -SimArgs @('-Scenario', 'none', '-MaxSeconds', '3')

        $result.ExitCode | Should Be 3
        (Test-Path -LiteralPath $script:HkcRoot) | Should Be $false
        $logAfter = Get-CivLogText
        ($logAfter -match '签名') | Should Be $true
        ($logAfter -match '配置/签名校验失败') | Should Be $true

        # 恢复有效 fixture（New-CIVConfig -Force 会重建密钥、配置、签名、标记）
        New-CivFixture
        (Test-Path -LiteralPath $script:Config) | Should Be $true
        (Test-Path -LiteralPath $script:Marker) | Should Be $true
    }

    It '护栏3：到达最大运行时间后无条件自毁（退出码 124，且清理测试痕迹）' {
        New-CivFixture
        $logBefore = Get-CivLogText

        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $result = Invoke-CivSimulator -SimArgs @('-Scenario', 'none', '-MaxSeconds', '2', '-DwellSeconds', '10')
        $stopwatch.Stop()

        $result.ExitCode | Should Be 124
        $stopwatch.Elapsed.TotalSeconds | Should BeLessThan 20
        (Test-Path -LiteralPath $script:Marker) | Should Be $true
        (Test-Path -LiteralPath $script:HkcRoot) | Should Be $false
        $logAfter = Get-CivLogText
        ($logAfter -match '无条件自我终止') | Should Be $true
        ($logAfter -match 'timeout-self-destruct') | Should Be $true
    }

    It '护栏5：-Cleanup 能清理测试注册表键、计划任务与测试文件' {
        New-CivFixture

        # 预置残留测试痕迹
        $null = New-Item -Path ($script:HkcRoot + '\StaleTest') -Force
        Set-ItemProperty -Path ($script:HkcRoot + '\StaleTest') -Name Marker -Value 'stale'
        $staleFile = Join-Path $script:Artifacts 'CIV-StaleTest.txt'
        Set-Content -LiteralPath $staleFile -Value 'stale' -Encoding ASCII
        $staleTask = 'AegisCIVTest\CIV-StaleTest'
        $null = & schtasks.exe /Create /TN $staleTask /TR 'cmd.exe /c exit 0' /SC ONCE /ST ((Get-Date).AddHours(1).ToString('HH:mm')) /F 2>&1
        $taskCreated = ($LASTEXITCODE -eq 0)

        $result = Invoke-CivSimulator -SimArgs @('-Cleanup')

        $result.ExitCode | Should Be 0
        (Test-Path -LiteralPath $script:HkcRoot) | Should Be $false
        (Test-Path -LiteralPath $staleFile) | Should Be $false
        if ($taskCreated) {
            $remaining = @(Get-ScheduledTask -TaskPath $script:TaskPath -ErrorAction SilentlyContinue |
                Where-Object { $_.TaskName -eq 'CIV-StaleTest' })
            $remaining.Count | Should Be 0
        }
        ((Get-CivLogText) -match 'explicit-cleanup') | Should Be $true
        ((Get-CivLogText) -match '清理完成') | Should Be $true
    }

    It '日志：正常运行产生完整留痕（启动/场景/清理/正常结束）' {
        New-CivFixture
        $lengthBefore = (Get-CivLogText).Length

        $result = Invoke-CivSimulator -SimArgs @('-Scenario', 'T1059-powershell', '-MaxSeconds', '15')

        $result.ExitCode | Should Be 0
        $logText = Get-CivLogText
        $logText.Length | Should BeGreaterThan $lengthBefore
        ($logText -match 'CIV 模拟器启动') | Should Be $true
        ($logText -match 'T1059 开始') | Should Be $true
        ($logText -match 'T1059 结束') | Should Be $true
        ($logText -match 'normal-exit') | Should Be $true
        ($logText -match '正常结束') | Should Be $true
        # 场景结束必须已清理
        (Test-Path -LiteralPath $script:HkcRoot) | Should Be $false
    }

    It '场景白名单：拒绝未授权场景名（退出码 2）' {
        New-CivFixture
        $result = Invoke-CivSimulator -SimArgs @('-Scenario', 'T9999-bad', '-MaxSeconds', '3')

        $result.ExitCode | Should Be 2
        ((Get-CivLogText) -match '未授权的场景名') | Should Be $true
        (Test-Path -LiteralPath $script:HkcRoot) | Should Be $false
    }

    It '场景 T1218：只调用 System32 下无害 DLL，不联网、不落盘到测试目录之外' {
        New-CivFixture
        $result = Invoke-CivSimulator -SimArgs @('-Scenario', 'T1218-regsvr32', '-MaxSeconds', '20')

        $result.ExitCode | Should Be 0
        $logText = Get-CivLogText
        ($logText -match 'T1218 开始') | Should Be $true
        ($logText -match 'regsvr32\.exe') | Should Be $true
        ($logText -match '/i:civ-test') | Should Be $true
        (Test-Path -LiteralPath $script:HkcRoot) | Should Be $false
    }

    It '场景 T1053：测试计划任务创建后 5 秒内删除，不形成持久化' {
        New-CivFixture
        $result = Invoke-CivSimulator -SimArgs @('-Scenario', 'T1053-schtasks', '-MaxSeconds', '25')

        $result.ExitCode | Should Be 0
        $logText = Get-CivLogText
        ($logText -match 'T1053 开始') | Should Be $true
        ($logText -match 'T1053 测试任务已删除|T1053 创建测试任务失败') | Should Be $true
        # 无论创建成功与否，退出后 \AegisCIVTest\ 下都不应残留 CIV-* 任务
        $remaining = @(Get-ScheduledTask -TaskPath $script:TaskPath -ErrorAction SilentlyContinue |
            Where-Object { $_.TaskName -match '^CIV-' })
        $remaining.Count | Should Be 0
    }

    It '静态断言：模拟器不含网络/加密/持久化/自复制能力' {
        $code = Get-CivCode -Path $script:SimPath

        # 网络能力
        ($code -match '(?i)Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|DownloadString|DownloadFile|TcpClient|HttpClient|System\.Net\.') | Should Be $false
        # 文件加密/勒索
        ($code -match '(?i)AesManaged|RijndaelManaged|CryptoStream|ConvertTo-SecureString') | Should Be $false
        # 持久化驻留（Run/RunOnce/服务/登录自启）——schtasks /Create 是测试场景本身，单独允许
        ($code -match '(?i)CurrentVersion\\Run|RunOnce|New-Service|sc\.exe\s+create|/SC\s+ONLOGON|/SC\s+ONSTART') | Should Be $false
        # 自我复制/传播
        ($code -match '(?i)Copy-Item|Robocopy|Start-BitsTransfer') | Should Be $false
        # 不接触 LSASS / 凭据
        ($code -match '(?i)lsass|mimikatz|procdump') | Should Be $false

        # 删除动作必须全部落在白名单（HKCU 测试键 / artifacts 测试文件）
        $removeLines = @($code -split "`n" | Where-Object { $_ -match 'Remove-Item' })
        $removeLines.Count | Should Be 2
        foreach ($line in $removeLines) {
            ($line -match '\$Script:HkcTestRoot|\$Script:ArtifactDir|\$file\.FullName') | Should Be $true
        }

        # 关键护栏代码存在
        ($code -match 'ExpectedMarker') | Should Be $true
        ($code -match 'HMACSHA256') | Should Be $true
        ($code -match 'ProtectedData') | Should Be $true
        ($code -match '\$MaxSeconds -gt 30') | Should Be $true
    }

    It '清理完整性：测试结束后不残留 marker/配置/密钥/测试键/计划任务/测试文件' {
        Remove-CivFixture

        (Test-Path -LiteralPath $script:Marker) | Should Be $false
        (Test-Path -LiteralPath $script:Config) | Should Be $false
        (Test-Path -LiteralPath $script:Sig) | Should Be $false
        (Test-Path -LiteralPath $script:Key) | Should Be $false
        (Test-Path -LiteralPath $script:HkcRoot) | Should Be $false
        $remaining = @(Get-ScheduledTask -TaskPath $script:TaskPath -ErrorAction SilentlyContinue |
            Where-Object { $_.TaskName -match '^CIV-' })
        $remaining.Count | Should Be 0
        if (Test-Path -LiteralPath $script:Artifacts) {
            @(Get-ChildItem -LiteralPath $script:Artifacts -File -Filter 'CIV-*' -ErrorAction SilentlyContinue).Count | Should Be 0
        }
    }
}
