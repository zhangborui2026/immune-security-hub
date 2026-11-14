#Requires -Version 5.1
<#
.SYNOPSIS
    CIV-Retro 非感染性模拟器的 Pester 3.4 测试（护栏 / 生命周期 / 签名 / 清理）。

.DESCRIPTION
    所有动态沙箱材料（marker/config/HMAC 密钥/RNA 种子/日志/artifacts）都生成在
    系统临时目录下形如 <TEMP>\CIV-Retro-Tests-xxxxxxxx 的目录，测试结束自动删除；
    不会在仓库 tests\civ-retro 留下密钥或动态产物。

    覆盖：
      1. 无 marker 拒绝运行；
      2. 配置签名篡改（退出码 3）；
      3. 配置内容篡改（退出码 3）；
      4. 设计性致命 BUG：超时自毁（退出码 124）；
      5. 整合只写沙箱 artifacts（带 HMAC 签名记录）；
      6. 逆转录可逆（XOR + Base64）；
      7. 潜伏默认不表达；-Reactivate 才表达并消耗潜伏库；
      8. -Verify 签名校验通过，篡改记录后失败；
      9. 静态断言：无网络/无系统修改/无自我复制；
      10. -Cleanup 只删自有 artifacts；
      11. 非测试目录（-TestRoot 越界）立即拒绝且不写文件；
      12. 日志留痕；
      13. 清理完整性。

    运行：Invoke-Pester C:\Ops\tests\civ-retro\CIV-Retro.Tests.ps1   （Pester 3.4）
#>

$script:RepoRetro  = 'C:\Ops\tests\civ-retro'
$script:SimPath    = Join-Path $script:RepoRetro 'CIV-Retro-Simulator.ps1'
$script:NewCfg     = Join-Path $script:RepoRetro 'New-RetroConfig.ps1'
$script:Root       = Join-Path $env:TEMP ('CIV-Retro-Tests-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$script:Marker     = Join-Path $script:Root 'sandbox.marker'
$script:Config     = Join-Path $script:Root 'civ-retro-config.json'
$script:Sig        = Join-Path $script:Root 'civ-retro-config.sig'
$script:Key        = Join-Path $script:Root 'civ-retro-key.dpapi'
$script:Seed       = Join-Path $script:Root 'rna-seed.json'
$script:Artifacts  = Join-Path $script:Root 'artifacts'
$script:LogPath    = Join-Path $script:Root 'simulation.log'
$script:Utf8NoBom  = New-Object System.Text.UTF8Encoding($false)

function Remove-RetroRuntime {
    if (Test-Path -LiteralPath $script:Root) {
        Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-RetroSim {
    param([string[]]$SimArgs)
    $common = @('-TestMode', '-TestRoot', $script:Root)
    $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script:SimPath @common @SimArgs 2>&1
    return [pscustomobject]@{
        Output   = ($output | Out-String)
        ExitCode = $LASTEXITCODE
    }
}

function New-RetroFixture {
    Remove-RetroRuntime
    $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script:NewCfg -TestMode -TestRoot $script:Root -Force -Quiet 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw ('New-RetroConfig.ps1 -TestMode 失败：' + ($output | Out-String))
    }
    if (-not (Test-Path -LiteralPath $script:Marker)) { throw 'fixture 缺少 sandbox.marker' }
    if (-not (Test-Path -LiteralPath $script:Config)) { throw 'fixture 缺少 civ-retro-config.json' }
    if (-not (Test-Path -LiteralPath $script:Seed)) { throw 'fixture 缺少 rna-seed.json' }
}

function Get-RetroLogText {
    if (-not (Test-Path -LiteralPath $script:LogPath)) { return '' }
    return [System.IO.File]::ReadAllText($script:LogPath, $script:Utf8NoBom)
}

function Get-RetroCode {
    param([string]$Path)
    $text = [System.IO.File]::ReadAllText($Path, $script:Utf8NoBom)
    $withoutBlock = [regex]::Replace($text, '(?s)<#.*?#>', '')
    return [regex]::Replace($withoutBlock, '(?m)#.*$', '')
}

function Get-RetroJsonlLines {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    return @([System.IO.File]::ReadAllLines($Path, $script:Utf8NoBom) | Where-Object { $_.Trim() -ne '' })
}

function Get-RetroDecodedDna {
    param([string]$DnaBase64, [string]$SeedKey)
    $dna = [Convert]::FromBase64String($DnaBase64.Trim())
    $key = [System.Text.Encoding]::UTF8.GetBytes($SeedKey)
    $bytes = New-Object byte[] $dna.Length
    for ($i = 0; $i -lt $dna.Length; $i++) {
        $bytes[$i] = [byte]($dna[$i] -bxor $key[$i % $key.Length])
    }
    return [System.Text.Encoding]::UTF8.GetString($bytes)
}

Describe 'CIV-Retro 非感染性模拟器（逆转录/整合/潜伏/再激活）' {

    It '护栏1：无沙箱标记时拒绝运行（退出码 2），且不产生 artifacts' {
        Remove-RetroRuntime
        $null = New-Item -ItemType Directory -Path $script:Root -Force

        $result = Invoke-RetroSim -SimArgs @('-MaxSeconds', '2')

        $result.ExitCode | Should Be 2
        (Test-Path -LiteralPath $script:Artifacts) | Should Be $false
        (Test-Path -LiteralPath $script:Marker) | Should Be $false
        $log = Get-RetroLogText
        ($log -match '拒绝运行') | Should Be $true
        ($log -match '沙箱标记不存在') | Should Be $true
    }

    It '护栏2：配置 HMAC 签名被篡改时中止（退出码 3），且不执行模拟动作' {
        New-RetroFixture
        [System.IO.File]::WriteAllText($script:Sig, ('0' * 64), $script:Utf8NoBom)

        $result = Invoke-RetroSim -SimArgs @('-MaxSeconds', '3')

        $result.ExitCode | Should Be 3
        # fixture 会创建空 artifacts 目录；签名失败时不得写入任何产物
        @(Get-ChildItem -LiteralPath $script:Artifacts -Force -ErrorAction SilentlyContinue).Count | Should Be 0
        (Test-Path -LiteralPath (Join-Path $script:Artifacts 'genome.jsonl')) | Should Be $false
        $log = Get-RetroLogText
        ($log -match '签名') | Should Be $true
        ($log -match '配置/签名校验失败') | Should Be $true
    }

    It '护栏2b：配置内容被修改（签名不再匹配）时中止（退出码 3）' {
        New-RetroFixture
        $original = [System.IO.File]::ReadAllText($script:Config, $script:Utf8NoBom)
        $modified = $original.Replace('"max_seconds":30', '"max_seconds":29')
        ($modified -ne $original) | Should Be $true
        [System.IO.File]::WriteAllText($script:Config, $modified, $script:Utf8NoBom)

        $result = Invoke-RetroSim -SimArgs @('-MaxSeconds', '3')

        $result.ExitCode | Should Be 3
        ((Get-RetroLogText) -match '签名') | Should Be $true
    }

    It '设计性致命 BUG：到达最大运行时间后无条件自毁（退出码 124）' {
        New-RetroFixture
        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $result = Invoke-RetroSim -SimArgs @('-MaxSeconds', '1', '-LatentSeconds', '5')
        $stopwatch.Stop()

        $result.ExitCode | Should Be 124
        $stopwatch.Elapsed.TotalSeconds | Should BeLessThan 20
        $log = Get-RetroLogText
        ($log -match '无条件自我终止') | Should Be $true
        ($log -match '设计性致命 BUG') | Should Be $true
    }

    It '整合：只写沙箱 artifacts 内的虚拟基因组（签名记录，不碰系统位置）' {
        New-RetroFixture
        $result = Invoke-RetroSim -SimArgs @('-MaxSeconds', '10')

        $result.ExitCode | Should Be 0
        (Test-Path -LiteralPath (Join-Path $script:Artifacts 'dna.b64')) | Should Be $true
        (Test-Path -LiteralPath (Join-Path $script:Artifacts 'genome.jsonl')) | Should Be $true
        (Test-Path -LiteralPath (Join-Path $script:Artifacts 'latent.json')) | Should Be $true
        # 默认不表达：没有 events.jsonl
        (Test-Path -LiteralPath (Join-Path $script:Artifacts 'events.jsonl')) | Should Be $false

        $lines = @(Get-RetroJsonlLines -Path (Join-Path $script:Artifacts 'genome.jsonl'))
        $lines.Count | Should Be 1
        $rec = $lines[0] | ConvertFrom-Json
        [string]$rec.schema | Should Be 'aegis-civ-retro/genome/v1'
        [string]$rec.record | Should Be 'integration'
        [bool]$rec.simulation_only | Should Be $true
        ([string]$rec.host_genome -match 'virtual-genome') | Should Be $true
        ([string]$rec.signature -match '^[0-9a-f]{64}$') | Should Be $true
        ([string]$rec.payload_b64).Length | Should BeGreaterThan 0

        # 沙箱根只允许白名单条目（模拟器没有写到系统位置/仓库其它位置）
        $allowed = @('artifacts', 'civ-retro-config.json', 'civ-retro-config.sig', 'civ-retro-key.dpapi',
                     'rna-seed.json', 'sandbox.marker', 'setup.log', 'simulation.log')
        $names = @(Get-ChildItem -LiteralPath $script:Root -Force | Select-Object -ExpandProperty Name)
        $extra = @($names | Where-Object { $allowed -notcontains $_ })
        $extra.Count | Should Be 0
    }

    It '逆转录可逆：dna.b64 用测试密钥异或后可还原 RNA 种子原始字节' {
        New-RetroFixture
        $result = Invoke-RetroSim -SimArgs @('-TranscribeOnly', '-MaxSeconds', '10')

        $result.ExitCode | Should Be 0
        $dnaPath = Join-Path $script:Artifacts 'dna.b64'
        (Test-Path -LiteralPath $dnaPath) | Should Be $true

        $seedBytes = [System.IO.File]::ReadAllBytes($script:Seed)
        $dnaB64 = ([System.IO.File]::ReadAllText($dnaPath, $script:Utf8NoBom)).Trim()
        $cfg = [System.IO.File]::ReadAllText($script:Config, $script:Utf8NoBom) | ConvertFrom-Json

        $decoded = Get-RetroDecodedDna -DnaBase64 $dnaB64 -SeedKey ([string]$cfg.retro_key_seed)
        $decodedBytes = [System.Text.Encoding]::UTF8.GetBytes($decoded)
        [Convert]::ToBase64String($decodedBytes) | Should Be ([Convert]::ToBase64String($seedBytes))
        # 逆转录确实做了变换（不是原样复制）
        ($dnaB64 -ne [Convert]::ToBase64String($seedBytes)) | Should Be $true
    }

    It '潜伏与再激活：默认只潜伏；-Reactivate 才表达并消耗潜伏库' {
        New-RetroFixture
        $r1 = Invoke-RetroSim -SimArgs @('-MaxSeconds', '10')
        $r1.ExitCode | Should Be 0

        $latent1 = [System.IO.File]::ReadAllText((Join-Path $script:Artifacts 'latent.json'), $script:Utf8NoBom) | ConvertFrom-Json
        [bool]$latent1.latent | Should Be $true
        ([string]$latent1.schema) | Should Be 'aegis-civ-retro/latent-state/v1'
        (Test-Path -LiteralPath (Join-Path $script:Artifacts 'events.jsonl')) | Should Be $false

        $r2 = Invoke-RetroSim -SimArgs @('-Reactivate', '-MaxSeconds', '10')
        $r2.ExitCode | Should Be 0

        $events = @(Get-RetroJsonlLines -Path (Join-Path $script:Artifacts 'events.jsonl'))
        $events.Count | Should Be 1
        $ev = $events[0] | ConvertFrom-Json
        [string]$ev.schema | Should Be 'aegis-civ-retro/expression-event/v1'
        [bool]$ev.simulation_only | Should Be $true
        ([string]$ev.signature -match '^[0-9a-f]{64}$') | Should Be $true
        ([string]$ev.source_record_id -match '^int-') | Should Be $true

        $latent2 = [System.IO.File]::ReadAllText((Join-Path $script:Artifacts 'latent.json'), $script:Utf8NoBom) | ConvertFrom-Json
        [bool]$latent2.latent | Should Be $false

        # 潜伏库已被消耗：再次 -Reactivate 应拒绝（退出码 2）
        $r3 = Invoke-RetroSim -SimArgs @('-Reactivate', '-MaxSeconds', '10')
        $r3.ExitCode | Should Be 2
    }

    It '签名校验：-Verify 通过；篡改 genome 记录后 -Verify 失败（退出码 3）' {
        New-RetroFixture
        $null = Invoke-RetroSim -SimArgs @('-MaxSeconds', '10')

        $verify = Invoke-RetroSim -SimArgs @('-Verify', '-MaxSeconds', '10')
        $verify.ExitCode | Should Be 0

        $genomePath = Join-Path $script:Artifacts 'genome.jsonl'
        $obj = ([System.IO.File]::ReadAllText($genomePath, $script:Utf8NoBom)) | ConvertFrom-Json
        $obj.payload_b64 = 'TAMPERED-BY-TEST'
        $tampered = $obj | ConvertTo-Json -Compress -Depth 6
        [System.IO.File]::WriteAllText($genomePath, $tampered + "`n", $script:Utf8NoBom)

        $verify2 = Invoke-RetroSim -SimArgs @('-Verify', '-MaxSeconds', '10')
        $verify2.ExitCode | Should Be 3
        ((Get-RetroLogText) -match '签名校验失败') | Should Be $true
    }

    It '静态断言：无网络 / 无注册表-服务-驱动-引导修改 / 无自我复制能力' {
        $code = Get-RetroCode -Path $script:SimPath

        # 网络能力
        ($code -match '(?i)Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|DownloadString|DownloadFile|TcpClient|HttpClient|System\.Net\.|UdpClient|WebRequest') | Should Be $false
        # 注册表 / 服务 / 计划任务 / 驱动 / 引导
        ($code -match '(?i)HKLM:|HKCU:|Registry::|New-ItemProperty|Set-ItemProperty|New-Service|Set-Service|sc\.exe|schtasks|Register-ScheduledTask|bcdedit|bootcfg|CreateService') | Should Be $false
        # 启动子进程 / 自我复制
        ($code -match '(?i)Start-Process|Copy-Item|Robocopy|Start-BitsTransfer|Invoke-Expression') | Should Be $false
        # 加密 / 凭据
        ($code -match '(?i)AesManaged|RijndaelManaged|CryptoStream|ConvertTo-SecureString|lsass') | Should Be $false

        # 删除动作必须全部落在自有 artifacts 白名单
        $removeLines = @($code -split "`n" | Where-Object { $_ -match 'Remove-Item' })
        $removeLines.Count | Should BeGreaterThan 0
        foreach ($line in $removeLines) {
            ($line -match '\$Script:ArtifactDir|\$path|\$f\.FullName|dna\.b64|genome\.jsonl|latent\.json|events\.jsonl|\.staging-') | Should Be $true
        }

        # 关键护栏代码存在
        ($code -match 'ExpectedMarker') | Should Be $true
        ($code -match 'HMACSHA256') | Should Be $true
        ($code -match 'ProtectedData') | Should Be $true
        ($code -match '\$MaxSeconds -gt 30') | Should Be $true
        ($code -match 'CIV-Retro-\*') | Should Be $true
        ($code -match '无条件自我终止') | Should Be $true
    }

    It '清理：-Cleanup 只删除自有 artifacts，保留 marker/config/密钥/种子' {
        New-RetroFixture
        $null = Invoke-RetroSim -SimArgs @('-MaxSeconds', '10')
        (Test-Path -LiteralPath (Join-Path $script:Artifacts 'genome.jsonl')) | Should Be $true

        $result = Invoke-RetroSim -SimArgs @('-Cleanup')

        $result.ExitCode | Should Be 0
        (Test-Path -LiteralPath $script:Artifacts) | Should Be $false
        (Test-Path -LiteralPath $script:Marker) | Should Be $true
        (Test-Path -LiteralPath $script:Config) | Should Be $true
        (Test-Path -LiteralPath $script:Key) | Should Be $true
        (Test-Path -LiteralPath $script:Seed) | Should Be $true
        $log = Get-RetroLogText
        ($log -match 'explicit-cleanup') | Should Be $true
        ($log -match '清理完成') | Should Be $true
    }

    It '非测试目录：-TestMode 指向非临时目录时立即拒绝（退出码 2），且不写任何文件' {
        $before = @(Get-ChildItem -LiteralPath $script:RepoRetro -Recurse -Force -ErrorAction SilentlyContinue |
            Sort-Object FullName | Select-Object -ExpandProperty FullName) -join '|'

        $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script:SimPath -TestMode -TestRoot $script:RepoRetro -MaxSeconds 2 2>&1
        $code = $LASTEXITCODE

        $code | Should Be 2
        $after = @(Get-ChildItem -LiteralPath $script:RepoRetro -Recurse -Force -ErrorAction SilentlyContinue |
            Sort-Object FullName | Select-Object -ExpandProperty FullName) -join '|'
        $after | Should Be $before
        (($output | Out-String) -match '拒绝 -TestRoot') | Should Be $true
    }

    It '日志：正常结束留下启动/逆转录/整合/潜伏/边界声明留痕' {
        New-RetroFixture
        $result = Invoke-RetroSim -SimArgs @('-MaxSeconds', '10')

        $result.ExitCode | Should Be 0
        $log = Get-RetroLogText
        ($log -match '模拟器启动') | Should Be $true
        ($log -match '逆转录完成') | Should Be $true
        ($log -match '整合完成') | Should Be $true
        ($log -match '潜伏状态写入') | Should Be $true
        ($log -match '边界声明') | Should Be $true
        ($log -match '未写注册表') | Should Be $true
    }

    It '清理完整性：测试结束不残留临时沙箱，仓库目录无动态产物' {
        Remove-RetroRuntime

        (Test-Path -LiteralPath $script:Root) | Should Be $false
        (Test-Path -LiteralPath (Join-Path $script:RepoRetro 'sandbox.marker')) | Should Be $false
        (Test-Path -LiteralPath (Join-Path $script:RepoRetro 'civ-retro-config.json')) | Should Be $false
        (Test-Path -LiteralPath (Join-Path $script:RepoRetro 'civ-retro-config.sig')) | Should Be $false
        (Test-Path -LiteralPath (Join-Path $script:RepoRetro 'civ-retro-key.dpapi')) | Should Be $false
        (Test-Path -LiteralPath (Join-Path $script:RepoRetro 'artifacts')) | Should Be $false
        (Test-Path -LiteralPath (Join-Path $script:RepoRetro 'simulation.log')) | Should Be $false
    }
}
