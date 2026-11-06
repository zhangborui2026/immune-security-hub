#Requires -Version 5.1
<#
.SYNOPSIS
    本地 CI 执行器：一键跑完全部质量门禁，产出可入库的执行报告。
.DESCRIPTION
    背景：Gitee Go 为付费服务且无 Windows/PowerShell runner，GitHub Actions 需镜像仓库。
    因此提供「本地 CI」——与 .github/workflows/ci.yml 完全等价的步骤序列，
    每次执行产出 docs/ci/ci-report-<时间戳>.json + ci-report-latest.md，作为工程质量的可审查证据。

    步骤：
      1. 环境信息采集（OS / PowerShell / 主机）
      2. 全脚本语法检查
      3. 内置自测（16 项）
      4. Pester 回归（29 项）
      5. SBOM 完整性校验
      6. 版本一致性检查

.PARAMETER OutDir
    报告输出目录，默认 <repo>/docs/ci
.PARAMETER Quiet
    减少控制台输出

.EXAMPLE
    .\Run-Local-CI.ps1
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = '' ,
    [string]$OutDir,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

if (-not $OutDir) { $OutDir = Join-Path $RepoRoot 'docs\ci' }
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$results = New-Object System.Collections.Generic.List[object]

function Add-Step([string]$name, [scriptblock]$body) {
    if (-not $Quiet) { Write-Host ('▶ ' + $name) -ForegroundColor Cyan }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $output = ''
    $code = 0
    try {
        $output = (& $body 2>&1 | Out-String).Trim()
        $code = $LASTEXITCODE
        if ($null -eq $code) { $code = 0 }
    } catch {
        $code = 1
        $output = ($output + "`n" + $_.Exception.Message).Trim()
    }
    $sw.Stop()
    $passed = ($code -eq 0)
    $results.Add([pscustomobject]@{
            step      = $name
            passed    = $passed
            exit_code = $code
            duration  = [math]::Round($sw.Elapsed.TotalSeconds, 2)
            output    = $output
        })
    if (-not $Quiet) {
        $color = if ($passed) { 'Green' } else { 'Red' }
        Write-Host ('   ' + $(if ($passed) { 'PASS' } else { 'FAIL' }) + '  ' + $sw.Elapsed.TotalSeconds.ToString('0.0') + 's') -ForegroundColor $color
        if (-not $passed -and $output) { Write-Host ($output -split "`n" | Select-Object -Last 8 | ForEach-Object { '     ' + $_ } | Out-String) -ForegroundColor DarkYellow }
    }
}

Write-Host '=== Aegis-Immune 本地 CI ===' -ForegroundColor Cyan
Write-Host ('  仓库: ' + $RepoRoot)

# ---------- 1) 环境信息 ----------
$env_info = [ordered]@{
    os              = (Get-CimInstance Win32_OperatingSystem).Caption
    os_version      = (Get-CimInstance Win32_OperatingSystem).Version
    ps_version      = $PSVersionTable.PSVersion.ToString()
    host            = $env:COMPUTERNAME
    user            = $env:USERNAME
    timestamp       = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
    pester          = $(try { (Get-Module -ListAvailable Pester | Sort-Object Version -Descending | Select-Object -First 1).Version.ToString() } catch { 'N/A' })
    psscriptanalyzer = $(if (Get-Module -ListAvailable PSScriptAnalyzer) { 'available' } else { 'not installed' })
}
if (-not $Quiet) { Write-Host ('  环境: ' + $env_info.os + ' / PS ' + $env_info.ps_version + ' / Pester ' + $env_info.pester) -ForegroundColor DarkGray }

# ---------- 2) 语法检查 ----------
Add-Step '语法检查（全部 .ps1）' {
    $bad = 0
    Get-ChildItem $RepoRoot -Recurse -Filter '*.ps1' -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notmatch '\\_releases\\|\\quarantine\\' } | ForEach-Object {
        $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$null, [ref]$errors) | Out-Null
        if ($errors.Count -gt 0) { $bad++; Write-Output ('[FAIL] ' + $_.Name + ': ' + $errors[0].Message) }
    }
    Write-Output ('检查文件数完成，错误: ' + $bad)
    if ($bad -gt 0) { $global:LASTEXITCODE = 1 } else { $global:LASTEXITCODE = 0 }
}

# ---------- 3) 内置自测 ----------
Add-Step '内置自测（Sysmon-Collector -SelfTest）' {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'computer\Sysmon-Collector.ps1') -SelfTest
}

# ---------- 4) Pester ----------
Add-Step 'Pester 回归测试' {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'tests\Run-Tests.ps1')
}

# ---------- 5) Python 单元测试（console.py） ----------
Add-Step 'Python 单元测试（console.py）' {
    $cands = @('python', 'python3', 'G:\05_Development\Miniconda3\python.exe')
    $py = $null
    foreach ($c in $cands) {
        $exe = $null
        $cmd = Get-Command $c -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source) { $exe = $cmd.Source }
        elseif (Test-Path $c) { $exe = $c }
        if (-not $exe) { continue }
        # 验证可用（Windows 商店别名会返回 9009，应跳过）
        $ver = (& $exe --version 2>&1) | Out-String
        if ($LASTEXITCODE -eq 0 -and $ver -match 'Python\s+3\.') { $py = $exe; break }
    }
    if (-not $py) {
        Write-Output '[SKIP] 未检测到 Python 解释器（不影响 PowerShell 测试）；安装后本步骤会自动执行'
        $global:LASTEXITCODE = 0
        return
    }
    Push-Location $RepoRoot
    try {
        & $py -m unittest discover -s tests -p 'test_*.py' 2>&1 | Select-Object -Last 6 | ForEach-Object { Write-Output $_ }
        $code = $LASTEXITCODE
        if ($code -ne 0) { Write-Output ('[FAIL] Python 测试退出码: ' + $code) }
        $global:LASTEXITCODE = $code
    } finally { Pop-Location }
}

# ---------- 7) SBOM ----------
Add-Step 'SBOM 完整性校验' {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'tools\New-Sbom.ps1') -Mode Verify -RepoRoot $RepoRoot
}

# ---------- 8) 版本一致性 ----------
Add-Step '版本一致性检查' {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'tools\Check-Version.ps1') -RepoRoot $RepoRoot
}

# ---------- 汇总 ----------
$total = $results.Count
$passed = @($results | Where-Object { $_.passed }).Count
$failed = $total - $passed
$dur = ($results | Measure-Object duration -Sum).Sum

$report = [pscustomobject]@{
    schema    = 'aegis-ci-report/v1'
    project   = 'Aegis-Immune'
    run_at    = $stamp
    environment = [pscustomobject]$env_info
    summary   = [pscustomobject]@{ total = $total; passed = $passed; failed = $failed; duration_s = [math]::Round($dur, 2) }
    steps     = $results.ToArray()
}

$jsonPath = Join-Path $OutDir ('ci-report-' + $stamp + '.json')
[System.IO.File]::WriteAllText($jsonPath, ($report | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))

# Markdown 摘要（入库，便于人工审查）
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# 本地 CI 执行报告')
$md.Add('')
$md.Add('> 说明：Gitee Go 为付费服务且无 Windows/PowerShell runner，GitHub Actions 需镜像仓库。')
$md.Add('> 因此本仓库提供**与 `.github/workflows/ci.yml` 完全等价**的本地 CI 执行器，')
$md.Add('> 每次发布前执行，报告入库，作为工程质量的可审查证据。')
$md.Add('')
$md.Add('| 项目 | 值 |')
$md.Add('| :--- | :--- |')
$md.Add('| 执行时间 | ' + $env_info.timestamp + ' |')
$md.Add('| 操作系统 | ' + $env_info.os + ' (' + $env_info.os_version + ') |')
$md.Add('| PowerShell | ' + $env_info.ps_version + ' |')
$md.Add('| Pester | ' + $env_info.pester + ' |')
$md.Add('| 主机 | ' + $env_info.host + ' |')
$md.Add('| **结果** | **' + $passed + ' / ' + $total + ' 通过**' + $(if ($failed -gt 0) { '（失败 ' + $failed + '）' } else { '' }) + ' |')
$md.Add('| 总耗时 | ' + [math]::Round($dur, 1) + ' s |')
$md.Add('')
$md.Add('| # | 步骤 | 结果 | 退出码 | 耗时(s) |')
$md.Add('| ---: | :--- | :--- | ---: | ---: |')
$i = 0
foreach ($r in $results) {
    $i++
    $md.Add(('| {0} | {1} | {2} | {3} | {4} |' -f $i, $r.step, $(if ($r.passed) { '✅ PASS' } else { '❌ FAIL' }), $r.exit_code, $r.duration))
}
$md.Add('')
$md.Add('```')
$md.Add('复现命令: tools\Run-Local-CI.ps1')
$md.Add('等价流水线: .github/workflows/ci.yml / .workflow/ci.yml')
$md.Add('```')

$mdPath = Join-Path $OutDir 'ci-report-latest.md'
[System.IO.File]::WriteAllText($mdPath, ($md -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($true)))
# 历史报告保留最近 10 份
Get-ChildItem $OutDir -Filter 'ci-report-*.json' | Sort-Object Name -Descending | Select-Object -Skip 10 | Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host ''
Write-Host ('结果：' + $passed + ' / ' + $total + ' 通过，耗时 ' + [math]::Round($dur, 1) + ' s') -ForegroundColor $(if ($failed -eq 0) { 'Green' } else { 'Red' })
Write-Host ('报告：' + $mdPath) -ForegroundColor DarkGray
Write-Host ('      ' + $jsonPath) -ForegroundColor DarkGray

if ($failed -gt 0) { exit 1 }
exit 0
