#Requires -Version 5.1
<#
.SYNOPSIS
    运行 Pester 测试套件（Pester 3.4 / 4.x / 5.x 兼容）。
.DESCRIPTION
    自动探测 Pester 版本：
      · Pester 3.x/4.x → Invoke-Pester -Script ... -PassThru
      · Pester 5.x     → Invoke-Pester -Path ... -PassThru
    返回退出码：0 = 全部通过；1 = 有失败。
.EXAMPLE
    .\Run-Tests.ps1
    .\Run-Tests.ps1 -Verbose
#>
[CmdletBinding()]
param([switch]$Detailed)

$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$tests = @(Get-ChildItem $here -Filter '*.Tests.ps1' -Recurse | ForEach-Object { $_.FullName })

if (-not $tests -or $tests.Count -eq 0) { throw '未找到任何 *.Tests.ps1 测试文件' }
if (-not (Get-Module -ListAvailable Pester)) {
    Write-Host '✗ 未安装 Pester。' -ForegroundColor Red
    Write-Host '  安装：Install-Module Pester -Scope CurrentUser -Force' -ForegroundColor Yellow
    exit 1
}

$pester = Get-Module -ListAvailable Pester | Sort-Object Version -Descending | Select-Object -First 1
Write-Host ('Pester 版本: ' + $pester.Version) -ForegroundColor Cyan
Write-Host ('测试文件  : ' + ( -join ', ')) -ForegroundColor DarkGray

Import-Module Pester -MinimumVersion $pester.Version -Force

$major = [int]($pester.Version.ToString().Split('.')[0])
Write-Host ''
if ($major -ge 5) {
    $result = Invoke-Pester -Path $tests -PassThru -Output Normal
} else {
    $result = Invoke-Pester -Script $tests -PassThru
}

Write-Host ''
Write-Host ('结果：通过 {0} / 失败 {1} / 跳过 {2}' -f $result.PassedCount, $result.FailedCount, $result.SkippedCount) `
    -ForegroundColor $(if ($result.FailedCount -eq 0) { 'Green' } else { 'Red' })

if ($Detailed -and $result.TestResult) {
    $result.TestResult | ForEach-Object {
        $mark = if ($_.Passed) { 'PASS' } else { 'FAIL' }
        $color = if ($_.Passed) { 'DarkGray' } else { 'Red' }
        Write-Host ('  [{0}] {1} :: {2}' -f $mark, $_.Describe, $_.Name) -ForegroundColor $color
    }
}

if ($result.FailedCount -gt 0) { exit 1 }
exit 0
