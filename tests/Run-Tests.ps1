#Requires -Version 5.1
<#
.SYNOPSIS
    运行 Pester 测试套件（要求 Pester 3.x / 4.x）。
.DESCRIPTION
    本套件使用 Pester 3/4 的旧断言语法（Should Be / Should Match ...）。
    Pester 5 已移除该语法，用 5.x 运行会整片报"找不到断言"，因此这里：
      · 只从 < 5.0 的已安装版本里选最高的一个；
      · 若机器上只有 5.x，给出可执行的修复指引并以退出码 2 结束，
        而不是让整套用例以误导性的断言错误刷屏。
    返回退出码：0 = 全部通过；1 = 有失败；2 = Pester 版本不满足。
.EXAMPLE
    .\Run-Tests.ps1
    .\Run-Tests.ps1 -Detailed
#>
[CmdletBinding()]
param([switch]$Detailed)

$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$tests = @(Get-ChildItem $here -Filter '*.Tests.ps1' -Recurse | ForEach-Object { $_.FullName })

if (-not $tests -or $tests.Count -eq 0) { throw '未找到任何 *.Tests.ps1 测试文件' }

$all = @(Get-Module -ListAvailable Pester)
if ($all.Count -eq 0) {
    Write-Host '✗ 未安装 Pester。' -ForegroundColor Red
    Write-Host '  安装：Install-Module Pester -RequiredVersion 3.4.0 -Scope CurrentUser -Force' -ForegroundColor Yellow
    exit 2
}

# 只在 < 5.0 中挑选：5.x 与本套件的旧断言语法不兼容。
$legacy = @($all | Where-Object { [int]($_.Version.ToString().Split('.')[0]) -lt 5 } | Sort-Object Version -Descending)
if ($legacy.Count -eq 0) {
    Write-Host '✗ 只找到 Pester 5.x，无法运行本套件。' -ForegroundColor Red
    Write-Host ('  已安装版本：' + (($all | ForEach-Object { $_.Version }) -join ', ')) -ForegroundColor DarkGray
    Write-Host '  本套件使用旧断言语法（Should Be），Pester 5 已移除该语法，会整片误报失败。' -ForegroundColor DarkGray
    Write-Host '  安装兼容版本：Install-Module Pester -RequiredVersion 3.4.0 -Scope CurrentUser -Force -SkipPublisherCheck' -ForegroundColor Yellow
    exit 2
}

$pester = $legacy[0]
Write-Host ('Pester 版本: ' + $pester.Version) -ForegroundColor Cyan
Write-Host ('测试文件  : ' + $tests.Count + ' 个') -ForegroundColor DarkGray

Import-Module Pester -RequiredVersion $pester.Version -Force

Write-Host ''
$result = Invoke-Pester -Script $tests -PassThru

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
