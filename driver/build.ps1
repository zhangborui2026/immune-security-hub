#Requires -Version 5.1
<#
.SYNOPSIS
    Aegis-Immune 内核驱动构建/签名/安装辅助（阶段三 M2）。
.DESCRIPTION
    本脚本只做三件事：检查工具链 → 调用 WDK 构建 → 给出签名/安装/回滚命令。
    若工具链缺失，会明确提示缺什么，而不是假装构建成功。

    前置条件（缺一不可）：
      1. Visual Studio 2022 + "使用 C++ 的桌面开发" 工作负载
      2. Windows Driver Kit (WDK) 10.0.22621+（含 Wdf 与 Filter 库）
      3. 代码签名证书（EV 证书，或测试环境用 testsigning + 自签名）

.PARAMETER Mode
    Check（默认）/ Build / Sign / Install / Uninstall
.PARAMETER TestSign
    使用测试签名流程（自签名 + bcdedit /set testsigning on，需重启）

.EXAMPLE
    .\build.ps1 -Mode Check
    .\build.ps1 -Mode Build
    .\build.ps1 -Mode Install
#>
[CmdletBinding()]
param(
    [ValidateSet('Check', 'Build', 'Sign', 'Install', 'Uninstall')]
    [string]$Mode = 'Check',
    [switch]$TestSign
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$src = Join-Path $here 'src'
$out = Join-Path $here 'out'
$inf = Join-Path $src 'AegisFilter.inf'
$cFile = Join-Path $src 'AegisFilter.c'

function Test-Toolchain {
    $r = [ordered]@{}
    $r['Visual Studio'] = $null
    foreach ($p in 'C:\Program Files\Microsoft Visual Studio\2022','C:\Program Files (x86)\Microsoft Visual Studio\2022') {
        if (Test-Path $p) { $r['Visual Studio'] = $p }
    }
    $r['Windows Kits 10'] = if (Test-Path 'C:\Program Files (x86)\Windows Kits\10\Include') { 'C:\Program Files (x86)\Windows Kits\10' } else { $null }
    $r['MSBuild'] = (Get-Command msbuild.exe -ErrorAction SilentlyContinue).Source
    $r['Inf2Cat'] = if (Test-Path 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\Inf2Cat.exe') { 'found' } else { $null }
    $r['Signtool'] = if (Test-Path 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe') { 'found' } else { $null }
    $r['Testsigning'] = ((& bcdedit /enum '{current}' 2>&1) | Out-String) -match 'testsigning\s+Yes'
    return $r
}

switch ($Mode) {
    'Check' {
        Write-Host '=== 工具链检查 ===' -ForegroundColor Cyan
        $t = Test-Toolchain
        $missing = @()
        foreach ($k in $t.Keys) {
            $v = $t[$k]
            $ok = [bool]$v
            Write-Host ('  {0,-16}: {1}' -f $k, $(if ($ok) { $v } else { '缺失' })) -ForegroundColor $(if ($ok) { 'Green' } else { 'Red' })
            if (-not $ok -and $k -ne 'Testsigning') { $missing += $k }
        }
        Write-Host ''
        if ($missing.Count -gt 0) {
            Write-Host ('  ✗ 无法构建：缺少 ' + ($missing -join '、')) -ForegroundColor Yellow
            Write-Host '    安装顺序：VS2022（C++ 桌面开发）→ WDK 10（与 VS 版本匹配）→ 重启 VS' -ForegroundColor DarkGray
            Write-Host '    说明：本机当前环境不具备内核驱动编译条件，驱动源码仅作为 M2 工程骨架提交。' -ForegroundColor DarkGray
            exit 2
        }
        Write-Host '  ✓ 工具链齐备，可执行 -Mode Build' -ForegroundColor Green
    }

    'Build' {
        $t = Test-Toolchain
        if (-not $t['MSBuild'] -or -not $t['Windows Kits 10']) {
            Write-Error '工具链不完整，请先运行 -Mode Check 查看缺失项'
            exit 2
        }
        if (-not (Test-Path $out)) { New-Item -ItemType Directory -Path $out -Force | Out-Null }
        Write-Host '=== 编译驱动 ===' -ForegroundColor Cyan
        # WDK 提供 MSBuild 的驱动 props；此处使用最小化调用（真实工程建议用 .vcxproj）
        $msbuild = $t['MSBuild']
        Write-Host '  说明：本骨架未附带 .vcxproj，请在 VS 中用「Kernel Mode Driver (KMDF/Empty)」模板新建项目并加入 src\*.c/h' -ForegroundColor Yellow
        Write-Host '  或使用提供的 CMakeLists.txt（需 WDK 的 CMake 支持）' -ForegroundColor DarkGray
        Write-Host ('  源文件: ' + $cFile)
        Write-Host ('  输出目录: ' + $out)
    }

    'Sign' {
        Write-Host '=== 签名 ===' -ForegroundColor Cyan
        if ($TestSign) {
            Write-Host '  测试签名流程（会开启 testsigning，需重启）：' -ForegroundColor Yellow
            Write-Host '    bcdedit /set testsigning on'
            Write-Host '    makecert -r -pe -ss PrivateCertStore -n "CN=AegisTest" AegisTest.cer'
            Write-Host '    signtool sign /fd sha256 /s PrivateCertStore /n AegisTest /t http://timestamp.digicert.com AegisFilter.sys'
            Write-Host '    pnputil /add-driver AegisFilter.inf /install'
        } else {
            Write-Host '  生产签名（需 EV 证书 + 微软硬件开发者中心提交，Windows 10 1806+ 不接受纯自签名驱动）：' -ForegroundColor Yellow
            Write-Host '    signtool sign /fd sha256 /a /tr http://timestamp.digicert.com /td sha256 AegisFilter.sys'
            Write-Host '    Inf2Cat /driver:. /os:10_X64'
            Write-Host '    然后提交 .cab 到 Microsoft Partner Center 做 attestation signing'
        }
    }

    'Install' {
        if (-not (Test-Path $inf)) { throw "缺少 INF：$inf" }
        Write-Host '=== 安装驱动 ===' -ForegroundColor Cyan
        & pnputil.exe /add-driver $inf /install
        Write-Host '  验证：fltmc filters        （应出现 AegisFilter，Altitude 385100）' -ForegroundColor DarkGray
        Write-Host '  验证：sc query AegisFilter' -ForegroundColor DarkGray
    }

    'Uninstall' {
        Write-Host '=== 卸载驱动 ===' -ForegroundColor Cyan
        & fltmc.exe unload AegisFilter 2>&1 | Out-Null
        & pnputil.exe /delete-driver AegisFilter.inf /uninstall /force 2>&1 | Out-Null
        Write-Host '  已尝试卸载（如失败请重启后再试）' -ForegroundColor DarkGray
    }
}
