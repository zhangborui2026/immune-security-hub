#Requires -Version 5.1
<#
.SYNOPSIS
    Build/sign/install AegisSelfProtect.sys (Aegis-Immune self-protection).
.DESCRIPTION
    The driver is source-only until a trusted kernel-mode signature is
    available. The install script verifies Authenticode and refuses an unsigned
    or invalid file; Windows also refuses it at load time.

    Required for build:
      1. Visual Studio 2022 with C++ desktop workload + MSBuild
      2. Windows Driver Kit (WDK) 10 integrated with Visual Studio
    Production signing:
      EV code-signing certificate + Microsoft Partner Center attestation.
      A test signature is for an isolated test VM only.
#>
[CmdletBinding()]
param(
    [ValidateSet('Check', 'Build', 'Sign', 'Install', 'Uninstall')]
    [string]$Mode = 'Check',
    [string]$Configuration = 'Release',
    [switch]$TestSign,
    [ValidateSet('System', 'Demand', 'Auto')]
    [string]$StartType = 'System'
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$project = Join-Path $here 'AegisSelfProtect.vcxproj'
$driver = Join-Path $here ('out\{0}\AegisSelfProtect.sys' -f $Configuration)
$manage = Join-Path $here 'Manage-SelfProtectDriver.ps1'

function Find-MSBuild {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $found = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild `
            -find 'MSBuild\**\Bin\MSBuild.exe' 2>$null | Select-Object -First 1
        if ($found -and (Test-Path -LiteralPath $found)) {
            return $found
        }
    }
    $cmd = Get-Command msbuild.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Find-Signtool {
    $paths = @(Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe' -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending)
    if ($paths.Count -gt 0) { return $paths[0].FullName }
    return $null
}

function Get-WdkInclude {
    Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Include\*\km' -Directory -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
}

function Get-TestSigningState {
    try {
        $out = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
        return ($out -match 'testsigning\s+Yes')
    } catch {
        return $false
    }
}

$msbuild = Find-MSBuild
$signtool = Find-Signtool
$wdkInclude = Get-WdkInclude

$tools = [ordered]@{
    'MSBuild' = $msbuild
    'WDK include' = $wdkInclude
    'Signtool' = $signtool
    'Test signing enabled' = (Get-TestSigningState)
}

switch ($Mode) {
    'Check' {
        Write-Host '=== AegisSelfProtect toolchain ===' -ForegroundColor Cyan
        $missing = @()
        foreach ($key in $tools.Keys) {
            $value = $tools[$key]
            $ok = [bool]$value
            Write-Host ('  {0,-22}: {1}' -f $key, $(if ($ok) { $value } else { 'missing' })) `
                -ForegroundColor $(if ($ok) { 'Green' } else { 'Red' })
            if (-not $ok -and $key -ne 'Test signing enabled') { $missing += $key }
        }
        if ($missing.Count -gt 0) {
            Write-Host ''
            Write-Host ('Cannot build: missing ' + ($missing -join ', ')) -ForegroundColor Yellow
            Write-Host 'Install Visual Studio 2022 (Desktop C++) and the matching WDK.' -ForegroundColor DarkGray
            exit 2
        }
        Write-Host '  Build toolchain is ready.' -ForegroundColor Green
        if (-not $tools['Test signing enabled']) {
            Write-Host '  Production loading still requires a Microsoft-accepted kernel signature.' -ForegroundColor DarkGray
        }
    }

    'Build' {
        if (-not $msbuild -or -not $wdkInclude) {
            Write-Error 'Build toolchain is incomplete; run -Mode Check first.'
            exit 2
        }
        & $msbuild $project /m /p:Configuration=$Configuration /p:Platform=x64
        if ($LASTEXITCODE -ne 0) {
            Write-Error ('MSBuild failed with exit code {0}.' -f $LASTEXITCODE)
            exit $LASTEXITCODE
        }
        if (-not (Test-Path -LiteralPath $driver)) {
            Write-Error ('Build finished but output was not found: {0}' -f $driver)
            exit 1
        }
        Write-Host ('Driver output: {0}' -f $driver) -ForegroundColor Green
    }

    'Sign' {
        if ($TestSign) {
            Write-Host '=== Test-signing outline (isolated VM only) ===' -ForegroundColor Yellow
            Write-Host '  1) Create a self-signed code-signing certificate and trust it in the test VM.'
            Write-Host '  2) bcdedit /set testsigning on ; restart the VM.'
            Write-Host ('  3) signtool sign /fd sha256 /s My /n "<cert subject>" "{0}"' -f $driver)
            Write-Host '  4) Run Manage-SelfProtectDriver.ps1 -Action Install -StartType Demand.'
            Write-Host '  Do not use a test-signed driver on a production machine.' -ForegroundColor Yellow
            exit 0
        }
        Write-Host '=== Production kernel signing ===' -ForegroundColor Yellow
        Write-Host 'A plain Authenticode signature is NOT enough for a new kernel driver.'
        Write-Host 'Required: EV code-signing certificate + Microsoft Partner Center attestation.'
        Write-Host '  1) Sign the driver package/cab with the EV certificate and timestamp.'
        Write-Host '  2) Submit for Microsoft attestation signing (Windows Hardware Dev Center).'
        Write-Host '  3) Only the returned, Microsoft-signed .sys may be installed.'
        Write-Host 'See driver/README.md and docs/RELEASE-SIGNING.md.' -ForegroundColor DarkGray
        exit 0
    }

    'Install' {
        if (-not (Test-Path -LiteralPath $manage)) {
            Write-Error ('Missing management script: {0}' -f $manage)
            exit 1
        }
        & $manage -Action Install -DriverPath $driver -StartType $StartType
        exit $LASTEXITCODE
    }

    'Uninstall' {
        if (-not (Test-Path -LiteralPath $manage)) {
            Write-Error ('Missing management script: {0}' -f $manage)
            exit 1
        }
        & $manage -Action Uninstall
        exit $LASTEXITCODE
    }
}
