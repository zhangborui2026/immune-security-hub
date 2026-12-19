#Requires -Version 5.1
<#
.SYNOPSIS
    Sign one or more release artifacts with an Authenticode code-signing
    certificate and RFC3161 timestamp.

.DESCRIPTION
    Credentials are supplied from the environment, never from this repository:
      AEGIS_SIGN_PFX            path to a .pfx/.p12 certificate with private key
      AEGIS_SIGN_PFX_PASSWORD   password for that file
      AEGIS_SIGN_THUMBPRINT     thumbprint of a certificate in the cert store
                                (preferred for EV hardware tokens)
      AEGIS_SIGN_TIMESTAMP_URL  default: http://timestamp.digicert.com

    The script fails closed when signtool is unavailable or the certificate is
    not a valid, private-key code-signing certificate. It has no built-in
    "test signing" or bypass mode.

.EXAMPLE
    $env:AEGIS_SIGN_PFX = 'C:\secrets\aegis-codesign.pfx'
    $env:AEGIS_SIGN_PFX_PASSWORD = '...'
    powershell -NoProfile -ExecutionPolicy Bypass -File tools\Sign-Artifact.ps1 `
        -Path .s6-build\engine-dist\AegisEngine\AegisEngine.exe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Path,
    [string]$TimestampUrl = '',
    [switch]$SkipVerify
)

$ErrorActionPreference = 'Stop'
if (-not $TimestampUrl) { $TimestampUrl = $env:AEGIS_SIGN_TIMESTAMP_URL }
if (-not $TimestampUrl) { $TimestampUrl = 'http://timestamp.digicert.com' }

$signtool = $null
if ($env:AEGIS_SIGNTOOL_PATH -and (Test-Path -LiteralPath $env:AEGIS_SIGNTOOL_PATH)) {
    $signtool = $env:AEGIS_SIGNTOOL_PATH
}
if (-not $signtool) {
    $localSigntool = Join-Path $PSScriptRoot 'signtool.exe'
    if (Test-Path -LiteralPath $localSigntool) { $signtool = $localSigntool }
}
if (-not $signtool) {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { $signtool = $cmd.Source }
}
if (-not $signtool) {
    $kitRoots = @((Join-Path $env:ProgramFiles 'Windows Kits\10\bin'))
    $x86 = [Environment]::GetFolderPath('ProgramFilesX86')
    if ($x86) { $kitRoots += (Join-Path $x86 'Windows Kits\10\bin') }
    foreach ($kits in $kitRoots) {
        if (-not (Test-Path -LiteralPath $kits)) { continue }
        $candidate = Get-ChildItem $kits -Recurse -Filter signtool.exe -File -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\' } |
            Sort-Object FullName -Descending | Select-Object -First 1
        if ($candidate) { $signtool = $candidate.FullName; break }
    }
}
if (-not $signtool) {
    throw 'signtool.exe not found. Install the Windows SDK / Microsoft.Windows.SDK.BuildTools or set AEGIS_SIGNTOOL_PATH.'
}

$pfx = $env:AEGIS_SIGN_PFX
$pfxPassword = $env:AEGIS_SIGN_PFX_PASSWORD
$thumbprint = $env:AEGIS_SIGN_THUMBPRINT
if (-not $pfx -and -not $thumbprint) {
    throw 'No signing identity. Set AEGIS_SIGN_THUMBPRINT (EV token) or AEGIS_SIGN_PFX/AEGIS_SIGN_PFX_PASSWORD.'
}

if ($thumbprint) {
    $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $thumbprint } | Select-Object -First 1
    if (-not $cert) { throw ('Certificate thumbprint not found in CurrentUser/LocalMachine My store: ' + $thumbprint) }
    $eku = @($cert.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId })
    if ($eku -notcontains '1.3.6.1.5.5.7.3.3') {
        throw 'Certificate is not a code-signing certificate (Code Signing EKU missing).'
    }
    if (-not $cert.HasPrivateKey) { throw 'Certificate has no private key (EV token not connected/unlocked?).' }
} else {
    if (-not (Test-Path -LiteralPath $pfx)) { throw ('PFX file not found: ' + $pfx) }
    if (-not $pfxPassword) { throw 'AEGIS_SIGN_PFX_PASSWORD is required when using AEGIS_SIGN_PFX.' }
}

$targets = @()
foreach ($item in $Path) {
    if (-not (Test-Path -LiteralPath $item)) { throw ('Artifact not found: ' + $item) }
    $targets += Get-Item -LiteralPath $item
}

foreach ($target in $targets) {
    $signArgs = @('sign', '/fd', 'sha256', '/tr', $TimestampUrl, '/td', 'sha256')
    if ($thumbprint) {
        $signArgs += @('/sha1', $thumbprint)
    } else {
        $signArgs += @('/f', $pfx, '/p', $pfxPassword)
    }
    $signArgs += $target.FullName
    & $signtool @signArgs
    if ($LASTEXITCODE -ne 0) { throw ('signtool sign failed for ' + $target.FullName) }
    $sig = Get-AuthenticodeSignature -LiteralPath $target.FullName
    if ($sig.Status -ne 'Valid') {
        throw ('Authenticode validation failed after signing (status=' + $sig.Status + '): ' + $target.FullName)
    }
    if ($null -eq $sig.TimeStamperCertificate) {
        throw ('No RFC3161 timestamp after signing: ' + $target.FullName)
    }
    if (-not $SkipVerify) {
        & $signtool verify /pa /all $target.FullName
        if ($LASTEXITCODE -ne 0) { throw ('signtool verify failed: ' + $target.FullName) }
    }
    Write-Host ('[OK] ' + $target.FullName + ' -> ' + $sig.SignerCertificate.Subject + ' / timestamped') -ForegroundColor Green
}
