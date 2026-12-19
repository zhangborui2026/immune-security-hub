#Requires -Version 5.1
<#
.SYNOPSIS
    Verify that the release installer, desktop executable and engine are
    Authenticode-signed, timestamped and (optionally) from the expected publisher.

.DESCRIPTION
    This is a release gate. It does not sign anything. Exit code 1 means the
    artifacts are not acceptable for a production release.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools\Test-ReleaseSignatures.ps1 `
        -Installer dist\Aegis-Immune-Setup-2.0.4.exe `
        -UnpackedDir dist\desktop\win-unpacked `
        -ExpectedPublisher 'CN=Aegis-Immune' `
        -JsonPath dist\signatures.json
#>
[CmdletBinding()]
param(
    [string]$Installer = '',
    [string]$UnpackedDir = '',
    [string]$ExpectedPublisher = '',
    [string]$JsonPath = '',
    [switch]$SkipTimestampCheck
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

if (-not $Installer) {
    $candidates = @(Get-ChildItem (Join-Path $root 'dist') -Filter 'Aegis-Immune-Setup-*.exe' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending)
    if ($candidates.Count -eq 0) { throw 'No Aegis-Immune-Setup-*.exe found under dist/' }
    $Installer = $candidates[0].FullName
}
if (-not $UnpackedDir) {
    $UnpackedDir = Join-Path $root 'dist\desktop\win-unpacked'
}

$targets = @()
if (Test-Path -LiteralPath $Installer) {
    $targets += Get-Item -LiteralPath $Installer
} else {
    throw ('Installer not found: ' + $Installer)
}

$productExes = @(
    (Join-Path $UnpackedDir 'Aegis-Immune.exe'),
    (Join-Path $UnpackedDir 'resources\engine\AegisEngine.exe')
)
foreach ($candidate in $productExes) {
    if (Test-Path -LiteralPath $candidate) {
        $targets += Get-Item -LiteralPath $candidate
    } else {
        throw ('Required product executable not found: ' + $candidate)
    }
}

$results = @()
foreach ($target in $targets) {
    $sig = Get-AuthenticodeSignature -LiteralPath $target.FullName
    $subject = ''
    if ($sig.SignerCertificate) { $subject = $sig.SignerCertificate.Subject }
    $timestamped = $null -ne $sig.TimeStamperCertificate
    $publisherOk = $true
    if ($ExpectedPublisher) {
        $publisherOk = ($subject -match $ExpectedPublisher)
    }
    $valid = ($sig.Status -eq 'Valid') -and $publisherOk -and ($SkipTimestampCheck -or $timestamped)
    $results += [pscustomobject]@{
        Path          = $target.FullName
        Status        = [string]$sig.Status
        Signer        = $subject
        Timestamped   = $timestamped
        PublisherOk   = $publisherOk
        ValidForRelease = $valid
    }
}

$results | Format-Table -AutoSize | Out-String | Write-Host

$failed = @($results | Where-Object { -not $_.ValidForRelease })
foreach ($item in $failed) {
    Write-Host ('[FAIL] unsigned, untrusted, untimestamped or wrong publisher: ' + $item.Path) -ForegroundColor Red
    if ($item.Status -ne 'Valid') { Write-Host ('       Authenticode status: ' + $item.Status) -ForegroundColor Red }
    if (-not $item.Timestamped) { Write-Host '       Missing RFC3161 timestamp' -ForegroundColor Red }
    if (-not $item.PublisherOk) { Write-Host '       Signer does not match ExpectedPublisher' -ForegroundColor Red }
}

if ($JsonPath) {
    $parent = Split-Path -Parent $JsonPath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $payload = [pscustomobject]@{
        schema = 'aegis-release-signatures/v1'
        generated_at = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
        expected_publisher = $ExpectedPublisher
        timestamp_required = (-not $SkipTimestampCheck)
        all_valid = ($failed.Count -eq 0)
        files = $results
    }
    [System.IO.File]::WriteAllText($JsonPath, ($payload | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ('JSON: ' + $JsonPath)
}

if ($failed.Count -gt 0) {
    Write-Host ('RESULT: FAIL (' + $failed.Count + ' of ' + $results.Count + ' artifacts not release-ready)') -ForegroundColor Red
    exit 1
}
Write-Host ('RESULT: PASS (' + $results.Count + ' artifacts)') -ForegroundColor Green
exit 0
