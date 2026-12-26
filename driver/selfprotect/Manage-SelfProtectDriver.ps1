#Requires -Version 5.1
<#
.SYNOPSIS
    Install, remove, or inspect the AegisSelfProtect kernel driver.
.DESCRIPTION
    Windows will not load an unsigned production kernel driver. This script
    therefore refuses any .sys whose Authenticode status is not Valid before it
    creates a service. Windows also enforces the kernel signature independently.

    This driver only strips PROCESS_TERMINATE from user-mode handles opened on
    Aegis images. It is not a boot-chain or kernel-level anti-tamper product.
#>
[CmdletBinding()]
param(
    [ValidateSet('Install', 'Uninstall', 'Status')]
    [string]$Action = 'Status',
    [string]$DriverPath = '',
    [ValidateSet('System', 'Demand', 'Auto')]
    [string]$StartType = 'System',
    [int]$TimeoutSeconds = 20
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'AegisSelfProtect'
$DisplayName = 'Aegis-Immune Self Protection'

if (-not $DriverPath) {
    $scriptDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
    $DriverPath = Join-Path $scriptDirectory 'out\Release\AegisSelfProtect.sys'
}

function Test-IsAdministrator {
    $principal = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-DriverService {
    Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name='$ServiceName'" `
        -ErrorAction SilentlyContinue | Select-Object -First 1
}

function Wait-DriverState {
    param(
        [Parameter(Mandatory = $true)][string]$Expected,
        [int]$Seconds = $TimeoutSeconds
    )
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        $service = Get-DriverService
        if ($null -eq $service) {
            if ($Expected -eq 'Missing') { return $true }
        } elseif ($service.State -eq $Expected) {
            return $true
        }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    return $false
}

function Get-SignatureStatus {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return [pscustomobject]@{ Status = 'Missing'; Subject = '' }
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    $subject = ''
    if ($null -ne $signature.SignerCertificate) {
        $subject = $signature.SignerCertificate.Subject
    }
    return [pscustomobject]@{
        Status = $signature.Status.ToString()
        Subject = $subject
    }
}

function Invoke-Sc {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    & sc.exe @Arguments | Out-Null
    return $LASTEXITCODE
}

function Stop-DriverService {
    if ($null -eq (Get-DriverService)) { return }
    $state = (Get-DriverService).State
    if ($state -eq 'Stopped') { return }
    $null = Invoke-Sc @('stop', $ServiceName)
    if (-not (Wait-DriverState -Expected 'Stopped')) {
        throw "Driver service '$ServiceName' did not stop within $TimeoutSeconds seconds."
    }
}

function Remove-DriverService {
    if ($null -ne (Get-DriverService)) {
        Stop-DriverService
        $null = Invoke-Sc @('delete', $ServiceName)
    }
    if (-not (Wait-DriverState -Expected 'Missing')) {
        throw "Driver service '$ServiceName' could not be removed."
    }
}

switch ($Action) {
    'Status' {
        $service = Get-DriverService
        $sig = Get-SignatureStatus -Path $DriverPath
        Write-Host "Service:   $ServiceName"
        Write-Host ('State:     {0}' -f $(if ($service) { $service.State } else { 'Not installed' }))
        Write-Host ('StartMode: {0}' -f $(if ($service) { $service.StartMode } else { '-' }))
        Write-Host "Driver:    $DriverPath"
        $signatureLine = ('Signature: {0} {1}' -f $sig.Status, $sig.Subject).Trim()
        Write-Host $signatureLine
        if ($service -and $service.PathName) {
            Write-Host ('BinPath:   {0}' -f $service.PathName)
        }
        exit 0
    }

    'Uninstall' {
        if (-not (Test-IsAdministrator)) {
            throw 'Administrator rights are required to remove a kernel driver.'
        }
        Remove-DriverService
        Write-Host "Removed service '$ServiceName'. The .sys file was left on disk."
        exit 0
    }

    'Install' {
        if (-not (Test-IsAdministrator)) {
            throw 'Administrator rights are required to install a kernel driver.'
        }
        if (-not (Test-Path -LiteralPath $DriverPath -PathType Leaf)) {
            throw "Driver file not found: $DriverPath"
        }

        $sig = Get-SignatureStatus -Path $DriverPath
        if ($sig.Status -ne 'Valid') {
            throw ('Refusing to install: Authenticode status is "{0}". Sign the driver with a trusted kernel-mode signature first.' -f $sig.Status)
        }

        if ($StartType -eq 'System') {
            Write-Warning 'This driver will load at system startup. Test in a disposable VM first.'
        }

        # Replace an existing registration only after the new file passed the
        # signature check. If starting the new driver fails, delete the service
        # so the machine is left in a clean (unprotected) state.
        Remove-DriverService

        $created = $false
        try {
            $startValue = $StartType.ToLowerInvariant()
            $code = Invoke-Sc @(
                'create', $ServiceName, 'type=', 'kernel', 'start=', $startValue,
                'binPath=', ('"{0}"' -f $DriverPath),
                'DisplayName=', ('"{0}"' -f $DisplayName)
            )
            if ($code -ne 0) {
                throw "sc.exe create failed with exit code $code."
            }
            $created = $true

            $code = Invoke-Sc @('start', $ServiceName)
            if ($code -ne 0) {
                throw "sc.exe start failed with exit code $code."
            }
            if (-not (Wait-DriverState -Expected 'Running')) {
                throw "Driver service '$ServiceName' did not reach Running."
            }

            Write-Host "Installed '$ServiceName' ($StartType start)."
            Write-Host "Signature: $($sig.Subject)"
            Write-Host 'Verify with: sc.exe query AegisSelfProtect'
        } catch {
            $failure = $_
            if ($created) {
                try {
                    $null = Invoke-Sc @('stop', $ServiceName)
                    $null = Invoke-Sc @('delete', $ServiceName)
                } catch {
                    Write-Warning ('Rollback encountered an error: {0}' -f $_.Exception.Message)
                }
            }
            throw $failure
        }
        exit 0
    }
}
