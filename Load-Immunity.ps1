<#
.SYNOPSIS
    免疫耐受公共读取模块（Load-Immunity）。
.DESCRIPTION
    读取 immune-tolerance.json，提供：
      Get-ImmunityTolerance    —— 加载并扁平化白名单
      Test-ImmuneTolerance     —— 判断某进程是否属于"自己人"（白名单）
      Test-ForbiddenTarget     —— 判断某进程是否为"绝对禁区"（永不可杀）
    各脚本只需 dot-source 本文件，不再各自硬编码白名单。
.EXAMPLE
    . C:\Ops\computer\Load-Immunity.ps1
    $tol = Get-ImmunityTolerance
    if (Test-ImmuneTolerance -ProcessName 'explorer' -Tolerance $tol) { '自己人' }
#>

$script:ImmuneTolerancePath = Join-Path $PSScriptRoot 'immune-tolerance.json'

function Get-ImmunityTolerance {
    param([string]$Path = $script:ImmuneTolerancePath)
    $empty = [ordered]@{ Version = 0; HardPaths = @(); PathPrefixes = @(); CmdlinePatterns = @(); ProcessNames = @(); ForbiddenTargets = @(); Source = 'default(empty)' }
    if (-not (Test-Path -LiteralPath $Path)) { return [pscustomobject]$empty }
    try { $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return [pscustomobject]$empty }

    $hard = @(); $prefix = @(); $cmd = @(); $names = @()
    if ($json.categories) {
        foreach ($cat in $json.categories.PSObject.Properties) {
            $c = $cat.Value
            if ($c.hardPaths)       { $hard   += @($c.hardPaths) }
            if ($c.pathPrefixes)    { $prefix += @($c.pathPrefixes) }
            if ($c.cmdlinePatterns) { $cmd    += @($c.cmdlinePatterns) }
            if ($c.processNames)    { $names  += @($c.processNames) }
        }
    }
    $empty.Version = $json.version
    $empty.HardPaths = @($hard | Sort-Object -Unique)
    $empty.PathPrefixes = @($prefix | Sort-Object -Unique)
    $empty.CmdlinePatterns = @($cmd | Sort-Object -Unique)
    $empty.ProcessNames = @($names | Sort-Object -Unique)
    if ($json.forbiddenTargets) { $empty.ForbiddenTargets = @($json.forbiddenTargets) }
    $empty.Source = $Path
    return [pscustomobject]$empty
}

function Test-ImmuneTolerance {
    param([string]$ProcessName, [string]$Path, [string]$CommandLine, $Tolerance)
    if (-not $Tolerance) { $Tolerance = Get-ImmunityTolerance }
    $name = if ($ProcessName) { $ProcessName.ToLowerInvariant() } else { '' }
    if ($name) {
        foreach ($n in $Tolerance.ProcessNames) { if ($n -and ($n.ToLowerInvariant() -eq $name)) { return $true } }
    }
    if ($Path) {
        foreach ($h in $Tolerance.HardPaths) { if ($h -and ($Path -ieq $h)) { return $true } }
        foreach ($pre in $Tolerance.PathPrefixes) { if ($pre -and $Path.StartsWith($pre, [System.StringComparison]::OrdinalIgnoreCase)) { return $true } }
    }
    if ($CommandLine) {
        foreach ($pat in $Tolerance.CmdlinePatterns) { if ($pat -and ($CommandLine -like $pat)) { return $true } }
    }
    return $false
}

function Test-ForbiddenTarget {
    param([string]$ProcessName, [string]$Path, $Tolerance)
    if (-not $Tolerance) { $Tolerance = Get-ImmunityTolerance }
    $name = if ($ProcessName) { $ProcessName.ToLowerInvariant() } else { '' }
    foreach ($f in $Tolerance.ForbiddenTargets) { if ($f -and ($f.ToLowerInvariant() -eq $name)) { return $true } }
    if ($Path -and ($Path -match '\\System32\\(lsass|csrss|winlogon|wininit|services)\.exe$')) { return $true }
    return $false
}