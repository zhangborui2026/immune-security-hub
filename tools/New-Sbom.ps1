#Requires -Version 5.1
<#
.SYNOPSIS
    生成 / 校验 Aegis-Immune 物料清单（SBOM）与完整性清单。
.DESCRIPTION
    零第三方依赖的供应链完整性方案：
      · New：对仓库受控文件计算 SHA-256，生成 sbom.json（大小/版本/提交/依赖）
      · Verify：对比当前文件与清单，任何篡改/缺失即非零退出

    生成物排除策略（重要）：
      · sbom.json 自身 —— 写入后哈希会变，纳入清单会导致永久校验失败
      · docs/ci/*     —— 本地 CI 报告每次运行都不同，属生成物

.PARAMETER Mode
    New（默认）/ Verify
.PARAMETER OutFile
    清单路径，默认 <repo>/sbom.json
.EXAMPLE
    .\New-Sbom.ps1 -Mode New
    .\New-Sbom.ps1 -Mode Verify
#>
[CmdletBinding()]
param(
    [ValidateSet('New', 'Verify')][string]$Mode = 'New',
    [string]$OutFile,
    [string]$RepoRoot
)

$ErrorActionPreference = 'Stop'

# --- 环境修复：经 sh/钩子启动时 PSModulePath 被污染（混入 pwsh7 模块），重建为 5.1 标准路径 ---
$sysModules  = Join-Path $env:WINDIR 'system32\WindowsPowerShell\v1.0\Modules'
$progModules = Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules'
$cleanRest = ($env:PSModulePath -split ';' | Where-Object { $_ -and ($_ -notlike '*pwsh\Modules*') -and ($_ -notlike '*sandbox_runtime*') -and ($_ -ne $sysModules) -and ($_ -ne $progModules) })
$env:PSModulePath = (@($sysModules, $progModules) + $cleanRest) -join ';'
# git 输出为 UTF-8；PowerShell 5.1 默认按控制台代码页解码，必须显式指定，否则中文路径会乱码
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }
if (-not $OutFile) { $OutFile = Join-Path $RepoRoot 'sbom.json' }

$git = 'C:\Tools\Git\cmd\git.exe'
if (-not (Test-Path $git)) { $git = 'git' }

# 生成物排除规则（生成与校验两侧共用）
$script:ExcludePrefixes = @('docs/ci/')
$script:ExcludeFiles = @('sbom.json')

function Test-Excluded([string]$relPath) {
    $norm = $relPath -replace '\\', '/'
    if ($script:ExcludeFiles -contains $norm) { return $true }
    foreach ($p in $script:ExcludePrefixes) { if ($norm.StartsWith($p)) { return $true } }
    return $false
}

function Get-TrackedFiles([string]$root) {
    # 显式以 UTF-8 读取子进程 stdout，避免 PowerShell 5.1 按 GBK 解码导致中文路径乱码
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $git
    $psi.Arguments = '-C "{0}" -c core.quotepath=false ls-files -z' -f $root
    $psi.RedirectStandardOutput = $true
    $psi.UseShellExecute = $false
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    if (-not $out) { throw "git ls-files 无输出，请确认 $root 是 Git 仓库" }
    return @($out -split "`0" | Where-Object { $_ -ne '' })
}

function Get-FileSha([string]$path) {
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $isBinary = $false
    foreach ($b in $bytes) { if ($b -eq 0) { $isBinary = $true; break } }
    if (-not $isBinary) {
        $text = [System.Text.Encoding]::UTF8.GetString($bytes)
        $norm = $text -replace "`r`n", "`n"
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($norm)
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash($bytes)
    return ($hash | ForEach-Object { $_.ToString('X2') }) -join ''
}

function Get-ProjectVersion([string]$root) {
    # 版本以 CHANGELOG 最新条目为准（与 git tag 解耦）
    $cl = Join-Path $root 'CHANGELOG.md'
    if (Test-Path $cl) {
        $text = Get-Content $cl -Raw -Encoding UTF8
        $m = [regex]::Match($text, '##\s*\[?(v\d+\.\d+\.\d+)\]?')
        if ($m.Success) { return $m.Groups[1].Value }
    }
    return 'unknown'
}

switch ($Mode) {
    'New' {
        Write-Host '=== 生成 SBOM ===' -ForegroundColor Cyan
        $files = Get-TrackedFiles $RepoRoot
        $commit = ((& $git -C $RepoRoot rev-parse HEAD 2>$null) | Out-String).Trim()
        $version = Get-ProjectVersion $RepoRoot

        $entries = New-Object System.Collections.Generic.List[object]
        $skipped = 0
        $missing = 0
        foreach ($rel in $files) {
            if (Test-Excluded $rel) { $skipped++; continue }
            $full = Join-Path $RepoRoot $rel
            if (-not (Test-Path -LiteralPath $full)) { $missing++; continue }
            $fi = Get-Item -LiteralPath $full
            $entries.Add([pscustomobject]@{
                    path   = ($rel -replace '\\', '/')
                    size   = $fi.Length
                    sha256 = (Get-FileSha $full)
                })
        }

        $sbom = [pscustomobject]@{
            schema       = 'aegis-sbom/v1'
            project      = 'Aegis-Immune'
            version      = $version
            commit       = $commit
            generated_at = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')
            algorithm    = 'SHA256'
            file_count   = $entries.Count
            excluded     = @('sbom.json 自身', 'docs/ci/* 本地 CI 报告（生成物）')
            dependencies = @(
                [pscustomobject]@{ name = 'PowerShell'; version = $PSVersionTable.PSVersion.ToString(); license = 'MIT'; scope = 'runtime' },
                [pscustomobject]@{ name = 'Sysinternals Sysmon'; version = '15.22'; license = 'Proprietary (freeware)'; scope = 'runtime' },
                [pscustomobject]@{ name = 'Pester'; version = '3.4.0'; license = 'Apache-2.0'; scope = 'test' }
            )
            note         = '零第三方 .NET/Python 运行时依赖；控制台使用 Python 标准库；检测器为 PowerShell 5.1 + .NET'
            files        = $entries.ToArray()
        }

        [System.IO.File]::WriteAllText($OutFile, ($sbom | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
        Write-Host ('  文件数   : ' + $entries.Count + $(if ($skipped) { "（排除生成物 $skipped 个）" } else { '' }) + $(if ($missing) { "（缺失 $missing 个）" } else { '' }))
        Write-Host ('  版本     : ' + $version)
        Write-Host ('  提交     : ' + $commit.Substring(0, [Math]::Min(8, $commit.Length)))
        Write-Host ('  清单     : ' + $OutFile + '  ' + [math]::Round((Get-Item $OutFile).Length / 1KB, 1) + ' KB') -ForegroundColor Green
    }

    'Verify' {
        Write-Host '=== 校验 SBOM ===' -ForegroundColor Cyan
        if (-not (Test-Path $OutFile)) { throw "清单不存在：$OutFile（先运行 -Mode New）" }
        $sbom = Get-Content $OutFile -Raw -Encoding UTF8 | ConvertFrom-Json

        $bad = New-Object System.Collections.Generic.List[string]
        $missing = New-Object System.Collections.Generic.List[string]
        $ok = 0
        foreach ($e in $sbom.files) {
            if (Test-Excluded $e.path) { continue }
            $full = Join-Path $RepoRoot ($e.path -replace '/', '\')
            if (-not (Test-Path -LiteralPath $full)) { $missing.Add($e.path); continue }
            if ((Get-FileSha $full) -ne $e.sha256) { $bad.Add($e.path) } else { $ok++ }
        }

        $current = Get-TrackedFiles $RepoRoot
        $known = @($sbom.files | ForEach-Object { $_.path -replace '\\', '/' })
        $added = New-Object System.Collections.Generic.List[string]
        foreach ($f in $current) {
            $p = $f -replace '\\', '/'
            if (Test-Excluded $p) { continue }
            if ($known -notcontains $p) { $added.Add($p) }
        }

        Write-Host ('  一致      : ' + $ok)
        Write-Host ('  被篡改    : ' + $bad.Count) -ForegroundColor $(if ($bad.Count) { 'Red' } else { 'DarkGray' })
        Write-Host ('  缺失      : ' + $missing.Count) -ForegroundColor $(if ($missing.Count) { 'Red' } else { 'DarkGray' })
        Write-Host ('  清单外新增 : ' + $added.Count) -ForegroundColor $(if ($added.Count) { 'Yellow' } else { 'DarkGray' })
        foreach ($b in $bad) { Write-Host ('    [篡改] ' + $b) -ForegroundColor Red }
        foreach ($m in $missing) { Write-Host ('    [缺失] ' + $m) -ForegroundColor Red }
        foreach ($a in $added) { Write-Host ('    [新增] ' + $a) -ForegroundColor Yellow }

        if ($bad.Count -or $missing.Count) { exit 1 }
        Write-Host '  ✓ 完整性校验通过' -ForegroundColor Green
    }
}
