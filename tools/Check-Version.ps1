#Requires -Version 5.1
<#
.SYNOPSIS
    版本一致性检查：CHANGELOG / Git tag / SBOM / README 四处版本必须对齐。
.DESCRIPTION
    检查项：
      1. CHANGELOG.md 顶部最新版本 == 最新 annotated tag
      2. sbom.json 的 version 字段包含该版本
      3. README.md 若声明"当前 vX.Y.Z"，必须一致
      4. 若存在 docs/RELEASE-NOTES-vX.Y.Z.md，必须与该版本同名
      5. 若存在发布包 Aegis-Immune-vX.Y.Z-Release.zip，版本必须一致
    任一硬性检查失败 → 退出码 1（可直接用于 CI）。

.PARAMETER RepoRoot
    仓库根目录，默认 C:\Ops
#>
[CmdletBinding()]
param([string]$RepoRoot = 'C:\Ops')

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$git = 'G:\05_Development\Git\cmd\git.exe'
if (-not (Test-Path $git)) { $git = 'git' }

$fail = @()
$warn = @()

Write-Host '=== 版本一致性检查 ===' -ForegroundColor Cyan

# ---------- 1) CHANGELOG 最新版本 ----------
$changelog = Join-Path $RepoRoot 'CHANGELOG.md'
if (-not (Test-Path $changelog)) { throw "缺少 CHANGELOG.md" }
$cl = Get-Content $changelog -Raw -Encoding UTF8
$m = [regex]::Match($cl, '##\s*\[?v(\d+\.\d+\.\d+)\]?')
if (-not $m.Success) { throw 'CHANGELOG 中未找到版本条目（格式：## [vX.Y.Z]）' }
$clVer = $m.Groups[1].Value
Write-Host ('  CHANGELOG 最新版本 : v' + $clVer) -ForegroundColor Gray

# ---------- 2) Git tag ----------
$tags = @(& $git -C $RepoRoot tag --sort=-v:refname 2>$null)
$latestTag = $tags | Where-Object { $_ -match '^v\d+\.\d+\.\d+$' } | Select-Object -First 1
if ($latestTag) {
    $tagVer = $latestTag.TrimStart('v')
    Write-Host ('  Git 最新 tag       : ' + $latestTag) -ForegroundColor Gray
    if ($tagVer -ne $clVer) { $fail += "CHANGELOG(v$clVer) 与最新 tag($latestTag) 不一致" }
} else {
    $warn += '未找到 vX.Y.Z 形式的 tag（首版本可忽略）'
}

# ---------- 3) SBOM ----------
$sbomPath = Join-Path $RepoRoot 'sbom.json'
if (Test-Path $sbomPath) {
    $sbom = Get-Content $sbomPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Write-Host ('  SBOM version       : ' + $sbom.version) -ForegroundColor Gray
    if ($sbom.version -notlike ('*' + $clVer + '*')) { $fail += "SBOM version($($sbom.version)) 未包含 v$clVer" }
} else {
    $warn += 'sbom.json 不存在（可用 tools/New-Sbom.ps1 -Mode New 生成）'
}

# ---------- 4) README 声明 ----------
$readme = Join-Path $RepoRoot 'README.md'
if (Test-Path $readme) {
    $rd = Get-Content $readme -Raw -Encoding UTF8
    $r = [regex]::Match($rd, '当前\s*v(\d+\.\d+\.\d+)')
    if ($r.Success) {
        Write-Host ('  README 声明版本     : v' + $r.Groups[1].Value) -ForegroundColor Gray
        if ($r.Groups[1].Value -ne $clVer) { $fail += "README(v$($r.Groups[1].Value)) 与 CHANGELOG(v$clVer) 不一致" }
    } else {
        $warn += 'README 未声明"当前 vX.Y.Z"（建议补上）'
    }
}

# ---------- 5) 发布说明与发布包 ----------
$notes = Join-Path $RepoRoot ("docs/RELEASE-NOTES-v{0}.md" -f $clVer)
if (Test-Path $notes) { Write-Host ('  发布说明           : docs/RELEASE-NOTES-v' + $clVer + '.md ✅') -ForegroundColor Gray }
else { $warn += "缺少 docs/RELEASE-NOTES-v$clVer.md" }

$zip = Join-Path $RepoRoot ("Aegis-Immune-v{0}-Release.zip" -f $clVer)
if (Test-Path $zip) { Write-Host ('  发布包             : Aegis-Immune-v' + $clVer + '-Release.zip ✅') -ForegroundColor Gray }
else { $warn += "未找到 Aegis-Immune-v$clVer-Release.zip（发布前需打包）" }

# ---------- 输出 ----------
Write-Host ''
if ($warn.Count) {
    Write-Host '警告：' -ForegroundColor Yellow
    $warn | ForEach-Object { Write-Host ('  ⚠ ' + $_) -ForegroundColor Yellow }
}
if ($fail.Count) {
    Write-Host '失败：' -ForegroundColor Red
    $fail | ForEach-Object { Write-Host ('  ✗ ' + $_) -ForegroundColor Red }
    Write-Host ''
    Write-Host ('版本不一致：v' + $clVer + ' 未在全部位置对齐') -ForegroundColor Red
    exit 1
}

Write-Host ('✓ 版本一致：v' + $clVer) -ForegroundColor Green
exit 0
