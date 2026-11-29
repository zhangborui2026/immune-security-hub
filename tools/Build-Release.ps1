#Requires -Version 5.1
<#
.SYNOPSIS
    构建 Aegis-Immune 发布包（源码 + 文档 + 安装器，一键可装）。
.DESCRIPTION
    步骤：
      1) 从 CHANGELOG 读取版本号
      2) 用 git archive 导出该提交的源码树（不含 .git）
      3) 追加：使用指南 PDF（比赛材料不入包：项目介绍/设计蓝图/PRR/PPT）
      4) 追加：发行说明、SHA256SUMS、MANIFEST
      5) 打 zip，输出大小与 SHA256
    不修改仓库内容，只写 _releases/。

.PARAMETER Version
    覆盖版本号（默认取 CHANGELOG 最新）。
.PARAMETER SkipCi
    跳过构建前的本地 CI（不建议）。
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\Build-Release.ps1
#>
[CmdletBinding()]
param(
    [string]$Version = '',
    [switch]$SkipCi,
    [switch]$IncludeContestDocs
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$root = Split-Path -Parent $PSScriptRoot
$materials = Join-Path $root 'dist\materials'
$git = 'C:\Tools\Git\cmd\git.exe'
if (-not (Test-Path $git)) { $git = 'git' }

# ---------- 版本 ----------
if (-not $Version) {
    $cl = Get-Content (Join-Path $root 'CHANGELOG.md') -Raw -Encoding UTF8
    $m = [regex]::Match($cl, '##\s*\[?v(\d+\.\d+\.\d+)\]?')
    if (-not $m.Success) { throw 'CHANGELOG 中未找到版本号' }
    $Version = 'v' + $m.Groups[1].Value
}
Write-Host ('=== 构建发布包 ' + $Version + ' ===') -ForegroundColor Cyan

# ---------- 可选 CI ----------
if (-not $SkipCi) {
    Write-Host '  [1/5] 运行本地 CI …' -ForegroundColor Gray
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\Run-Local-CI.ps1') -Quiet
    if ($LASTEXITCODE -ne 0) { throw '本地 CI 未通过，终止打包' }
    Write-Host '        CI 通过' -ForegroundColor Green
} else {
    Write-Host '  [1/5] 跳过 CI（-SkipCi）' -ForegroundColor Yellow
}

# ---------- 暂存 ----------
$outDir = Join-Path $root '_releases'
$stage = Join-Path $outDir ('staging-' + $Version)
$zip = Join-Path $root ('Aegis-Immune-' + $Version + '-Release.zip')
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null
if (Test-Path $zip) { Remove-Item $zip -Force }

# ---------- 源码树 ----------
Write-Host '  [2/5] 导出源码树（git archive）…' -ForegroundColor Gray
$srcZip = Join-Path $outDir '_src.zip'
if (Test-Path $srcZip) { Remove-Item $srcZip -Force }
& $git -C $root archive --format=zip --output=$srcZip HEAD
if (-not (Test-Path $srcZip)) { throw 'git archive 失败' }
Expand-Archive -LiteralPath $srcZip -DestinationPath $stage -Force
Remove-Item $srcZip -Force
Write-Host ('        源码文件数：' + (@(Get-ChildItem $stage -Recurse -File)).Count) -ForegroundColor Gray

# ---------- 排除：竞赛/评审材料（git archive 会把已入库的它们带进来）----------
$excludeFromPackage = @(
    'Aegis-Immune-项目介绍.pdf', 'Aegis-Immune-项目介绍.pptx',
    'Aegis-Immune-作品介绍.pdf', 'Aegis-Immune-作品介绍.html', 'Aegis-Immune-作品介绍.md',
    'docs/materials/Aegis-Immune-项目介绍.html',
    'Aegis-Immune-答辩演示.pptx',
    '免疫型安全防御体系设计蓝图.pdf', '免疫型安全防御体系设计蓝图.docx',
    'Production-Readiness-Review.pdf',
    'Aegis-Immune-使用指南.pdf'
)
$removed = 0
foreach ($rel in $excludeFromPackage) {
    $p = Join-Path $stage $rel
    if (Test-Path $p) { Remove-Item $p -Force; $removed++; Write-Host ('        - 排除 ' + $rel) -ForegroundColor DarkGray }
}
Write-Host ('        已排除竞赛/评审材料 ' + $removed + ' 个') -ForegroundColor Gray

# ---------- 追加文档 ----------
Write-Host '  [3/5] 追加文档与安装器 …' -ForegroundColor Gray
# 面向使用者的文档（默认只放使用指南）
$docs = @(
    @{ Source = (Join-Path $materials 'Aegis-Immune-使用指南.pdf'); Target = 'Aegis-Immune-使用指南.pdf' }
)
# 竞赛/评审材料：不面向最终用户，默认不打进发布包（需要时加 -IncludeContestDocs）
if ($IncludeContestDocs) {
    $docs += @(
        @{ Source = (Join-Path $materials 'Aegis-Immune-项目介绍.pdf');       Target = 'Aegis-Immune-项目介绍.pdf' },
        @{ Source = (Join-Path $materials '免疫型安全防御体系设计蓝图.pdf');  Target = '免疫型安全防御体系设计蓝图.pdf' },
        @{ Source = (Join-Path $materials 'Production-Readiness-Review.pdf'); Target = 'Production-Readiness-Review.pdf' },
        @{ Source = (Join-Path $materials 'Aegis-Immune-项目介绍.pptx');      Target = 'Aegis-Immune-项目介绍.pptx' },
        @{ Source = (Join-Path $root 'docs\赛道拆解-20个入围项目.md');   Target = 'docs\赛道拆解-20个入围项目.md' }
    )
}
$added = 0
foreach ($d in $docs) {
    if (Test-Path $d.Source) {
        Copy-Item $d.Source (Join-Path $stage $d.Target) -Force
        $added++
        Write-Host ('        + ' + $d.Target) -ForegroundColor DarkGray
    } else {
        Write-Host ('        ! 缺少 ' + $d.Target + '（跳过）') -ForegroundColor Yellow
    }
}

# ---------- 清单与校验 ----------
# v2.0.1：发布包必须包含 Electron 安装包，不能只放源码
$installer = Join-Path $root ('dist\Aegis-Immune-Setup-' + $Version.TrimStart('v') + '.exe')
if (Test-Path -LiteralPath $installer) {
    Copy-Item -LiteralPath $installer -Destination (Join-Path $stage ([IO.Path]::GetFileName($installer))) -Force
    Write-Host ('        + ' + [IO.Path]::GetFileName($installer)) -ForegroundColor DarkGray
} else {
    Write-Host ('        ! 缺少安装包 ' + $installer + '（发布包将只有源码）') -ForegroundColor Yellow
}
Write-Host '  [4/5] 生成 MANIFEST 与 SHA256SUMS …' -ForegroundColor Gray
$files = @(Get-ChildItem $stage -Recurse -File | Sort-Object FullName)
$manifest = @()
$manifest += ('Aegis-Immune ' + $Version + ' Release Package')
$manifest += ('Built: ' + (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK'))
$manifest += ('Files: ' + $files.Count)
$manifest += ('Host: ' + $env:COMPUTERNAME + ' / ' + [Environment]::OSVersion.VersionString)
$manifest += ''
$manifest += 'Contents:'
$manifest += '  - Windows 安装包 Aegis-Immune-Setup-' + $Version.TrimStart('v') + '.exe（Electron + Python 引擎）'
$manifest += '  - 源码树（含 Install-Aegis.ps1 / install.cmd 一键安装器）'
$manifest += '  - AGENTS.md（给 AI 智能体的安装与操作说明书）'
$manifest += '  - 使用指南 PDF（面向使用者）'
$manifest += '  - 竞赛/评审材料默认不入包（构建时加 -IncludeContestDocs 才会包含）'
$manifest += '  - 发行说明（docs/RELEASE-NOTES-' + $Version + '.md）'
$manifest += ''
$manifest += 'Quick start:'
$manifest += '  1. 运行 Aegis-Immune-Setup-' + $Version.TrimStart('v') + '.exe（管理员）'
$manifest += '  2. 打开 Aegis-Immune 桌面端；服务 AegisEngine/AegisConsole 自动启动'
$manifest += '  3. 源码方式：解压到 C:\Ops，右键 install.cmd → 以管理员身份运行'
$manifest += ''
$manifest += 'Files (relative path, size):'
foreach ($f in $files) {
    $rel = $f.FullName.Substring($stage.Length + 1).Replace('\', '/')
    $manifest += ('  ' + $rel + '  ' + $f.Length)
}
[System.IO.File]::WriteAllText((Join-Path $stage 'MANIFEST.txt'), ($manifest -join "`r`n"), (New-Object System.Text.UTF8Encoding($true)))

$sums = @()
foreach ($f in $files) {
    if ($f.Name -eq 'SHA256SUMS.txt') { continue }
    $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    $rel = $f.FullName.Substring($stage.Length + 1).Replace('\', '/')
    $sums += ($h + '  ' + $rel)
}
[System.IO.File]::WriteAllText((Join-Path $stage 'SHA256SUMS.txt'), ($sums -join "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Host ('        清单 ' + $files.Count + ' 个文件') -ForegroundColor Gray

# ---------- 打包 ----------
Write-Host '  [5/5] 打包 …' -ForegroundColor Gray
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -CompressionLevel Optimal -Force

  # 跨平台修正：Compress-Archive 写入反斜杠条目，macOS/Linux 解压会得到错误文件名；重写为 POSIX 路径。
  Add-Type -AssemblyName System.IO.Compression
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $tmpZip = $zip + '.posix.tmp'
  Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue
  $srcZip = [System.IO.Compression.ZipFile]::OpenRead($zip)
  $dstZip = [System.IO.Compression.ZipFile]::Open($tmpZip, [System.IO.Compression.ZipArchiveMode]::Create)
  foreach ($entry in $srcZip.Entries) {
      $name = $entry.FullName.Replace('\', '/')
      if ($name -eq '/') { continue }
      $ne = $dstZip.CreateEntry($name, [System.IO.Compression.CompressionLevel]::Optimal)
      $ne.LastWriteTime = $entry.LastWriteTime
      if ($entry.Length -gt 0) {
          $inS = $entry.Open(); $outS = $ne.Open()
          $inS.CopyTo($outS)
          $outS.Close(); $inS.Close()
      }
  }
  $dstZip.Dispose(); $srcZip.Dispose()
  Copy-Item -LiteralPath $tmpZip -Destination $zip -Force
  Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue
$sizeMB = [math]::Round((Get-Item $zip).Length / 1MB, 2)
$zipHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
Remove-Item $stage -Recurse -Force

Write-Host ''
Write-Host ('  ✅ 发布包：' + $zip) -ForegroundColor Green
Write-Host ('     大小  ：' + $sizeMB + ' MB') -ForegroundColor Gray
Write-Host ('     SHA256：' + $zipHash) -ForegroundColor Gray
Write-Host ''
Write-Host '  上传到 Gitee Release 时，标题用 docs/RELEASE-NOTES-<版本>.md 的标题。' -ForegroundColor Gray
