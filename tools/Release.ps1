#Requires -Version 5.1
<#
.SYNOPSIS
    一键发布：版本对齐 → 提交 → 打 tag → CI → 打包 → 生成 Release 正文与 SHA。
.DESCRIPTION
    把 v1.4.6 发布时手工踩过的坑固化下来：
      1) 版本对齐：CHANGELOG `## [Unreleased]` → `## [vX.Y.Z] - 日期`；README `当前 vX.Y.Z`；SBOM 重生成
      2) 提交（提交信息固定格式）
      3) 打 annotated tag（**已存在的 tag 拒绝，绝不移动**）
      4) 本地 CI 6/6（可 -SkipCi 跳过）
      5) 调用 tools\Build-Release.ps1 打包（含 POSIX 路径修正）
      6) 生成 _releases\RELEASE-BODY-vX.Y.Z.md（Gitee Release 正文：标题 + 摘要 + 附件 + SHA256）
    -Push 时自动推送 main 与 tag；默认只做本地，人工确认后再推。

    安全默认：工作区不干净则拒绝；tag 已存在则拒绝；版本必须大于当前最新 tag；
    必须先有 docs/RELEASE-NOTES-vX.Y.Z.md（发布说明是发布的前提）。
.PARAMETER Version
    目标版本，如 v1.4.7（可省略 v）。
.PARAMETER SkipCi
    跳过本地 CI（已单独跑过时用）。
.PARAMETER Push
    完成后推送 main 和 tag 到 origin。
.PARAMETER DryRun
    只打印将做什么，不修改任何文件、不提交、不打 tag。
.PARAMETER Date
    发布日期（默认今天），写入 CHANGELOG 标题。
.EXAMPLE
    powershell -File tools\Release.ps1 -Version v1.4.7 -DryRun
    powershell -File tools\Release.ps1 -Version v1.4.7
    powershell -File tools\Release.ps1 -Version v1.4.7 -Push
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,
    [switch]$SkipCi,
    [switch]$Push,
    [switch]$DryRun,
    [string]$Date = (Get-Date -Format 'yyyy-MM-dd')
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$root = Split-Path -Parent $PSScriptRoot
$git = 'git'
if (Test-Path 'G:\05_Development\Git\cmd\git.exe') { $git = 'G:\05_Development\Git\cmd\git.exe' }

function Info([string]$m) { Write-Host ('  ' + $m) -ForegroundColor Gray }
function Step([string]$m) { Write-Host ''; Write-Host ('▶ ' + $m) -ForegroundColor Cyan }
function Die([string]$m) { Write-Host ('  ✗ ' + $m) -ForegroundColor Red; exit 1 }

# 规范化版本
$Version = $Version.Trim()
if ($Version -notmatch '^v?\d+\.\d+\.\d+$') { Die ('版本格式不对: ' + $Version + '（示例 v1.4.7）') }
if ($Version -notmatch '^v') { $Version = 'v' + $Version }
$verNum = $Version.Substring(1)

function Compare-Ver([string]$a, [string]$b) {
    # 返回 1: a>b, 0: 相等, -1: a<b（只处理 x.y.z）
    $pa = @($a.TrimStart('v').Split('.') | ForEach-Object { [int]$_ })
    $pb = @($b.TrimStart('v').Split('.') | ForEach-Object { [int]$_ })
    for ($i = 0; $i -lt 3; $i++) {
        if ($pa[$i] -gt $pb[$i]) { return 1 }
        if ($pa[$i] -lt $pb[$i]) { return -1 }
    }
    return 0
}

Write-Host ('=== 发布 ' + $Version + '（' + $(if ($DryRun) { 'DRY-RUN' } else { '实际执行' }) + '）===') -ForegroundColor Cyan

# ---------- 0) 预检 ----------
Step '0) 预检'
Push-Location $root
try {
    $branch = (& $git rev-parse --abbrev-ref HEAD).Trim()
    Info ('分支: ' + $branch)
    if ($branch -ne 'main' -and -not $DryRun) { Die ('必须在 main 分支发布（当前 ' + $branch + '）') }

    $dirty = (& $git status --porcelain)
    if ($dirty -and -not $DryRun) { Die '工作区不干净，请先提交或 stash（发布必须从干净树开始）' }
    Info ('工作区: ' + $(if ($dirty) { '不干净（DryRun 忽略）' } else { 'clean' }))

    $existingTags = @(& $git tag)
    if ($existingTags -contains $Version) { Die ('tag ' + $Version + ' 已存在——拒绝移动已发布 tag；请换新版本号') }

    $latestTag = (& $git describe --tags --abbrev=0 2>$null)
    if ($latestTag) {
        Info ('最新 tag: ' + $latestTag)
        if ((Compare-Ver $Version $latestTag) -le 0) { Die ('新版本 ' + $Version + ' 必须大于最新 tag ' + $latestTag) }
    }

    $notes = Join-Path $root ('docs\RELEASE-NOTES-' + $Version + '.md')
    if (-not (Test-Path $notes)) { Die ('缺少发布说明: docs\RELEASE-NOTES-' + $Version + '.md（先写好再发布）') }
    Info ('发布说明: docs\RELEASE-NOTES-' + $Version + '.md ✅')

    $changelog = Join-Path $root 'CHANGELOG.md'
    $cl = Get-Content $changelog -Raw -Encoding UTF8
    if ($cl -notmatch '(?m)^## \[Unreleased\]') {
        if ($cl -notmatch ('(?m)^## \[' + [regex]::Escape($Version) + '\]')) {
            Die 'CHANGELOG.md 既没有 [Unreleased]，也没有目标版本条目；请先更新 CHANGELOG'
        }
        Info 'CHANGELOG 已有目标版本条目（不重复替换）'
    }
}
finally { Pop-Location }

if ($DryRun) {
    Step 'DryRun：将执行以下步骤（不实际修改）'
    Info ('1) CHANGELOG: [Unreleased] → [' + $Version + '] - ' + $Date)
    Info ('2) README: 当前 v<旧> → 当前 ' + $Version)
    Info '3) tools\New-Sbom.ps1 -Mode New'
    Info ('4) git add -A && git commit -m "release: ' + $Version + '"')
    Info ('5) git tag -a ' + $Version + ' -m "..."')
    Info '6) tools\Run-Local-CI.ps1（除非 -SkipCi）'
    Info ('7) tools\Build-Release.ps1 -Version ' + $Version + ' -SkipCi')
    Info ('8) 生成 _releases\RELEASE-BODY-' + $Version + '.md')
    if ($Push) { Info '9) git push origin main && git push origin ' + $Version } else { Info '9) 不推送（需人工加 -Push 或手动 push）' }
    Write-Host ''
    Write-Host '  DRY-RUN 完成：未修改任何文件。' -ForegroundColor Green
    exit 0
}

# ---------- 1) 版本对齐 ----------
Step '1) 版本对齐（CHANGELOG / README）'
Push-Location $root
try {
    $changelogPath = Join-Path $root 'CHANGELOG.md'
    $cl = Get-Content $changelogPath -Raw -Encoding UTF8
    if ($cl -match '(?m)^## \[Unreleased\]') {
        $cl = [regex]::Replace($cl, '(?m)^## \[Unreleased\]', ('## [' + $Version + '] - ' + $Date), 1)
        [System.IO.File]::WriteAllText($changelogPath, $cl, (New-Object System.Text.UTF8Encoding($true)))
        Info ('CHANGELOG 已改为 [' + $Version + '] - ' + $Date)
    } else {
        Info 'CHANGELOG 无 [Unreleased]，跳过替换'
    }

    $readmePath = Join-Path $root 'README.md'
    $rd = Get-Content $readmePath -Raw -Encoding UTF8
    if ($rd -match '当前\s*v\d+\.\d+\.\d+') {
        $rd = [regex]::Replace($rd, '当前\s*v\d+\.\d+\.\d+', ('当前 ' + $Version))
        [System.IO.File]::WriteAllText($readmePath, $rd, (New-Object System.Text.UTF8Encoding($true)))
        Info ('README 当前版本 → ' + $Version)
    } else {
        Info 'README 未找到"当前 vX.Y.Z"声明（跳过）'
    }

    Step '2) 重新生成 SBOM'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\New-Sbom.ps1') -Mode New | Out-Null
    Info 'SBOM 已更新'

    Step '3) 提交与打 tag'
    & $git add -A | Out-Null
    & $git commit -m ('release: ' + $Version) | Out-Null
    Info ('提交: ' + ((& $git log --oneline -1) | Out-String).Trim())
    & $git tag -a $Version -m ($Version + ': release')
    Info ('tag: ' + $Version + ' → ' + ((& $git rev-parse --short ($Version + '^{commit}')) | Out-String).Trim())

    # ---------- 4) CI ----------
    if (-not $SkipCi) {
        Step '4) 本地 CI 6 步'
        $ci = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\Run-Local-CI.ps1') 2>&1 | Out-String
        $line = ($ci -split "`n" | Where-Object { $_ -match '结果：' } | Select-Object -Last 1)
        Info ([string]$line)
        if ($ci -notmatch '6 / 6 通过') { Die 'CI 未通过，已停止（tag 已建；修好后可手工删除本地 tag 重来）' }
    } else {
        Info '跳过 CI（-SkipCi）'
    }

    # ---------- 5) 打包 ----------
    Step '5) 构建发布包'
    $build = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\Build-Release.ps1') -Version $Version -SkipCi 2>&1 | Out-String
    $zipLine = ($build -split "`n" | Where-Object { $_ -match '发布包：' } | Select-Object -Last 1)
    $shaLine = ($build -split "`n" | Where-Object { $_ -match 'SHA256：' } | Select-Object -Last 1)
    if (-not $zipLine) { Die '打包失败，请检查 Build-Release 输出' }
    Info ([string]$zipLine)
    Info ([string]$shaLine)

    $zip = Join-Path $root ('Aegis-Immune-' + $Version + '-Release.zip')
    if (-not (Test-Path $zip)) { Die ('未找到发布包: ' + $zip) }
    $sha = (Get-FileHash $zip -Algorithm SHA256).Hash
    $sizeMB = [math]::Round((Get-Item $zip).Length / 1MB, 2)

    # ---------- 6) 生成 Release 正文 ----------
    Step '6) 生成 Release 正文'
    $notesPath = Join-Path $root ('docs\RELEASE-NOTES-' + $Version + '.md')
    $notesText = Get-Content $notesPath -Raw -Encoding UTF8
    # 取标题 + 前两个 ## 小节前的引言（最多 40 行），作为 Release 摘要
    $lines = $notesText -split "`n"
    $head = @()
    $h2 = 0
    foreach ($l in $lines) {
        if ($l -match '^## ') { $h2++; if ($h2 -ge 1 -and $l -notmatch '^## ') { } }
        if ($h2 -ge 2) { break }
        $head += $l
        if ($head.Count -ge 40) { break }
    }
    $body = @(
        ('## ' + $Version),
        '',
        ($head -join "`n").Trim(),
        '',
        '### 附件与校验',
        '',
        ('- `Aegis-Immune-' + $Version + '-Release.zip`（' + $sizeMB + ' MB）'),
        ('  SHA256：`' + $sha + '`'),
        '- 项目介绍 PDF / PPTX、使用指南 PDF、介绍视频（如适用，见 Releases 附件）',
        '',
        '### 安装',
        '```powershell',
        'git clone https://gitee.com/zhangborui_2026/immune-security-hub.git C:\Ops',
        'powershell -ExecutionPolicy Bypass -File C:\Ops\Install-Aegis.ps1',
        '```',
        '',
        '完整说明见 `docs/RELEASE-NOTES-' + $Version + '.md`。'
    ) -join "`n"
    $outDir = Join-Path $root '_releases'
    if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
    $bodyPath = Join-Path $outDir ('RELEASE-BODY-' + $Version + '.md')
    [System.IO.File]::WriteAllText($bodyPath, $body, (New-Object System.Text.UTF8Encoding($false)))
    Info ('Release 正文: ' + $bodyPath)

    # ---------- 7) 推送 ----------
    if ($Push) {
        Step '7) 推送 main 与 tag'
        & $git push origin main | ForEach-Object { Info ([string]$_) }
        & $git push origin $Version | ForEach-Object { Info ([string]$_) }
        Info '已推送'
    } else {
        Step ('7) 未推送（需要时加 -Push，或手动 git push origin main && git push origin ' + $Version + '）')
    }

    Write-Host ''
    Write-Host ('  ✅ 发布准备完成: ' + $Version) -ForegroundColor Green
    Write-Host ('     发布包: ' + $zip) -ForegroundColor Gray
    Write-Host ('     SHA256: ' + $sha) -ForegroundColor Gray
    Write-Host ('     正文  : ' + $bodyPath) -ForegroundColor Gray
    if (-not $Push) {
        Write-Host ''
        Write-Host '  下一步：' -ForegroundColor Yellow
        Write-Host ('    git push origin main') -ForegroundColor Gray
        Write-Host ('    git push origin ' + $Version) -ForegroundColor Gray
        Write-Host '    Gitee → 新建 Release（选 tag，粘贴正文，上传附件）' -ForegroundColor Gray
    }
}
finally { Pop-Location }
