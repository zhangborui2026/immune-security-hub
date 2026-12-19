# -*- coding: utf-8 -*-
<#
.SYNOPSIS
    仓库自动化：拉取远端状态 + 本地质量门禁 + 生成报告。

.DESCRIPTION
    Gitee Go 为付费服务且无 Windows/PowerShell runner，GitHub Actions 需要镜像仓库；
    因此本仓库采用「本地 CI + pre-push 钩子 + 定时任务」的自动化组合：

      - Quick：语法检查 + 版本一致性 + SBOM 校验（约 5–10 秒，pre-push 用）
      - Full ：完整 Run-Local-CI.ps1（6 步，发布前/定时任务用）

    只做 fetch（不自动 merge/rebase/push），避免把远端变更直接写进工作区。

.PARAMETER Mode
    Quick（默认）或 Full。

.PARAMETER NoFetch
    跳过 git fetch（离线/快速检查）。

.PARAMETER ReportDir
    报告目录，默认 C:\Logs\repo-ci。

.EXAMPLE
    powershell -File tools\Repo-Automation.ps1 -Mode Quick
    powershell -File tools\Repo-Automation.ps1 -Mode Full
#>
[CmdletBinding()]
param(
    [ValidateSet('Quick', 'Full')][string]$Mode = 'Quick',
    [switch]$NoFetch,
    [string]$ReportDir = 'C:\Logs\repo-ci'
)

$ErrorActionPreference = 'Continue'

# --- 环境修复：经 sh/钩子启动时 PSModulePath 被污染（混入 pwsh7 模块），重建为 5.1 标准路径 ---
$sysModules  = Join-Path $env:WINDIR 'system32\WindowsPowerShell\v1.0\Modules'
$progModules = Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules'
$cleanRest = ($env:PSModulePath -split ';' | Where-Object { $_ -and ($_ -notlike '*pwsh\Modules*') -and ($_ -notlike '*sandbox_runtime*') -and ($_ -ne $sysModules) -and ($_ -ne $progModules) })
$env:PSModulePath = (@($sysModules, $progModules) + $cleanRest) -join ';'
$Repo = Split-Path -Parent $PSScriptRoot
$Git = 'C:\Tools\Git\cmd\git.exe'
if (-not (Test-Path $Git)) {
    $cmd = Get-Command git.exe -ErrorAction SilentlyContinue
    if ($cmd) { $Git = $cmd.Source } else { $Git = 'git' }
}
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
$Log = Join-Path $ReportDir ("repo-ci-$Stamp.log")
$Result = [ordered]@{
    schema     = 'aegis-repo-ci/v1'
    ts         = (Get-Date).ToString('o')
    mode       = $Mode
    repo       = $Repo
    fetch      = 'skipped'
    head       = ''
    remote     = ''
    ahead      = 0
    behind     = 0
    steps      = @()
    ok         = $false
}

function Write-Log([string]$msg) {
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Add-Content -LiteralPath $Log -Value $line -Encoding UTF8
    Write-Host $line
}

function Invoke-Step([string]$name, [scriptblock]$block) {
    $start = Get-Date
    $code = 0
    $err = ''
    try { & $block; $code = if ($LASTEXITCODE) { $LASTEXITCODE } else { 0 } }
    catch { $err = $_.Exception.Message; $code = 1 }
    $sec = [math]::Round(((Get-Date) - $start).TotalSeconds, 1)
    $Result.steps += [pscustomobject]@{ name = $name; exit = $code; seconds = $sec; error = $err }
    Write-Log ('  [{0}] {1}（{2}s）' -f $(if ($code -eq 0) { 'PASS' } else { 'FAIL' }), $name, $sec)
    if ($err) { Write-Log ('    ' + $err) }
    return $code
}

Write-Log ('仓库自动化开始：{0}（{1}）' -f $Mode, $Repo)

# 1) 远端状态（只 fetch，不合并）
if (-not $NoFetch) {
    $fetchOut = & $Git -C $Repo -c core.safedirectory=true fetch origin 2>&1
    $Result.fetch = if ($LASTEXITCODE -eq 0) { 'ok' } else { 'failed: ' + (($fetchOut | Out-String).Trim()) }
    Write-Log ('  git fetch: ' + $Result.fetch)
}
$Result.head = ((& $Git -C $Repo rev-parse --short HEAD 2>$null) | Out-String).Trim()
$remote = @(& $Git -C $Repo rev-parse --short origin/main 2>$null)
$Result.remote = ($remote | Out-String).Trim()
if ($Result.head -and $Result.remote) {
    $counts = @(& $Git -C $Repo rev-list --left-right --count "HEAD...origin/main" 2>$null)
    if ($counts) {
        $parts = (($counts | Out-String).Trim() -split '\s+')
        $Result.ahead = [int]$parts[0]
        $Result.behind = [int]$parts[1]
    }
}
Write-Log ('  HEAD={0} origin/main={1} ahead={2} behind={3}' -f $Result.head, $Result.remote, $Result.ahead, $Result.behind)

# 2) 质量门禁
if ($Mode -eq 'Quick') {
    Invoke-Step 'PowerShell 语法检查' {
        $bad = 0
        # 只看 git 跟踪 + 未忽略的新文件（避开 quarantine/临时产物）
        $files = @(& $Git -C $Repo ls-files --cached --others --exclude-standard '*.ps1' 2>$null)
        foreach ($rel in $files) {
            $full = Join-Path $Repo $rel
            if (-not (Test-Path -LiteralPath $full)) { continue }
            $errs = $null
            [System.Management.Automation.Language.Parser]::ParseFile($full, [ref]$null, [ref]$errs) | Out-Null
            if ($errs.Count -gt 0) { $bad++; Write-Log ('    语法错误: ' + $rel) }
        }
        if ($bad -gt 0) { exit 1 }
    }
    Invoke-Step '版本一致性' { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Repo 'tools\Check-Version.ps1') | Out-Null }
    Invoke-Step 'SBOM 完整性' { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Repo 'tools\New-Sbom.ps1') -Mode Verify -RepoRoot $Repo | Out-Null }
} else {
    Invoke-Step '完整本地 CI（6 步）' { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Repo 'tools\Run-Local-CI.ps1') | Out-Null }
}

$Result.ok = (@($Result.steps | Where-Object { $_.exit -ne 0 }).Count -eq 0)
$json = Join-Path $ReportDir ("repo-ci-$Stamp.json")
$Result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $json -Encoding UTF8

$summary = @(
    '# 仓库自动化报告',
    '',
    ('- 时间：{0}' -f $Result.ts),
    ('- 模式：{0}' -f $Mode),
    ('- HEAD：{0}；origin/main：{1}；ahead={2} / behind={3}' -f $Result.head, $Result.remote, $Result.ahead, $Result.behind),
    ('- 结果：{0}' -f $(if ($Result.ok) { '**PASS**' } else { '**FAIL**' })),
    '',
    '| 步骤 | 结果 | 耗时(s) |',
    '| :--- | :--- | ---: |'
)
foreach ($s in $Result.steps) { $summary += ('| {0} | {1} | {2} |' -f $s.name, $(if ($s.exit -eq 0) { 'PASS' } else { 'FAIL' }), $s.seconds) }
$md = Join-Path $ReportDir ("repo-ci-$Stamp.md")
$summary | Set-Content -LiteralPath $md -Encoding UTF8

Write-Log ('结果：{0}' -f $(if ($Result.ok) { 'PASS' } else { 'FAIL' }))
Write-Log ('报告：' + $md)
Write-Log ('JSON：' + $json)
if (-not $Result.ok) { exit 1 }
