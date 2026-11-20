# -*- coding: utf-8 -*-
<#
.SYNOPSIS
    安装/卸载本仓库的自动化：pre-push 质量门禁 + 每周定时 CI。

.DESCRIPTION
    Gitee Go 为付费服务且无 Windows/PowerShell runner；GitHub Actions 需要镜像仓库。
    因此本仓库采用：
      1) Git pre-push 钩子：push 前跑 Quick 检查（语法/版本/SBOM），失败阻止推送；
      2) 计划任务 AegisRepoCI：每周日 21:00 跑 Full 本地 CI，报告写入 C:\Logs\repo-ci；
      3) tools\Repo-Automation.ps1：两者共用入口，只 fetch 不自动合并。

.PARAMETER Uninstall
    移除钩子与计划任务。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\Install-RepoAutomation.ps1
    powershell -ExecutionPolicy Bypass -File tools\Install-RepoAutomation.ps1 -Uninstall
#>
[CmdletBinding()]
param([switch]$Uninstall)

$ErrorActionPreference = 'Stop'
$Repo = Split-Path -Parent $PSScriptRoot
$Git = 'G:\05_Development\Git\cmd\git.exe'
if (-not (Test-Path $Git)) { $Git = (Get-Command git.exe).Source }
$HookDir = Join-Path $Repo '.git\hooks'
$Hook = Join-Path $HookDir 'pre-push'
$TaskName = 'AegisRepoCI'

if ($Uninstall) {
    if (Test-Path $Hook) { Remove-Item -LiteralPath $Hook -Force; Write-Host '✓ 已移除 pre-push 钩子' }
    & schtasks.exe /delete /tn $TaskName /f 2>&1 | Out-Null
    Write-Host '✓ 已移除计划任务 AegisRepoCI'
    exit 0
}

if (-not (Test-Path (Join-Path $Repo '.git'))) { throw '不是 git 仓库：' + $Repo }
New-Item -ItemType Directory -Path $HookDir -Force | Out-Null

$repoFwd = $Repo.Replace('\', '/')
$hookText = @"
#!/bin/sh
# Aegis-Immune pre-push 质量门禁（由 tools/Install-RepoAutomation.ps1 安装）
# 跳过：git push --no-verify
echo "[Aegis] pre-push: 运行 Quick 检查（语法/版本/SBOM）..."
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$repoFwd/tools/Repo-Automation.ps1" -Mode Quick
code=`$?
if [ `$code -ne 0 ]; then
  echo "[Aegis] pre-push 检查失败，已阻止推送（可用 --no-verify 跳过，但不建议）"
fi
exit `$code
"@
# 统一 LF，避免 Git for Windows 的 sh 解析 CRLF 出错
[System.IO.File]::WriteAllText($Hook, ($hookText -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Host ('✓ 已安装 pre-push 钩子：' + $Hook)

# 每周日 21:00 完整 CI（SYSTEM，隐藏）
$tr = '"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $Repo + '\tools\Repo-Automation.ps1" -Mode Full'
$out = & schtasks.exe /create /tn $TaskName /tr $tr /sc WEEKLY /d SUN /st 21:00 /ru SYSTEM /rl HIGHEST /f 2>&1 | Out-String
Write-Host ('  计划任务：' + $out.Trim())
$t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($t) {
    $i = Get-ScheduledTaskInfo -TaskName $TaskName
    Write-Host ('✓ AegisRepoCI 下次运行：' + $i.NextRunTime)
} else {
    Write-Host '⚠ 计划任务未创建成功（可手动运行 schtasks 命令）' -ForegroundColor Yellow
}

Write-Host ''
Write-Host '自动化已启用：'
Write-Host '  · 每次 git push 前：Quick 检查（约 5–10 秒；失败阻止推送）'
Write-Host '  · 每周日 21:00：Full 本地 CI，报告 C:\Logs\repo-ci\'
Write-Host '  · 手动：powershell -File tools\Repo-Automation.ps1 -Mode Quick|Full'
Write-Host '  · 卸载：powershell -File tools\Install-RepoAutomation.ps1 -Uninstall'
