# -*- coding: utf-8 -*-
<#
.SYNOPSIS
    兜底镜像同步：把 Gitee 主仓库 main 与标签同步到 GitHub 镜像仓库。

.DESCRIPTION
    作为 GitHub Actions 定时镜像（.github/workflows/mirror.yml）的本机兜底：
    Actions 限额、网络异常或需要立即手动对齐时使用。

    镜像源以 origin/main（主仓库远端）为准，不读取本地工作区分支，
    因此本地未提交改动、超前提交都不会被推到镜像。默认 dry-run，只比对
    并列出将推送的内容；加 -Push 才真正推送。

    仅同步 main 与标签；不推送其他分支，也不删除 GitHub 上 Gitee 没有的分支。

.PARAMETER Repo
    本地仓库路径，默认 C:\Ops。

.PARAMETER Push
    真正执行推送；省略时为预览（dry-run）。

.PARAMETER NoTags
    不同步标签（默认随 main 一并推送 tags）。

.PARAMETER OriginName
    主仓库远端名，默认 origin（Gitee）。

.PARAMETER MirrorName
    镜像远端名，默认 github（GitHub）。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\Sync-MirrorToGitHub.ps1
    预览将同步的内容，不推送。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\Sync-MirrorToGitHub.ps1 -Push
    执行 main 与标签推送。
#>
[CmdletBinding()]
param(
    [string]$Repo = 'C:\Ops',
    [switch]$Push,
    [switch]$NoTags,
    [string]$OriginName = 'origin',
    [string]$MirrorName = 'github'
)

$ErrorActionPreference = 'Stop'
$Branch = 'main'

# --- 定位 git ---
$Git = 'C:\Tools\Git\cmd\git.exe'
if (-not (Test-Path $Git)) {
    $cmd = Get-Command git.exe -ErrorAction SilentlyContinue
    if ($cmd) { $Git = $cmd.Source } else { $Git = 'git' }
}

# --- 代理探测：GitHub 需走本机 SOCKS 通道；config 里的 18081 已失效，以实际监听端口为准 ---
$ProxyArg = @()
try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $iar = $tcp.BeginConnect('127.0.0.1', 18080, $null, $null)
    if ($iar.AsyncWaitHandle.WaitOne(1500) -and $tcp.Connected) {
        $socks = 'socks5h://127.0.0.1:18080'
        $ProxyArg = @('-c', "http.proxy=$socks", '-c', "https.proxy=$socks")
        Write-Host "[代理] GitHub 走 SOCKS5 $socks"
    } else {
        Write-Host '[代理] 未检测到本机 SOCKS 通道（127.0.0.1:18080），按直连尝试'
    }
    $tcp.Close()
} catch {
    Write-Host '[代理] 探测失败，按直连尝试'
}

function Invoke-Git {
    param([string[]]$GitArgs, [switch]$UseProxy)
    $pa = if ($UseProxy) { $ProxyArg } else { @() }
    $out = & $Git @pa -C $Repo @GitArgs 2>&1
    $script:LastGitCode = $LASTEXITCODE
    return $out
}

Write-Host "`n=== 镜像同步：$OriginName/$Branch  ->  $MirrorName/$Branch ==="

# 1) 拉取主仓库远端 refs（Gitee 直连，不动工作区）
Write-Host "`n[1/4] fetch $OriginName（$Branch + tags）..."
$null = Invoke-Git -GitArgs @('fetch', $OriginName, '--tags')
if ($script:LastGitCode -ne 0) { throw "fetch $OriginName 失败（exit $($script:LastGitCode)）" }

# 2) 源 main sha
$srcMain = (& $Git -C $Repo rev-parse "$OriginName/$Branch").Trim()
if (-not $srcMain) { throw "未取到 $OriginName/$Branch" }

# 3) 镜像远端 main sha（GitHub 走代理）
Write-Host "[2/4] 读取镜像 $MirrorName 远端 $Branch ..."
$mirrorLs = Invoke-Git -UseProxy -GitArgs @('ls-remote', $MirrorName, "refs/heads/$Branch")
if ($script:LastGitCode -ne 0) { throw "ls-remote $MirrorName 失败：$mirrorLs" }
$dstMain = ($mirrorLs | ForEach-Object { ($_ -split '\s+')[0] } | Where-Object { $_ } | Select-Object -First 1)

Write-Host "`n源   $OriginName/$Branch = $srcMain"
if ($dstMain) { Write-Host "镜像 $MirrorName/$Branch = $dstMain" }
else { Write-Host "镜像 $MirrorName/$Branch = （远端尚无）" }

# 4) 差异核对（源 main 最近 5 条提交，供人工核对）
Write-Host "`n[3/4] 源 main 最近提交："
& $Git -C $Repo log --oneline -5 "$OriginName/$Branch"

if ($srcMain -eq $dstMain) {
    Write-Host "`nmain 已一致，无需推送。"
    return
}

Write-Host "`n[4/4] 待推送 main：$dstMain -> $srcMain"
if (-not $Push) {
    Write-Host '（dry-run）未执行推送；确认无误后加 -Push 真实推送。'
    return
}

$null = Invoke-Git -UseProxy -GitArgs @('push', $MirrorName, "$OriginName/$Branch`:$Branch")
if ($script:LastGitCode -ne 0) { throw "push main 失败（exit $($script:LastGitCode)）" }

if (-not $NoTags) {
    Write-Host "`n推送标签 ..."
    $null = Invoke-Git -UseProxy -GitArgs @('push', $MirrorName, '--tags')
    if ($script:LastGitCode -ne 0) { throw "push tags 失败（exit $($script:LastGitCode)）" }
}

Write-Host '`n推送完成。'
