# -*- coding: utf-8 -*-
<#
.SYNOPSIS
    云端挨打，本地拉黑：把服务器攻击月报 Top N 恶意 IP 同步到 Windows 防火墙。

.DESCRIPTION
    读取 `C:\Logs\reports\monthly\服务器攻击月报-YYYY-MM.json`（兼容旧英文名
    `attack-monthly-YYYY-MM-server.json`）里的 top_ips，取前 N 个公网 IP，
    以 Windows 防火墙「入站 + 出站」阻断规则（组：Aegis-ThreatIntel）落盘。

    安全默认：
      - 默认 -DryRun，只打印计划，不改防火墙；
      - 真正生效必须显式 -Apply；
      - -Remove 删除本脚本建立的规则（回滚）；
      - 只接受合法公网 IPv4，自动排除私有/保留地址；
      - 规则按「组」统一维护，重复运行 = 覆盖更新（幂等）。

.PARAMETER Month
    报表月份 YYYY-MM；缺省取目录里最新一份月报。

.PARAMETER TopN
    取前 N 个攻击源，默认 10。

.PARAMETER Apply
    真正写入防火墙（不加则 DryRun）。

.PARAMETER Remove
    删除 Aegis-ThreatIntel 组规则后退出（回滚）。

.PARAMETER Exclude
    额外排除的 IP（例如你自己的出口 IP）。

.EXAMPLE
    .\Update-ThreatIntel.ps1
    .\Update-ThreatIntel.ps1 -Apply
    .\Update-ThreatIntel.ps1 -Remove
#>
[CmdletBinding()]
param(
    [string]$Month = '',
    [int]$TopN = 10,
    [switch]$Apply,
    [switch]$Remove,
    [string[]]$Exclude = @(),
    [string]$ReportDir = 'C:\Logs\reports\monthly',
    [string]$LogFile = 'C:\Logs\ThreatIntel.jsonl'
)

$ErrorActionPreference = 'Stop'
$Group = 'Aegis-ThreatIntel'

function Write-TILog([string]$msg, [string]$level = 'info') {
    $line = [pscustomobject]@{
        ts     = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
        level  = $level
        action = $(if ($Apply) { 'apply' } elseif ($Remove) { 'remove' } else { 'dry-run' })
        msg    = $msg
    }
    try {
        $dir = Split-Path -Parent $LogFile
        if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Add-Content -LiteralPath $LogFile -Value ($line | ConvertTo-Json -Compress) -Encoding UTF8
    } catch { }
    $color = switch ($level) { 'error' { 'Red' } 'warn' { 'Yellow' } default { 'Gray' } }
    Write-Host ('[{0}] {1}' -f $level.ToUpper(), $msg) -ForegroundColor $color
}

function Test-PublicIPv4([string]$ip) {
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$addr)) { return $false }
    if ($addr.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    $b = $addr.GetAddressBytes()
    if ($b[0] -eq 10) { return $false }
    if ($b[0] -eq 127) { return $false }
    if ($b[0] -eq 0) { return $false }
    if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
    if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
    if ($b[0] -ge 224) { return $false }
    return $true
}

function Get-MonthlyReport {
    if (-not (Test-Path -LiteralPath $ReportDir)) { throw "月报目录不存在：$ReportDir" }
    if ($Month) {
        $candidates = @(
            (Join-Path $ReportDir ('服务器攻击月报-{0}.json' -f $Month)),
            (Join-Path $ReportDir ('attack-monthly-{0}-server.json' -f $Month))
        )
        foreach ($c in $candidates) { if (Test-Path -LiteralPath $c) { return Get-Content -LiteralPath $c -Raw -Encoding UTF8 | ConvertFrom-Json } }
        throw "找不到 $Month 的服务器攻击月报（$ReportDir）"
    }
    $files = @(Get-ChildItem -LiteralPath $ReportDir -Filter '*.json' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^服务器攻击月报-\d{4}-\d{2}\.json$' -or $_.Name -match '^attack-monthly-\d{4}-\d{2}-server\.json$' } |
        Sort-Object Name -Descending)
    if (-not $files) { throw "目录里没有服务器攻击月报 JSON：$ReportDir" }
    return Get-Content -LiteralPath $files[0].FullName -Raw -Encoding UTF8 | ConvertFrom-Json
}

# ---------- 回滚 ----------
function Remove-ThreatIntelRules {
    $existing = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
    if (-not $existing) { Write-TILog '没有需要删除的规则（组为空）'; return 0 }
    foreach ($r in $existing) { Remove-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue }
    Write-TILog ('已删除 {0} 条规则（组 {1}）' -f $existing.Count, $Group)
    return $existing.Count
}

if ($Remove) {
    $n = Remove-ThreatIntelRules
    Write-Host ('回滚完成：删除 {0} 条规则' -f $n)
    exit 0
}

$report = Get-MonthlyReport
$top = @($report.top_ips | Select-Object -First ([Math]::Max(1, $TopN)))
if (-not $top) { throw '月报里没有 top_ips 数据' }

$excludeSet = @{}
foreach ($e in $Exclude) { if ($e) { $excludeSet[$e] = $true } }
$accepted = @()
$skipped = @()
foreach ($item in $top) {
    $ip = [string]$item.ip
    if (-not (Test-PublicIPv4 $ip)) { $skipped += ('{0}（非公网 IPv4）' -f $ip); continue }
    if ($excludeSet.ContainsKey($ip)) { $skipped += ('{0}（在排除列表）' -f $ip); continue }
    $accepted += [pscustomobject]@{ ip = $ip; count = [int]$item.count }
}
if (-not $accepted) { throw 'Top N 全部被过滤，无可拉黑 IP' }

Write-TILog ('月报月份={0}；TopN={1}；采用 {2} 个；跳过 {3} 个' -f $report.month, $TopN, $accepted.Count, $skipped.Count)
foreach ($a in $accepted) { Write-TILog ('  拉黑 {0}（月攻击 {1} 次）' -f $a.ip, $a.count) }
foreach ($s in $skipped) { Write-TILog ('  跳过 ' + $s) 'warn' }

$addresses = @($accepted | ForEach-Object { $_.ip })
if (-not $Apply) {
    Write-Host ''
    Write-Host ('[DryRun] 将创建：入站 1 条 + 出站 1 条，组={0}，阻断 {1} 个 IP' -f $Group, $addresses.Count)
    Write-Host ('  IP: {0}' -f ($addresses -join ', '))
    Write-Host '加 -Apply 才会真正写入防火墙；-Remove 可回滚。'
    exit 0
}

# 管理员检查
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw '写入防火墙需要管理员权限（请用管理员 PowerShell 运行）'
}

# 幂等：先清旧规则，再建两条
$removed = Remove-ThreatIntelRules
$common = @{
    Group        = $Group
    Action       = 'Block'
    RemoteAddress = $addresses
    Profile      = 'Any'
    Enabled      = 'True'
    ErrorAction  = 'Stop'
}
try {
    New-NetFirewallRule @common -Name 'Aegis-ThreatIntel-In'  -DisplayName ('Aegis 威胁情报入站阻断（{0}）' -f $report.month) -Direction Inbound  | Out-Null
    New-NetFirewallRule @common -Name 'Aegis-ThreatIntel-Out' -DisplayName ('Aegis 威胁情报出站阻断（{0}）' -f $report.month) -Direction Outbound | Out-Null
    Write-TILog ('已写入防火墙：入站+出站各 1 条，阻断 {0} 个 IP（覆盖旧规则 {1} 条）' -f $addresses.Count, $removed)
    Get-NetFirewallRule -Group $Group | Select-Object Name, DisplayName, Direction, Action, Enabled |
        Format-Table -AutoSize | Out-String | Write-Host
} catch {
    Write-TILog ('写入失败：{0}' -f $_.Exception.Message) 'error'
    exit 1
}

Write-Host ('完成：云端挨打，本地拉黑（{0} 个 IP）' -f $addresses.Count)
