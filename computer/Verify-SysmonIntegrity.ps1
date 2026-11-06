#Requires -Version 5.1
<#
.SYNOPSIS
    Aegis-Immune：Sysmon 自身完整性校验（红队推演 攻击路径一 的加固）。

.DESCRIPTION
    攻击者不必停用 Sysmon（会被 R8 抓到），而是注入 Sysmon64/svchost 后篡改内存中的
    事件过滤配置，让日志"看不见"他的行为。采集器只读日志，无法察觉这一点。

    本脚本建立"检测源本身"的信任基线，并持续比对：
      ① Sysmon 配置文件哈希（部署用的 aegis-sysmon.xml）
      ② Sysmon 二进制哈希（Sysmon64.exe）
      ③ 服务与驱动运行状态
      ④ 事件通道是否被禁用/清空
      ⑤ 注册表服务参数是否被改（Start / ImagePath / config 二进制）

.PARAMETER Init
    生成/刷新基线（首次部署或确认升级后使用）。

.PARAMETER Quiet
    仅输出告警，不打印逐项 PASS。

.EXAMPLE
    .\Verify-SysmonIntegrity.ps1 -Init
    .\Verify-SysmonIntegrity.ps1
#>
[CmdletBinding()]
param(
    [switch]$Init,
    [switch]$Quiet,
    [string]$BaselineFile = 'C:\Logs\SysmonIntegrityBaseline.json',
    [string]$OutFile = 'C:\Logs\SysmonIntegrity.jsonl'
)

$ErrorActionPreference = 'Continue'
$script:Channel = 'Microsoft-Windows-Sysmon/Operational'
$script:SvcName = 'Sysmon64'
$script:Dir = 'C:\Ops\tools\sysmon'
$script:ConfigPath = Join-Path $script:Dir 'aegis-sysmon.xml'
$script:BinaryPath = Join-Path $script:Dir 'Sysmon64.exe'
  # 仓库内副本已归档/不存在时，回退到系统安装路径（2026-11-07 精简仓库）
  if (-not (Test-Path -LiteralPath $script:BinaryPath)) {
      $sysBinary = Join-Path $env:WINDIR 'Sysmon64.exe'
      if (Test-Path -LiteralPath $sysBinary) { $script:BinaryPath = $sysBinary }
  }

$drift = @()
$state = [ordered]@{}

function Add-Drift {
    param([string]$Item, [string]$Detail)
    $script:drift += [pscustomobject]@{ item = $Item; detail = $Detail; ts = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss') }
    if (-not $Quiet) { Write-Host ("  [DRIFT] $Item — $Detail") -ForegroundColor Red }
    else { Write-Host ("  [DRIFT] $Item — $Detail") -ForegroundColor Red }
}

function Get-HashOrEmpty {
    param([string]$Path)
    if ($Path -and (Test-Path $Path)) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
    return ''
}

# ---------- 1) 采集当前状态 ----------
$svc = Get-Service -Name $script:SvcName -ErrorAction SilentlyContinue
$drv = Get-Service -Name 'SysmonDrv' -ErrorAction SilentlyContinue
$chan = Get-WinEvent -ListLog $script:Channel -ErrorAction SilentlyContinue
$regKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Sysmon64'
$regParams = Get-ItemProperty -Path $regKey -ErrorAction SilentlyContinue
$regCfg = 'HKLM:\SYSTEM\CurrentControlSet\Services\Sysmon64\Parameters'
$regCfgParams = Get-ItemProperty -Path $regCfg -ErrorAction SilentlyContinue

$state = [ordered]@{
    time            = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    configHash      = Get-HashOrEmpty $script:ConfigPath
    binaryHash      = Get-HashOrEmpty $script:BinaryPath
    serviceStatus   = if ($svc) { [string]$svc.Status } else { 'missing' }
    serviceStart    = if ($svc) { [string]$svc.StartType } else { 'missing' }
    driverStatus    = if ($drv) { [string]$drv.Status } else { 'missing' }
    channelEnabled  = if ($chan) { [bool]$chan.IsEnabled } else { $false }
    channelMaxMB    = if ($chan) { [int]($chan.MaximumSizeInBytes / 1MB) } else { 0 }
    imagePath       = if ($regParams) { [string]$regParams.ImagePath } else { '' }
    startValue      = if ($regParams) { [string]$regParams.Start } else { '' }
    cfgBinaryLen    = if ($regCfgParams -and $regCfgParams.Configuration) { $regCfgParams.Configuration.Length } else { 0 }
}

# ---------- 2) Init 模式：写基线 ----------
if ($Init) {
    $dir = Split-Path -Parent $BaselineFile
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllText($BaselineFile, ($state | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host '=== Sysmon 完整性基线已建立 ===' -ForegroundColor Green
    $state.GetEnumerator() | ForEach-Object { Write-Host ("  {0,-16}: {1}" -f $_.Key, $_.Value) -ForegroundColor DarkGray }
    Write-Host ("  基线文件: " + $BaselineFile) -ForegroundColor DarkGray
    exit 0
}

# ---------- 3) 比对基线 ----------
if (-not (Test-Path $BaselineFile)) {
    Write-Host '⚠ 基线不存在，请先运行 -Init 建立基线。' -ForegroundColor Yellow
    exit 2
}
$base = Get-Content -LiteralPath $BaselineFile -Raw | ConvertFrom-Json

# ① 配置与二进制哈希
if ($base.configHash -and $state.configHash -ne $base.configHash) {
    Add-Drift 'config-hash' ('Sysmon 配置文件被修改：' + $base.configHash.Substring(0, 12) + '… → ' + $(if ($state.configHash) { $state.configHash.Substring(0, 12) + '…' } else { '缺失' }))
}
if ($base.binaryHash -and $state.binaryHash -ne $base.binaryHash) {
    Add-Drift 'binary-hash' ('Sysmon 二进制被替换：' + $base.binaryHash.Substring(0, 12) + '… → ' + $(if ($state.binaryHash) { $state.binaryHash.Substring(0, 12) + '…' } else { '缺失' }))
}

# ② 服务/驱动状态
if ($state.serviceStatus -ne 'Running') { Add-Drift 'service' ('Sysmon64 状态异常：' + $state.serviceStatus) }
if ($base.serviceStart -and $state.serviceStart -ne $base.serviceStart) { Add-Drift 'service-start' ('启动类型被改：' + $base.serviceStart + ' → ' + $state.serviceStart) }
if ($state.driverStatus -ne 'Running') { Add-Drift 'driver' ('SysmonDrv 状态异常：' + $state.driverStatus) }

# ③ 事件通道
if (-not $state.channelEnabled) { Add-Drift 'channel' 'Sysmon 事件通道被禁用（典型致盲手法）' }
if ($base.channelMaxMB -and $state.channelMaxMB -ne $base.channelMaxMB) { Add-Drift 'channel-size' ('通道上限被改：' + $base.channelMaxMB + 'MB → ' + $state.channelMaxMB + 'MB') }

# ④ 注册表参数
if ($base.imagePath -and $state.imagePath -and $state.imagePath -ne $base.imagePath) { Add-Drift 'imagepath' ('服务 ImagePath 被改：' + $base.imagePath + ' → ' + $state.imagePath) }
if ($base.startValue -and $state.startValue -and $state.startValue -ne $base.startValue) { Add-Drift 'reg-start' ('注册表 Start 被改：' + $base.startValue + ' → ' + $state.startValue) }
if ($base.cfgBinaryLen -gt 0 -and $state.cfgBinaryLen -eq 0) { Add-Drift 'cfg-binary' '注册表中的 Sysmon 配置二进制缺失（配置可能被卸载）' }

# ---------- 4) 输出 ----------
$result = [ordered]@{
    time    = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    ok      = ($script:drift.Count -eq 0)
    drift   = @($script:drift)
    state   = $state
}
$dir2 = Split-Path -Parent $OutFile
if ($dir2 -and -not (Test-Path $dir2)) { New-Item -ItemType Directory -Path $dir2 -Force | Out-Null }
Add-Content -LiteralPath $OutFile -Value ($result | ConvertTo-Json -Compress -Depth 5) -Encoding UTF8

if (-not $Quiet) {
    Write-Host ''
    Write-Host ('Sysmon 完整性: ' + $(if ($result.ok) { 'PASS（配置/二进制/服务/通道均与基线一致）' } else { 'FAIL（' + $script:drift.Count + ' 项漂移）' })) `
        -ForegroundColor $(if ($result.ok) { 'Green' } else { 'Red' })
}
if (-not $result.ok) { exit 1 }
exit 0
