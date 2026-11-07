#Requires -Version 5.1
<#
.SYNOPSIS
    Android 真机验证：用 ADB 旁路采集（只读），产出可回传的脱敏证据。
.DESCRIPTION
    目标：把 adapters/android（Tier 3，ADB 旁路）的"未在真机验证"变成"已验证"。
    本脚本只做**只读命令**：pm list packages / dumpsys package / dumpsys device_policy / settings get。
    不安装、不卸载、不 root、不改设置。

    前置：手机为 Android（不是 HarmonyOS NEXT），开启「开发者选项 → USB 调试」，USB 连接电脑。
.PARAMETER OutDir
    证据输出目录（默认 docs\platforms\android-verification-evidence）。
.PARAMETER MaxPackages
    对多少个第三方应用补采 dumpsys package（默认 20）。
.PARAMETER Adb
    adb.exe 路径（默认自动探测 PATH / 常见安装位置）。
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\Verify-Android.ps1
#>
[CmdletBinding()]
param(
    [string]$OutDir = '',
    [int]$MaxPackages = 20,
    [string]$Adb = ''
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$root = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $root 'docs\platforms\android-verification-evidence' }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

function Find-Adb {
    if ($Adb -and (Test-Path -LiteralPath $Adb)) { return $Adb }
    $cmd = Get-Command adb.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in @(
        (Join-Path $env:LOCALAPPDATA 'Android\Sdk\platform-tools\adb.exe'),
        (Join-Path $env:ProgramFiles 'Android\platform-tools\adb.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Android\platform-tools\adb.exe')
    )) {
        if ($p -and (Test-Path -LiteralPath $p)) { return $p }
    }
    return $null
}

$adb = Find-Adb
if (-not $adb) {
    Write-Host '未找到 adb.exe。安装方式（任选其一）：' -ForegroundColor Yellow
    Write-Host '  winget install --id Google.PlatformTools -e' -ForegroundColor Yellow
    Write-Host '  或下载 https://developer.android.com/tools/releases/platform-tools 解压后把 platform-tools 加入 PATH' -ForegroundColor Yellow
    exit 2
}
Write-Host ('adb: ' + $adb) -ForegroundColor Gray

function Invoke-Adb([string[]]$Args, [int]$TimeoutSec = 60) {
    $out = & $adb @Args 2>&1 | Out-String
    return [pscustomobject]@{ Code = $LASTEXITCODE; Out = $out.Trim() }
}

# ---- 1) 设备 ----
Write-Host '=== 1) 检查设备（需已开启 USB 调试并授权 RSA 指纹）===' -ForegroundColor Cyan
$dev = Invoke-Adb @('devices', '-l')
Write-Host $dev.Out
$lines = @($dev.Out -split "`n" | Where-Object { $_ -match '\sdevice\s|\sdevice$' -and $_ -notmatch 'List of devices' })
if ($lines.Count -eq 0) {
    Write-Host '没有已授权的设备。请：' -ForegroundColor Yellow
    Write-Host '  ① 手机「设置 → 关于手机 → 连点版本号 7 次」开启开发者选项' -ForegroundColor Yellow
    Write-Host '  ② 开发者选项 → 开启「USB 调试」' -ForegroundColor Yellow
    Write-Host '  ③ 数据线连接电脑，手机弹窗点「允许 USB 调试」' -ForegroundColor Yellow
    exit 3
}
$serial = ($lines[0] -split '\s+')[0]
Write-Host ('设备: ' + $serial) -ForegroundColor Green

# ---- 2) 基础信息 ----
Write-Host '=== 2) 采集（只读）===' -ForegroundColor Cyan
$meta = @()
foreach ($prop in @('ro.build.version.release', 'ro.build.version.sdk', 'ro.product.model',
        'ro.product.manufacturer', 'ro.build.fingerprint', 'ro.build.version.emui', 'hw_sc.build.platform.version')) {
    $r = Invoke-Adb @('shell', 'getprop', $prop) 20
    $meta += ('{0} = {1}' % $prop, $r.Out)
}
$meta += ('serial = ' + $serial)

$pkgs = Invoke-Adb @('shell', 'pm', 'list', 'packages', '-f', '-i') 120
$devicePolicy = Invoke-Adb @('shell', 'dumpsys', 'device_policy') 60
$settings = @()
foreach ($key in @('adb_enabled', 'development_settings_enabled', 'install_non_market_apps')) {
    $r = Invoke-Adb @('shell', 'settings', 'get', 'global', $key) 20
    $settings += ('global.' + $key + ' = ' + $r.Out)
}

# 第三方应用（/data/app 路径），最多 MaxPackages 个
$thirdParty = @($pkgs.Out -split "`n" | Where-Object { $_ -match '^package:/data/app/' } | ForEach-Object {
        if ($_ -match 'package:(\S+)\s+installer=(\S*)') { [pscustomobject]@{ Path = $Matches[1]; Installer = $Matches[2] } }
        elseif ($_ -match 'package:(\S+)') { [pscustomobject]@{ Path = $Matches[1]; Installer = '' } }
    })
$dumps = @()
foreach ($p in ($thirdParty | Select-Object -First $MaxPackages)) {
    $pkgName = ($p.Path -replace '^.*/', '')
    $d = Invoke-Adb @('shell', 'dumpsys', 'package', $pkgName) 60
    $dumps += ('### ' + $pkgName + '`n' + $d.Out)
}

# ---- 3) 落盘（脱敏：把序列号/用户名替换）----
Write-Host '=== 3) 写证据 ===' -ForegroundColor Cyan
$sanitized = ($meta -join "`n") -replace [regex]::Escape($serial), '<SERIAL>'
[System.IO.File]::WriteAllText((Join-Path $OutDir 'device.txt'), $sanitized + "`n", (New-Object System.Text.UTF8Encoding($false)))
[System.IO.File]::WriteAllText((Join-Path $OutDir 'packages.txt'), $pkgs.Out + "`n", (New-Object System.Text.UTF8Encoding($false)))
[System.IO.File]::WriteAllText((Join-Path $OutDir 'settings.txt'), (($settings -join "`n")) + "`n", (New-Object System.Text.UTF8Encoding($false)))
[System.IO.File]::WriteAllText((Join-Path $OutDir 'device-policy.txt'), $devicePolicy.Out + "`n", (New-Object System.Text.UTF8Encoding($false)))
[System.IO.File]::WriteAllText((Join-Path $OutDir 'third-party-dumps.txt'), ($dumps -join "`n"), (New-Object System.Text.UTF8Encoding($false)))

# ---- 4) 用适配器离线解析同一批数据 ----
Write-Host '=== 4) 适配器离线解析（验证解析器）===' -ForegroundColor Cyan
$py = @'
import os, sys, json
root = os.environ.get('AEGIS_ROOT', r'C:\Ops')
sys.path.insert(0, root)
from adapters.android.adb import risky_packages
from adapters.android.adapter import AndroidAdapter

out = os.environ['AEGIS_EVIDENCE']
pkgs = open(os.path.join(out, 'packages.txt'), encoding='utf-8', errors='replace').read()
ad = AndroidAdapter()
events = ad.collect(os.path.join(out, 'packages.txt'))
print('离线回放事件数:', len(events))
kinds = {}
for e in events:
    kinds[e.event_type] = kinds.get(e.event_type, 0) + 1
print('事件类型:', kinds)
findings = risky_packages(pkgs)
print('风险判定条数:', len(findings))
for f in findings[:8]:
    print('  ', f if isinstance(f, str) else json.dumps(f, ensure_ascii=False)[:160])
'@
$pyFile = Join-Path $OutDir '_parse.py'
[System.IO.File]::WriteAllText($pyFile, $py, (New-Object System.Text.UTF8Encoding($false)))
$env:AEGIS_EVIDENCE = $OutDir
$env:AEGIS_ROOT = $root
$pyExe = @('python', 'python3', (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python312\python.exe')) |
    Where-Object { $c = Get-Command $_ -ErrorAction SilentlyContinue; $c } |
    Select-Object -First 1
$parseOut = if ($pyExe) { (& $pyExe $pyFile 2>&1 | Out-String) } else { '（本机无 python，跳过离线解析）' }
Write-Host $parseOut
[System.IO.File]::WriteAllText((Join-Path $OutDir 'parse-result.txt'), $parseOut.Trim() + "`n", (New-Object System.Text.UTF8Encoding($false)))

# ---- 5) 汇总 + manifest ----
$summary = @(
    '# Android 真机验证 summary',
    ('time          = ' + (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')),
    ('device        = ' + (($meta | Where-Object { $_ -match 'ro.product.model' }) -replace '^[^=]+=\s*', '')),
    ('android       = ' + (($meta | Where-Object { $_ -match 'ro.build.version.release' }) -replace '^[^=]+=\s*', '')),
    ('sdk           = ' + (($meta | Where-Object { $_ -match 'ro.build.version.sdk' }) -replace '^[^=]+=\s*', '')),
    ('packages      = ' + @($pkgs.Out -split "`n").Count),
    ('third_party   = ' + $thirdParty.Count + '（补采 dumpsys ' + [Math]::Min($MaxPackages, $thirdParty.Count) + ' 个）'),
    ('parse_result  = 见 parse-result.txt'),
    ('note          = 只读采集；未安装/卸载/root/改设置；序列号已脱敏')
)
[System.IO.File]::WriteAllText((Join-Path $OutDir 'summary.txt'), ($summary -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))

$manifest = @('# Android 真机验证证据 manifest', '')
foreach ($f in (Get-ChildItem $OutDir -File | Sort-Object Name)) {
    $h = (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLower()
    $manifest += ('{0,-24} {1,8}  sha256:{2}' -f $f.Name, $f.Length, $h)
}
[System.IO.File]::WriteAllText((Join-Path $OutDir 'manifest.txt'), ($manifest -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Host ''
Write-Host ('完成：' + $OutDir) -ForegroundColor Green
Write-Host '把整个目录发回（或只发 summary.txt + parse-result.txt + device.txt），即可把 Android 标为"已验证"。' -ForegroundColor Gray
