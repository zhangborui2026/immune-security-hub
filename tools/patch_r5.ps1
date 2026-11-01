# patch_r5.ps1 —— R5 上下文降噪：
#   ① 开发者临时目录白名单（写入这些目录不算敏感落盘）
#   ② 速率限制：同一目标或同一父进程，5 分钟内 R5 命中超过 10 次即静默（只留一条汇总）
# 用法: powershell -NoProfile -ExecutionPolicy Bypass -File patch_r5.ps1

$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$p = 'C:\Ops\computer\Sysmon-Collector.ps1'
$t = [System.IO.File]::ReadAllText($p)
$changed = @()

# ---------- 1) 在规则块前插入 R5 排除路径配置 ----------
if (-not $t.Contains('R5ExcludePaths')) {
    $cfg = @'
# ── R5 上下文白名单（降噪关键）──────────────────────────────────────────────
# 为什么需要：开发机上的编译、解压、下载、IDE 临时文件会持续往 %TEMP% 落盘可执行文件，
# 若一律告警，10 分钟就能刷出几十条噪声（实测误报率约 89%），真正的恶意落盘反而被淹没。
# 处理原则：只对"开发者高噪声目录"做放行，对执行链关键位置（Startup / Tasks）保持零容忍。
$script:R5ExcludePaths = @(
    $env:TEMP,                                  # 当前用户临时目录（实测 D:\Temp）
    $env:TMP,
    'C:\Windows\Temp',                          # 系统临时目录（PowerShell 运行时使用）
    "$env:LOCALAPPDATA\Temp",
    "$env:LOCALAPPDATA\Microsoft\Windows\INetCache",
    "$env:LOCALAPPDATA\Packages",               # UWP 应用缓存
    "$env:USERPROFILE\Downloads",               # 浏览器下载目录（开发机常见安装包）
    'C:\Ops\tools',                             # 本项目自带工具（NSSM / Sysmon 等）
    'C:\Ops\web\data'
) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') + '\' } | Select-Object -Unique

# ── 速率限制（防止同一行为刷屏）─────────────────────────────────────────────
# 同一维度（目标文件 / 父进程）在窗口内命中超过阈值后自动静默，只保留一条汇总记录。
$script:RateWindowMinutes = 5
$script:RateThreshold = 10
$script:RateState = @{}
$script:RateMuted = @{}

'@
    $anchor = '# ── 检测规则（明文正则，便于审计与维护）'
    $t = $t.Replace($anchor, $cfg + $anchor)
    $changed += 'R5 白名单与速率限制配置'
}

# ---------- 2) R5 规则内增加路径白名单判断 ----------
$oldR5 = "            return [bool](`$t -match '(?i)(\\\\Startup\\\\|\\\\Tasks\\\\|\\\\Temp\\\\|\\\\Downloads\\\\|\\\\AppData\\\\Roaming\\\\)')"
$newR5 = @'
            # 上下文白名单：开发者临时目录/下载目录不视为敏感落盘
            foreach ($ex in $script:R5ExcludePaths) {
                if ($t.StartsWith($ex, [System.StringComparison]::OrdinalIgnoreCase)) { return $false }
            }
            # Startup / Tasks 为执行链关键位置，保持零容忍
            return [bool]($t -match '(?i)(\\Startup\\|\\Tasks\\|\\AppData\\Roaming\\)')
'@
if ($t.Contains($oldR5)) {
    $t = $t.Replace($oldR5, $newR5)
    $changed += 'R5 路径白名单判定'
} else {
    Write-Output '⚠ 未匹配到 R5 的返回语句，跳过（需手工确认）'
}

# ---------- 3) Write-Alert 前置速率限制 ----------
if (-not $t.Contains('function Test-RateLimited')) {
    $rl = @'
# ---------------------------------------------------------------- 速率限制
function Test-RateLimited {
    <#
      返回 $true 表示本条告警应被抑制。
      维度：R5 用 TargetFilename；其他规则用 父进程+映像，避免同一行为的重复事件刷屏。
    #>
    param($Alert)

    if (-not $Alert) { return $false }
    if ($Alert.level -eq 'low') { return $false }     # 低危本身不刷屏

    $key = if ($Alert.rule -eq 'R5' -and $Alert.target) {
        'R5|' + $Alert.target
    } elseif ($Alert.parent) {
        $Alert.rule + '|' + $Alert.parent
    } else {
        $Alert.rule + '|' + $Alert.image
    }

    $now = Get-Date
    if (-not $script:RateState.ContainsKey($key)) { $script:RateState[$key] = New-Object System.Collections.ArrayList }

    $bucket = $script:RateState[$key]
    for ($i = $bucket.Count - 1; $i -ge 0; $i--) {
        if (($now - $bucket[$i]).TotalMinutes -gt $script:RateWindowMinutes) { $bucket.RemoveAt($i) }
    }
    [void]$bucket.Add($now)

    if ($bucket.Count -gt $script:RateThreshold) {
        $script:Stats.rateLimited++
        if (-not $script:RateMuted.ContainsKey($key)) {
            $script:RateMuted[$key] = $true
            $summary = $Alert | Select-Object -First 1
            $summary.level = 'low'
            $summary.ruleName = $summary.ruleName + '（已进入静默模式）'
            $summary.detail = ('同一维度 ' + $script:RateWindowMinutes + ' 分钟内命中超过 ' + $script:RateThreshold + ' 次，判定为正常开发行为，转入静默')
            $script:RateMuted[$key + '|ts'] = $now
            return @{ mute = $false; summary = $summary }
        }
        return @{ mute = $true; summary = $null }
    }
    return @{ mute = $false; summary = $null }
}

'@
    $t = $t.Replace('function Write-Alert {', $rl + 'function Write-Alert {')
    $changed += 'Test-RateLimited 函数'
}

# Write-Alert 内部接入
if (-not $t.Contains('$rateCheck = Test-RateLimited')) {
    $oldBody = @'
function Write-Alert {
    param($Alert)
    $dir = Split-Path -Parent $OutFile
'@
    $newBody = @'
function Write-Alert {
    param($Alert)

    # 速率限制：同一维度超阈值后抑制重复告警，仅保留一条汇总
    $rateCheck = Test-RateLimited -Alert $Alert
    if ($rateCheck -is [hashtable]) {
        if ($rateCheck.mute) { return }
        if ($rateCheck.summary) { $Alert = $rateCheck.summary }
    }

    $dir = Split-Path -Parent $OutFile
'@
    if ($t.Contains($oldBody)) {
        $t = $t.Replace($oldBody, $newBody)
        $changed += 'Write-Alert 接入速率限制'
    } else {
        Write-Output '⚠ 未匹配到 Write-Alert 头部，跳过'
    }
}

# ---------- 4) Stats 增加计数 ----------
if (-not $t.Contains('rateLimited = 0')) {
    $t = $t.Replace(
        '$script:Stats = [ordered]@{ collected = 0; matched = 0; suppressed = 0; elapsedMs = 0 }',
        '$script:Stats = [ordered]@{ collected = 0; matched = 0; suppressed = 0; rateLimited = 0; elapsedMs = 0 }')
    $changed += 'Stats 计数'
}

if (-not $t.Contains('速率抑制')) {
    $t = $t.Replace(
        'Write-Host ("统计：采集 {0} 条事件 / 命中 {1} 条告警 / 白名单压制 {2} 条 / 耗时 {3} ms" -f `
            $script:Stats.collected, $script:Stats.matched, $script:Stats.suppressed, $script:Stats.elapsedMs) -ForegroundColor Cyan',
        'Write-Host ("统计：采集 {0} 条事件 / 命中 {1} 条告警 / 白名单压制 {2} 条 / 速率抑制 {3} 条 / 耗时 {4} ms" -f `
            $script:Stats.collected, $script:Stats.matched, $script:Stats.suppressed, $script:Stats.rateLimited, $script:Stats.elapsedMs) -ForegroundColor Cyan')
    $changed += 'Stats 输出'
}

[System.IO.File]::WriteAllText($p, $t, $utf8Bom)
Write-Output ('已应用: ' + ($changed -join '; '))

$err = @()
$null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$err)
if ($err.Count -eq 0) { Write-Output '语法: OK' }
else {
    Write-Output ('语法错误: ' + (($err | Select-Object -First 3 | ForEach-Object { $_.Message + ' @L' + $_.Extent.StartLineNumber }) -join ' | '))
    exit 1
}
