#Requires -Version 5.1
<#
.SYNOPSIS
    P0-A / P1-A 自动验收：任务健康、7 天归档覆盖、manifest 校验、锚点 HMAC/单调性。
.DESCRIPTION
    只读检查，不修改归档/锚点；输出 JSON + Markdown 到 C:\Logs\acceptance。
    状态：
      PASS    任务健康、归档覆盖 >=7 天、manifest 一致、锚点签名/单调；
      PENDING 运行正常但 7 天尚未到（或 OSS 尚未配置）；
      FAIL    任务失败、归档/manifest/锚点异常。
.NOTES
    任务：AegisAcceptanceCheck（每天 09:00，Administrator/S4U）。
#>
[CmdletBinding()]
param(
    [string]$ArchiveRoot = 'C:\Logs\archive\aegis',
    [string]$AnchorDir = 'C:\Logs\anchors',
    [string]$KeyFile = 'C:\Logs\aegis-anchor.key',
    [string]$OutDir = 'C:\Logs\acceptance',
    [int]$MinDays = 7,
    [int]$MaxTaskAgeHours = 3
)
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmm'
$mdPath = Join-Path $OutDir ('archive-acceptance-' + $stamp + '.md')
$jsonPath = Join-Path $OutDir ('archive-acceptance-' + $stamp + '.json')
$fail = New-Object System.Collections.ArrayList
$warn = New-Object System.Collections.ArrayList
$lines = New-Object System.Collections.ArrayList
function Add-Line([string]$s) { [void]$lines.Add($s) }
function Add-Fail([string]$s) { [void]$fail.Add($s) }
function Add-Warn([string]$s) { [void]$warn.Add($s) }

Add-Line ('# Aegis 归档/锚点自动验收 ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
Add-Line ''

# 1. 任务健康
Add-Line '## 1. 任务健康'
foreach ($n in @('AegisAnchorSync', 'AegisLogArchive')) {
    $t = Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue
    if (-not $t) { Add-Fail ('任务不存在: ' + $n); Add-Line ('- FAIL ' + $n + ': 不存在'); continue }
    $i = Get-ScheduledTaskInfo -TaskName $n -ErrorAction SilentlyContinue
    $last = $i.LastRunTime
    $age = if ($last) { ((Get-Date) - $last).TotalHours } else { 9999 }
    $ok = ($i.LastTaskResult -eq 0 -and $age -le $MaxTaskAgeHours -and $t.State -eq 'Ready')
    $line = '- {0} {1}: state={2} last={3} result=0x{4:X} age={5:N1}h' -f ($(if ($ok) { 'PASS' } else { 'FAIL' })), $n, $t.State, $last, $i.LastTaskResult, $age
    Add-Line $line
    if (-not $ok) { Add-Fail ($n + ' 任务不健康') }
}
Add-Line ''

# 2. 归档覆盖
Add-Line '## 2. 归档覆盖'
$gz = @(Get-ChildItem $ArchiveRoot -File -Filter '*.gz' -ErrorAction SilentlyContinue)
$dates = @()
foreach ($f in $gz) {
    if ($f.BaseName -match '(\d{8})$') { $dates += $Matches[1] }
}
$unique = @($dates | Sort-Object -Unique)
$auditDays = @($gz | Where-Object { $_.BaseName -like 'audit-*' -and $_.BaseName -match '(\d{8})$' } | ForEach-Object { $Matches[1] } | Sort-Object -Unique)
$canaryDays = @($gz | Where-Object { $_.BaseName -like 'opencanary-*' -and $_.BaseName -match '(\d{8})$' } | ForEach-Object { $Matches[1] } | Sort-Object -Unique)
Add-Line ('- 归档天数: {0} / {1}（audit {2} 天 / opencanary {3} 天）' -f $unique.Count, $MinDays, $auditDays.Count, $canaryDays.Count)
Add-Line ('- 文件数: {0}，总大小: {1:N1} MB' -f $gz.Count, (($gz | Measure-Object Length -Sum).Sum / 1MB))
if ($gz.Count -eq 0) { Add-Fail '没有归档文件' }
if ($unique.Count -lt $MinDays) {
    Add-Warn ('归档覆盖 {0}/{1} 天，尚未到 7 天' -f $unique.Count, $MinDays)
} elseif ($auditDays.Count -lt $MinDays -or $canaryDays.Count -lt $MinDays) {
    Add-Warn ('audit/opencanary 覆盖不齐: {0}/{1}' -f $auditDays.Count, $canaryDays.Count)
}
# 最新归档时间
$newest = $gz | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($newest) {
    $age = ((Get-Date) - $newest.LastWriteTime).TotalHours
    Add-Line ('- 最新归档: {0}（{1:N1}h 前）' -f $newest.Name, $age)
    if ($age -gt $MaxTaskAgeHours) { Add-Fail ('最新归档超过 {0}h 未更新' -f $MaxTaskAgeHours) }
}
Add-Line ''

# 3. manifest 校验
Add-Line '## 3. manifest 校验'
$manifests = @(Get-ChildItem $ArchiveRoot -File -Filter 'manifest-*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
if ($manifests.Count -eq 0) { Add-Warn '无 manifest' }
else {
    $m = $manifests[0]
    $bad = 0
    foreach ($row in Get-Content $m.FullName -Encoding UTF8) {
        $parts = $row -split '\s+'
        if ($parts.Count -lt 3) { continue }
        $file = Join-Path $ArchiveRoot $parts[0]
        if (-not (Test-Path $file)) { $bad++; continue }
        $h = (Get-FileHash $file -Algorithm SHA256).Hash
        if ($h -ne $parts[-1]) { $bad++ }
    }
    Add-Line ('- {0}: {1} 个文件，哈希不一致 {2}' -f $m.Name, (@(Get-Content $m.FullName).Count), $bad)
    if ($bad -gt 0) { Add-Fail 'manifest 哈希不一致' }
}
Add-Line ''

# 4. 锚点校验
Add-Line '## 4. 锚点校验'
$anchorFile = Join-Path $AnchorDir 'ai-cap-anchor.jsonl'
if (-not (Test-Path $anchorFile)) { Add-Fail '锚点文件不存在' }
else {
    $raw = @(Get-Content $anchorFile -Encoding UTF8 | Where-Object { $_.Trim() })
    $anchors = @()
    foreach ($r in $raw) { try { $anchors += ($r | ConvertFrom-Json) } catch { } }
    Add-Line ('- 锚点条数: {0}' -f $anchors.Count)
    if ($anchors.Count -eq 0) { Add-Fail '锚点为空' }
    else {
        $last = $anchors[-1]
        $age = ((Get-Date) - [datetime]$last.ts_anchor).TotalHours
        Add-Line ('- 最新: seq={0} ts={1} age={2:N1}h head={3}…' -f $last.seq, $last.ts_anchor, $age, ([string]$last.chain_head).Substring(0, [Math]::Min(16, ([string]$last.chain_head).Length)))
        if ($age -gt $MaxTaskAgeHours) { Add-Fail ('锚点超过 {0}h 未更新' -f $MaxTaskAgeHours) }
        $prevSeq = -1
        foreach ($a in $anchors) {
            if ([int64]$a.seq -lt $prevSeq) { Add-Fail ('锚点 seq 回退: ' + $a.seq); break }
            $prevSeq = [int64]$a.seq
            if ($a.status -eq 'ALERT') { Add-Fail ('锚点告警: ' + $a.reason + ' seq=' + $a.seq) }
        }
        $key = $null
        if (Test-Path $KeyFile) { $key = [System.IO.File]::ReadAllBytes($KeyFile) }
        if (-not $key) { Add-Warn '锚点密钥缺失，无法验签' }
        else {
            $badSig = 0
            foreach ($a in $anchors) {
                $payload = ('{0}|{1}|{2}' -f $a.seq, $a.ts_source, $a.chain_head)
                $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$key)
                $calc = ([System.BitConverter]::ToString($hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($payload)))).Replace('-', '').ToLowerInvariant()
                $hmac.Dispose()
                if ($calc -ne [string]$a.hmac) { $badSig++ }
            }
            Add-Line ('- HMAC 验签失败: {0}' -f $badSig)
            if ($badSig -gt 0) { Add-Fail '锚点 HMAC 校验失败' }
        }
    }
}
Add-Line ''

# 5. OSS P1-B
Add-Line '## 5. OSS P1-B'
$ossNames = 'AEGIS_OSS_ENDPOINT', 'AEGIS_OSS_BUCKET', 'AEGIS_OSS_ACCESS_KEY_ID', 'AEGIS_OSS_ACCESS_KEY_SECRET'
$ossMissing = @($ossNames | Where-Object { -not [Environment]::GetEnvironmentVariable($_, 'Machine') -and -not [Environment]::GetEnvironmentVariable($_, 'User') -and -not [Environment]::GetEnvironmentVariable($_, 'Process') })
if ($ossMissing.Count -gt 0) {
    Add-Warn ('OSS 未配置: 缺少 ' + ($ossMissing -join ','))
    Add-Line '- PENDING OSS 未配置'
} else {
    $ossLog = Join-Path $AnchorDir 'oss-sync.log'
    if (-not (Test-Path $ossLog)) { Add-Warn 'OSS 已配置但没有上传日志'; Add-Line '- PENDING 无上传日志' }
    else {
        $lastOss = Get-Content $ossLog -Tail 1 -Encoding UTF8 -ErrorAction SilentlyContinue
        Add-Line ('- 最新 OSS 日志: ' + $lastOss)
        if ($lastOss -notmatch '"ok": true|uploaded') { Add-Fail 'OSS 最近上传未成功' }
    }
}
Add-Line ''

# 6. 结论
$status = if ($fail.Count -gt 0) { 'FAIL' } elseif ($warn.Count -gt 0) { 'PENDING' } else { 'PASS' }
Add-Line ('## 结论: **' + $status + '**')
if ($fail.Count) { Add-Line ('- 失败: ' + ($fail -join '；')) }
if ($warn.Count) { Add-Line ('- 待完成: ' + ($warn -join '；')) }
$lines -join "`n" | Set-Content -LiteralPath $mdPath -Encoding UTF8
[ordered]@{
    ts = (Get-Date).ToString('o')
    status = $status
    fails = @($fail)
    warnings = @($warn)
    archive_days = $unique.Count
    audit_days = $auditDays.Count
    opencanary_days = $canaryDays.Count
    archive_files = $gz.Count
    report_md = $mdPath
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
Write-Host ('验收: ' + $status + ' -> ' + $mdPath)
exit 0
