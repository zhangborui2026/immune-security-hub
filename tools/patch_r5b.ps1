# patch_r5b.ps1 —— 给 R5 规则插入路径白名单判断（修正转义导致的失配）
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$p = 'C:\Ops\computer\Sysmon-Collector.ps1'
$lines = [System.IO.File]::ReadAllLines($p)

# 定位 R5 的返回行（含 Startup 且含 Temp 的那一条）
$idx = -1
for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match 'Startup' -and $lines[$i] -match 'AppData\\Roaming' -and $lines[$i] -match 'return \[bool\]') {
        $idx = $i
        break
    }
}
if ($idx -lt 0) { throw '未找到 R5 返回行' }
Write-Output ('定位到第 ' + ($idx + 1) + ' 行')

$indent = '            '
$newBlock = @(
    ($indent + '# 上下文白名单：开发者临时/下载目录不视为敏感落盘（详见文件顶部 R5ExcludePaths）'),
    ($indent + 'foreach ($ex in $script:R5ExcludePaths) {'),
    ($indent + '    if ($t.StartsWith($ex, [System.StringComparison]::OrdinalIgnoreCase)) { return $false }'),
    ($indent + '}'),
    ($indent + '# Startup / Tasks / Roaming 属执行链关键位置，保持零容忍'),
    ($indent + "return [bool]`$t -match '(?i)(\\Startup\\|\\Tasks\\|\\AppData\\Roaming\\)'")
)

$new = New-Object System.Collections.Generic.List[string]
for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($i -eq $idx) { $new.AddRange([string[]]$newBlock) }
    else { $new.Add($lines[$i]) }
}
[System.IO.File]::WriteAllLines($p, $new, $utf8Bom)
Write-Output '已插入 R5 路径白名单判断'

$err = @()
$null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$err)
if ($err.Count -eq 0) { Write-Output '语法: OK' }
else {
    Write-Output ('语法错误: ' + (($err | Select-Object -First 3 | ForEach-Object { $_.Message + ' @L' + $_.Extent.StartLineNumber }) -join ' | '))
    exit 1
}
