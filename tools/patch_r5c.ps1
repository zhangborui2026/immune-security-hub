# patch_r5c.ps1 —— ① R5 增加路径白名单 ② 修正自测样例（Temp 放行 / Startup 仍告警）
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$p = 'C:\Ops\computer\Sysmon-Collector.ps1'
$lines = [System.IO.File]::ReadAllLines($p)
$out = New-Object System.Collections.Generic.List[string]
$patchedR5 = $false
$patchedTest = $false

for ($i = 0; $i -lt $lines.Count; $i++) {
    $ln = $lines[$i]

    # ① R5 返回行（含 Roaming 与 return [bool]）
    if (-not $patchedR5 -and $ln -match 'return \[bool\]' -and $ln -match 'Roaming') {
        $ind = ($ln -replace '^(\s*).*$', '$1')
        $out.Add($ind + '# 上下文白名单：开发者临时/下载目录不视为敏感落盘（见文件顶部 $script:R5ExcludePaths）')
        $out.Add($ind + 'foreach ($ex in $script:R5ExcludePaths) {')
        $out.Add($ind + '    if ($t.StartsWith($ex, [System.StringComparison]::OrdinalIgnoreCase)) { return $false }')
        $out.Add($ind + '}')
        $out.Add($ind + '# Startup / Tasks / Roaming 属执行链关键位置，保持零容忍')
        $out.Add($ind + "return [bool]`$t -match '(?i)((^|\\\\)(Startup|Tasks)\\\\|\\AppData\\Roaming\\\\)'")
        $patchedR5 = $true
        continue
    }

    # ② 自测：把 Temp 落盘样例改为 Startup（Temp 已被白名单放行）
    if (-not $patchedTest -and $ln -match "Temp 落盘 exe") {
        $out.Add("        @{ name = 'Startup 目录落盘 exe（应命中 R5）'; expect = 'R5'; ev = [pscustomobject]@{ TimeCreated = Get-Date; TargetFilename = 'C:\Users\u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.exe' } },")
        $out.Add("        @{ name = '开发机 Temp 落盘（应被上下文白名单放行）'; expect = ''; ev = [pscustomobject]@{ TimeCreated = Get-Date; TargetFilename = 'D:\Temp\build\a.exe' } },")
        $patchedTest = $true
        continue
    }

    $out.Add($ln)
}

if (-not $patchedR5) { throw 'R5 返回行未找到' }
if (-not $patchedTest) { throw '自测样例未找到' }

[System.IO.File]::WriteAllLines($p, $out, $utf8Bom)
Write-Output 'R5 白名单与自测样例均已更新'

$err = @()
$null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$err)
if ($err.Count -eq 0) { Write-Output '语法: OK' }
else {
    Write-Output ('语法错误: ' + (($err | Select-Object -First 2 | ForEach-Object { $_.Message + ' @L' + $_.Extent.StartLineNumber }) -join ' | '))
    exit 1
}
