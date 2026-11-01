# patch_sbom_exclude.ps1 —— 修正 New-Sbom.ps1：排除生成物（sbom.json 自身、docs/ci 报告）
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$p = 'C:\Ops\tools\New-Sbom.ps1'
$raw = [System.IO.File]::ReadAllText($p)
$t = $raw -replace "`r`n", "`n"
$done = @()

# ① 生成循环里插入排除
$anchor = 'foreach ($rel in $files) {'
if ($t.Contains($anchor) -and -not $t.Contains('$relNorm')) {
    $t = $t.Replace($anchor, @'
foreach ($rel in $files) {
            # 排除生成物：清单自身写入后哈希会变；docs/ci 报告每次运行都不同
            $relNorm = ($rel -replace '\\', '/')
            if ($relNorm -eq 'sbom.json' -or $relNorm -like 'docs/ci/*') { continue }
'@)
    $done += '生成排除'
}

# ② 比对：清单外新增排除生成物
$patterns = @(
    '$added = @($current | Where-Object { ($_ -replace ''\\'', ''/'') -notin $known })',
    '$added = @($current | Where-Object { $p = $_ -replace ''\\'', ''/''; $p -notin $known -and $p -ne ''sbom.json'' -and $p -notlike ''docs/ci/*'' })'
)
$newAdded = '$added = @($current | Where-Object { $p = $_ -replace ''\\'', ''/''; $p -notin $known -and $p -ne ''sbom.json'' -and $p -notlike ''docs/ci/*'' })'
if (-not $t.Contains($newAdded)) {
    foreach ($pat in $patterns) {
        if ($t.Contains($pat)) { $t = $t.Replace($pat, $newAdded); $done += '比对排除'; break }
    }
}

# ③ 比对：已知项校验时跳过生成物（若清单里历史遗留了也忽略）
if (-not $t.Contains('if ($e.path -like ''docs/ci/*'')')) {
    $old2 = 'foreach ($e in $sbom.files) {'
    if ($t.Contains($old2)) {
        $t = $t.Replace($old2, @'
foreach ($e in $sbom.files) {
            if ($e.path -like 'docs/ci/*' -or $e.path -eq 'sbom.json') { continue }
'@)
        $done += '已知项跳过'
    }
}

[System.IO.File]::WriteAllText($p, ($t -replace "`n", "`r`n"), $utf8Bom)
Write-Output ('已应用: ' + ($done -join '; '))

$err = @()
$null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$err)
if ($err.Count -eq 0) { Write-Output '语法: OK' } else { Write-Output ('语法错误: ' + $err[0].Message); exit 1 }
