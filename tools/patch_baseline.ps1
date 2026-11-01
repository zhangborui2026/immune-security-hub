# patch_baseline.ps1 —— 修正基线脚本的"单事件耗时"分母（改用检测器自报的采集条数）
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$p = 'C:\Ops\computer\Test-AegisBaseline.ps1'
$t = [System.IO.File]::ReadAllText($p)

$old1 = '$null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector -Once -Minutes $Minutes -Quiet 2>&1'
$new1 = '$collectorOut = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $collector -Once -Minutes $Minutes 2>&1) | Out-String'

$old2 = '$processed = [Math]::Max(0, $after - $before)'
$new2 = '$processed = if ($collectorOut -match ''采集 (\d+) 条事件'') { [int]$matches[1] } else { [Math]::Max(0, $after - $before) }'

$n = 0
if ($t.Contains($old1)) { $t = $t.Replace($old1, $new1); $n++ }
if ($t.Contains($old2)) { $t = $t.Replace($old2, $new2); $n++ }

[System.IO.File]::WriteAllText($p, $t, $utf8Bom)
Write-Output ("已修正 $n 处")

$err = @()
$null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$err)
if ($err.Count -eq 0) { Write-Output '语法: OK' } else { Write-Output ('语法错误: ' + $err[0].Message) }
