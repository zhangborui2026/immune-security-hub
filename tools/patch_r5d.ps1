# patch_r5d.ps1 —— 速率限制维度对齐：优先按父进程聚合，其次按目标文件
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$p = 'C:\Ops\computer\Sysmon-Collector.ps1'
$t = [System.IO.File]::ReadAllText($p)

$old = @'
    $key = if ($Alert.rule -eq 'R5' -and $Alert.target) {
        'R5|' + $Alert.target
    } elseif ($Alert.parent) {
        $Alert.rule + '|' + $Alert.parent
    } else {
        $Alert.rule + '|' + $Alert.image
    }
'@

$new = @'
    # 维度优先级：父进程（同一程序的大量落盘 = 正常构建/解压） > 目标文件 > 映像
    $key = if ($Alert.parent) {
        $Alert.rule + '|parent:' + $Alert.parent
    } elseif ($Alert.target) {
        $Alert.rule + '|target:' + $Alert.target
    } else {
        $Alert.rule + '|image:' + $Alert.image
    }
'@

if ($t.Contains($old)) {
    $t = $t.Replace($old, $new)
    [System.IO.File]::WriteAllText($p, $t, $utf8Bom)
    Write-Output '速率限制维度已调整为「父进程优先」'
} else {
    Write-Output '⚠ 未匹配到 key 计算块，跳过'
}

$err = @()
$null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$err)
if ($err.Count -eq 0) { Write-Output '语法: OK' } else { Write-Output ('语法错误: ' + $err[0].Message) }
