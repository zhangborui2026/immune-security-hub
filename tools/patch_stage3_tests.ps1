# patch_stage3_tests.ps1 —— 为 R17–R19 增加 Pester 用例
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$p = 'C:\Ops\tests\Sysmon-Collector.Tests.ps1'
$t = [System.IO.File]::ReadAllText($p)

if ($t -notmatch 'R17：远程线程注入') {
    $add = @'

Describe '注入与篡改检测（R17–R19）' {

    It 'R17：临时目录进程向 lsass 注入远程线程应命中' {
        $ev = New-Ev -Image 'C:\Users\u\AppData\Local\Temp\x.exe'
        Add-Member -InputObject $ev -NotePropertyName SourceImage -NotePropertyValue 'C:\Users\u\AppData\Local\Temp\x.exe' -Force
        Add-Member -InputObject $ev -NotePropertyName TargetImage -NotePropertyValue 'C:\Windows\System32\lsass.exe' -Force
        ((Get-RuleIds $ev $noImmune) -contains 'R17') | Should Be $true
    }

    It 'R17：系统组件之间不告警' {
        $ev = New-Ev -Image 'C:\Windows\System32\svchost.exe'
        Add-Member -InputObject $ev -NotePropertyName SourceImage -NotePropertyValue 'C:\Windows\System32\svchost.exe' -Force
        Add-Member -InputObject $ev -NotePropertyName TargetImage -NotePropertyValue 'C:\Windows\System32\svchost.exe' -Force
        ((Get-RuleIds $ev $noImmune) -notcontains 'R17') | Should Be $true
    }

    It 'R18：非系统进程读取 lsass 内存应命中' {
        $ev = New-Ev -Image 'C:\Users\u\a.exe'
        Add-Member -InputObject $ev -NotePropertyName SourceImage -NotePropertyValue 'C:\Users\u\a.exe' -Force
        Add-Member -InputObject $ev -NotePropertyName TargetImage -NotePropertyValue 'C:\Windows\System32\lsass.exe' -Force
        Add-Member -InputObject $ev -NotePropertyName GrantedAccess -NotePropertyValue '0x1410' -Force
        ((Get-RuleIds $ev $noImmune) -contains 'R18') | Should Be $true
    }

    It 'R18：系统服务访问 lsass 不告警' {
        $ev = New-Ev -Image 'C:\Windows\System32\svchost.exe'
        Add-Member -InputObject $ev -NotePropertyName SourceImage -NotePropertyValue 'C:\Windows\System32\svchost.exe' -Force
        Add-Member -InputObject $ev -NotePropertyName TargetImage -NotePropertyValue 'C:\Windows\System32\lsass.exe' -Force
        Add-Member -InputObject $ev -NotePropertyName GrantedAccess -NotePropertyValue '0x1410' -Force
        ((Get-RuleIds $ev $noImmune) -notcontains 'R18') | Should Be $true
    }

    It 'R19：进程映像被替换应命中' {
        $ev = New-Ev -Image 'C:\Windows\explorer.exe'
        Add-Member -InputObject $ev -NotePropertyName TamperType -NotePropertyValue 'Image is replaced' -Force
        ((Get-RuleIds $ev $noImmune) -contains 'R19') | Should Be $true
    }

    It 'R19：普通进程创建不告警' {
        $ev = New-Ev -Image 'C:\Windows\System32\notepad.exe'
        Add-Member -InputObject $ev -NotePropertyName TamperType -NotePropertyValue '' -Force
        ((Get-RuleIds $ev $noImmune) -notcontains 'R19') | Should Be $true
    }
}
'@
    $t = $t.TrimEnd() + "`r`n" + $add + "`r`n"
    [System.IO.File]::WriteAllText($p, $t, $utf8Bom)
    Write-Output '已追加 R17-R19 的 6 个 Pester 用例'
} else { Write-Output '已存在，跳过' }

$err = @()
$null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$err)
if ($err.Count -eq 0) { Write-Output '语法: OK' } else { Write-Output ('语法错误: ' + ($err[0].Message + ' @L' + $err[0].Extent.StartLineNumber)); exit 1 }
