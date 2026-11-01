# patch_stage3_m1.ps1 —— 阶段三 M1 收尾：自测用例 + Sysmon 采集配置扩容并热应用
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$done = @()

# ---------- ① 自测用例：R17 / R18 / R19 ----------
$p = 'C:\Ops\computer\Sysmon-Collector.ps1'
$lines = [System.IO.File]::ReadAllLines($p)
$out = New-Object System.Collections.Generic.List[string]
$inserted = $false
for ($i = 0; $i -lt $lines.Count; $i++) {
    $ln = $lines[$i]
    $out.Add($ln)
    if (-not $inserted -and $ln -match "普通注册表写入（不应命中）") {
        $out.Add("        @{ name = '远程线程注入到 lsass（应命中 R17）'; expect = 'R17'; ev = [pscustomobject]@{ TimeCreated = Get-Date; SourceImage = 'C:\Users\u\AppData\Local\Temp\x.exe'; TargetImage = 'C:\Windows\System32\lsass.exe' } },")
        $out.Add("        @{ name = '可疑进程读取 lsass（应命中 R18）'; expect = 'R18'; ev = [pscustomobject]@{ TimeCreated = Get-Date; SourceImage = 'C:\Users\u\a.exe'; TargetImage = 'C:\Windows\System32\lsass.exe'; GrantedAccess = '0x1410' } },")
        $out.Add("        @{ name = '进程映像被替换（应命中 R19）'; expect = 'R19'; ev = [pscustomobject]@{ TimeCreated = Get-Date; Image = 'C:\Windows\explorer.exe'; TamperType = 'Image is replaced' } },")
        $out.Add("        @{ name = '系统组件访问 lsass（不应命中）'; expect = ''; ev = [pscustomobject]@{ TimeCreated = Get-Date; SourceImage = 'C:\Windows\System32\svchost.exe'; TargetImage = 'C:\Windows\System32\lsass.exe'; GrantedAccess = '0x1410' } },")
        $inserted = $true
    }
}
if (-not $inserted) { throw '自测用例插入失败' }
[System.IO.File]::WriteAllLines($p, $out, $utf8Bom)
$done += '自测用例 R17-R19'

# ---------- ② Sysmon 配置扩容：8 / 10(lsass) / 25 ----------
$cfg = 'C:\Ops\tools\sysmon\aegis-sysmon.xml'
$c = [System.IO.File]::ReadAllText($cfg)
if ($c -notmatch 'CreateRemoteThread') {
    $add = @'
    <CreateRemoteThread onmatch="include" />
    <ProcessAccess onmatch="include">
      <TargetImage condition="is">C:\Windows\system32\lsass.exe</TargetImage>
    </ProcessAccess>
    <ProcessTampering onmatch="include" />
'@
    $c = $c.Replace('  </EventFiltering>', $add + '  </EventFiltering>')
    [System.IO.File]::WriteAllText($cfg, $c, $utf8Bom)
    $done += 'Sysmon 配置'
}

# ---------- ③ 热应用配置 ----------
$exe = 'C:\Ops\tools\sysmon\Sysmon64.exe'
if (Test-Path $exe) {
    $r = (& $exe -c $cfg 2>&1) | Out-String
    $done += 'Sysmon 配置热应用'
    Write-Output ('  应用输出: ' + (($r -split "`n" | Where-Object { $_.Trim() } | Select-Object -Last 2) -join ' '))
}

Write-Output ('已应用: ' + ($done -join '; '))

$err = @()
$null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$err)
if ($err.Count -eq 0) { Write-Output '语法: OK' }
else { Write-Output ('语法错误: ' + (($err | Select-Object -First 2 | ForEach-Object { $_.Message + ' @L' + $_.Extent.StartLineNumber }) -join ' | ')); exit 1 }
