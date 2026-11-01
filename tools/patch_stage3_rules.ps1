# patch_stage3_rules.ps1 —— 阶段三（M1）：扩展 Sysmon 事件类型 + 新增注入/篡改检测规则 R17–R19
#   ① 采集 EventID 8 (CreateRemoteThread) / 10 (ProcessAccess→lsass) / 25 (ProcessTampering)
#   ② 事件标准化新增字段：SourceImage / TargetImage / GrantedAccess / CallTrace / TamperType
#   ③ 新增规则：
#        R17 远程线程注入   T1055.002
#        R18 lsass 内存读取 T1003.001
#        R19 进程篡改       T1055.012
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$p = 'C:\Ops\computer\Sysmon-Collector.ps1'
$t = [System.IO.File]::ReadAllText($p)
$done = @()

# ---------- ① 事件标准化：补充字段 ----------
$oldFields = @'
        TargetFilename  = $h['TargetFilename']
        TargetObject    = $h['TargetObject']
'@
$newFields = @'
        TargetFilename  = $h['TargetFilename']
        TargetObject    = $h['TargetObject']
        SourceImage     = $h['SourceImage']
        TargetImage     = $h['TargetImage']
        GrantedAccess   = $h['GrantedAccess']
        CallTrace       = $h['CallTrace']
        TamperType      = $h['Type']
'@
if ($t.Contains($oldFields)) { $t = $t.Replace($oldFields, $newFields); $done += '事件字段' }

# ---------- ② 新增 R17–R19 规则（插在数组闭合 ) 之前）----------
if (-not $t.Contains("id = 'R17'")) {
    $lines = $t -split "`r?`n"
    $out = New-Object System.Collections.Generic.List[string]
    $inserted = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $ln = $lines[$i]
        if (-not $inserted -and $ln -match '^\)\s*$' -and $out.Count -gt 0 -and ($out[$out.Count - 1] -match '^\s*\}\s*,?\s*$')) {
            $block = @'
    @{
        id = 'R17'; level = 'high'; technique = 'T1055.002'
        name = '远程线程注入'
        test = {
            param($e)
            $src = [string]$e.SourceImage
            $tgt = [string]$e.TargetImage
            if (-not $src -or -not $tgt) { return $false }
            # 排除"同映像自注入"与系统调试类场景
            if ($src -ieq $tgt) { return $false }
            if ($src -match '(?i)\\(System32|SysWOW64)\\(csrss|services|lsass|smss|wininit|svchost)\.exe$') { return $false }
            # 目标为高价值进程或来源为临时目录，视为高危
            $highValue = $tgt -match '(?i)\\(lsass|winlogon|services|csrss)\.exe$'
            $fromTemp = $src -match '(?i)(\\Temp\\|\\Downloads\\|\\AppData\\Local\\Temp\\)'
            return [bool]($highValue -or $fromTemp)
        }
        detail = { param($e) "远程线程：$([System.IO.Path]::GetFileName($e.SourceImage)) → $([System.IO.Path]::GetFileName($e.TargetImage))" }
    },
    @{
        id = 'R18'; level = 'high'; technique = 'T1003.001'
        name = 'lsass 内存访问'
        test = {
            param($e)
            $tgt = [string]$e.TargetImage
            if (-not $tgt) { return $false }
            if ($tgt -notmatch '(?i)\\lsass\.exe$') { return $false }
            $src = [string]$e.SourceImage
            # 系统组件对 lsass 的正常访问放行
            if ($src -match '(?i)\\(System32|SysWOW64)\\(svchost|MsMpEng|csrss|services|wininit|lsm|wmiprvse)\.exe$') { return $false }
            if ($src -match '(?i)\\Windows Defender\\') { return $false }
            $acc = [string]$e.GrantedAccess
            # 含读取/查询权限（0x10 / 0x410 / 0x1410 / 0x1F0FFF 等）才视为可疑
            if ($acc -match '(?i)(0x10$|0x410|0x1410|0x1F0FFF|0x1FFFFF|0x1010)') { return $true }
            return $false
        }
        detail = { param($e) "可疑进程访问 lsass：$([System.IO.Path]::GetFileName($e.SourceImage)) GrantedAccess=$($e.GrantedAccess)" }
    },
    @{
        id = 'R19'; level = 'high'; technique = 'T1055.012'
        name = '进程篡改（Process Tampering）'
        test = {
            param($e)
            $tt = [string]$e.TamperType
            if (-not $tt) { return $false }
            # Sysmon EventID 25 的 Type 字段：Image is replaced / Image is locked for access
            return [bool]($tt -match '(?i)(replaced|locked for access|herpaderping|hollowing)')
        }
        detail = { param($e) "进程映像被篡改：$([System.IO.Path]::GetFileName($e.Image)) Type=$($e.TamperType)" }
    }
'@
            foreach ($bl in ($block -split "`r?`n")) { $out.Add($bl) }
            $out.Add($ln)
            $inserted = $true
            continue
        }
        $out.Add($ln)
    }
    if (-not $inserted) { throw 'R17-R19 插入失败（未找到规则数组闭合位置）' }
    $t = ($out -join "`r`n")
    $done += 'R17-R19 规则'
}

# ---------- ③ 采集事件 ID：1,3,8,10,11,13,22,25 ----------
$t = $t.Replace("Id = 1, 3, 11, 13, 22 }", "Id = 1, 3, 8, 10, 11, 13, 22, 25 }")
$t = $t.Replace("Id = 1, 3, 11, 13, 22 } -MaxEvents", "Id = 1, 3, 8, 10, 11, 13, 22, 25 } -MaxEvents")
$t = $t.Replace("Id = 1, 3, 11, 13, 22 }", "Id = 1, 3, 8, 10, 11, 13, 22, 25 }")
# Follow 分支的过滤
$t = $t.Replace("LogName = `$script:Channel; Id = 1, 3, 11, 13, 22", "LogName = `$script:Channel; Id = 1, 3, 8, 10, 11, 13, 22, 25")
if ($t -match 'Id = 1, 3, 8, 10, 11, 13, 22, 25') { $done += '事件ID扩展' }

[System.IO.File]::WriteAllText($p, $t, $utf8Bom)
Write-Output ('已应用: ' + ($done -join '; '))

$err = @()
$null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$err)
if ($err.Count -eq 0) { Write-Output '语法: OK' }
else { Write-Output ('语法错误: ' + (($err | Select-Object -First 3 | ForEach-Object { $_.Message + ' @L' + $_.Extent.StartLineNumber }) -join ' | ')); exit 1 }
