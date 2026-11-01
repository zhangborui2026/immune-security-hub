# patch_r16b.ps1 —— 插入 R16 规则 + -LoadOnly + 自测用例（修正数组尾部匹配）
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$p = 'C:\Ops\computer\Sysmon-Collector.ps1'
$lines = [System.IO.File]::ReadAllLines($p)
$out = New-Object System.Collections.Generic.List[string]
$did = @()

for ($i = 0; $i -lt $lines.Count; $i++) {
    $ln = $lines[$i]
    $n = $i + 1

    # ① -LoadOnly 参数
    if ($n -eq 46 -and $ln -match '\[switch\]\$SelfTest,') {
        $out.Add($ln); $out.Add('    [switch]$LoadOnly,'); $did += 'param'; continue
    }

    # ② R16：在规则数组闭合行 ')' 前插入（上一行形如 '}' 或 '},'）
    if (-not ($did -contains 'r16') -and $ln -match '^\)\s*$') {
        $prev = if ($out.Count -gt 0) { $out[$out.Count - 1] } else { '' }
        if ($prev -match '^\s*\}\s*,?\s*$') {
            $out.Add('    @{')
            $out.Add("        id = 'R16'; level = 'high'; technique = 'T1547.001'")
            $out.Add("        name = '注册表自启动写入'")
            $out.Add('        test = {')
            $out.Add('            param($e)')
            $out.Add('            $t = [string]$e.TargetObject')
            $out.Add('            if (-not $t) { return $false }')
            $out.Add('            return [bool]($t -match (Get-R16Pattern))')
            $out.Add('        }')
            $out.Add("        detail = { param(`$e) `"注册表自启动项被写入：`$(`$e.TargetObject)`" }")
            $out.Add('    }')
            $out.Add($ln)
            $did += 'r16'
            continue
        }
    }

    # ③ 自测用例
    if ($ln -match '正常办公行为（不应命中）') {
        $out.Add($ln.TrimEnd() + ',')
        $out.Add("        @{ name = '注册表 Run 键写入（应命中 R16）'; expect = 'R16'; ev = [pscustomobject]@{ TimeCreated = Get-Date; TargetObject = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater' } },")
        $out.Add("        @{ name = 'Winlogon Shell 篡改（应命中 R16）'; expect = 'R16'; ev = [pscustomobject]@{ TimeCreated = Get-Date; TargetObject = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell' } },")
        $out.Add("        @{ name = '普通注册表写入（不应命中）'; expect = ''; ev = [pscustomobject]@{ TimeCreated = Get-Date; TargetObject = 'HKLM\SOFTWARE\Contoso\Settings\Theme' } }")
        $did += 'selftest'; continue
    }

    # ④ 入口：-LoadOnly 直接返回
    if ($ln -match '^if \(\$SelfTest\)') {
        $out.Add('if ($LoadOnly) { return }')
        $out.Add('')
        $out.Add($ln)
        $did += 'entry'; continue
    }

    $out.Add($ln)
}

if (-not ($did -contains 'r16')) { throw 'R16 插入失败' }
if (-not ($did -contains 'selftest')) { throw '自测用例插入失败' }
if (-not ($did -contains 'entry')) { throw '入口插入失败' }
if (-not ($did -contains 'param')) { throw '参数插入失败' }

[System.IO.File]::WriteAllLines($p, $out, $utf8Bom)

# R16 正则函数
$t = [System.IO.File]::ReadAllText($p)
if (-not $t.Contains('function Get-R16Pattern')) {
    $fn = @'
function Get-R16Pattern {
    # 注册表自启动位置（T1547.001）：Run/RunOnce、Winlogon 的 Shell/Userinit/Notify、
    # Explorer\Run 策略项、IFEO Debugger 劫持
    return '(?i)(\\CurrentVersion\\Run(Once)?\\|\\Winlogon\\(Shell|Userinit|Notify)\\|\\(Explorer\\Run|Policies\\Explorer\\Run)\\|\\(Image File Execution Options\\)\\[^\\]+\\Debugger)'
}

'@
    $anchor = '# ── 检测规则（明文正则，便于审计与维护）'
    if ($t.Contains($anchor)) {
        $t = $t.Replace($anchor, $fn + $anchor)
        [System.IO.File]::WriteAllText($p, $t, $utf8Bom)
    } else { throw '未找到规则区锚点' }
}

Write-Output ('已应用: ' + ($did -join '; '))
$err = @()
$null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$err)
if ($err.Count -eq 0) { Write-Output '语法: OK' }
else { Write-Output ('语法错误: ' + (($err | Select-Object -First 3 | ForEach-Object { $_.Message + ' @L' + $_.Extent.StartLineNumber }) -join ' | ')); exit 1 }
