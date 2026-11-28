#Requires -Version 5.1
<#
.SYNOPSIS
    单元测试套件：针对纯函数与可隔离逻辑（不依赖 Sysmon、不修改系统状态）。
.DESCRIPTION
    与 Sysmon-Collector.Tests.ps1 的分工：
      · Sysmon-Collector.Tests.ps1 —— 规则引擎行为（R1–R19 正反样例、白名单、速率限制）
      · Unit.Tests.ps1（本文件）    —— 单个函数的输入/输出契约：
            ConvertFrom-SysmonEventData（事件标准化、截断策略）
            Test-ImmuneSuppressed（三类白名单匹配）
            Get-R16Pattern（注册表自启正则表）
            Test-RateLimited（键隔离语义）
            Get-ImmuneTolerance（返回结构契约）
#>
$ErrorActionPreference = 'Continue'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
. (Join-Path $root 'computer\Sysmon-Collector.ps1') -LoadOnly



Describe 'ConvertFrom-SysmonEventData（事件标准化纯函数）' {

    It '进程创建事件：Image / ParentImage / CommandLine 正确映射' {
        $obj = ConvertFrom-SysmonEventData -Data @{
            Image       = 'C:\Windows\System32\cmd.exe'
            ParentImage = 'C:\Windows\explorer.exe'
            CommandLine = 'cmd.exe /c dir'
        } -TimeCreated (Get-Date) -EventId 1
        $obj.Image | Should Be 'C:\Windows\System32\cmd.exe'
        $obj.ParentImage | Should Be 'C:\Windows\explorer.exe'
        $obj.EventId | Should Be 1
    }

    It 'CmdScan 使用完整命令行（P0：不再截断 400，防填充绕过）' {
        $long = ('A' * 1000) + 'mark_after_400'
        $obj = ConvertFrom-SysmonEventData -Data @{ CommandLine = $long } -TimeCreated (Get-Date) -EventId 1
        $obj.CmdScan.Length | Should Be $long.Length
        ($obj.CmdScan -match 'mark_after_400') | Should Be $true
    }

    It '存储用 CommandLine 截断到 600 字符并加标记' {
        $long = 'B' * 2000
        $obj = ConvertFrom-SysmonEventData -Data @{ CommandLine = $long } -TimeCreated (Get-Date) -EventId 1
        ($obj.CommandLine.Length -eq 600 + '...[truncated]'.Length) | Should Be $true
        $obj.CommandLine.EndsWith('...[truncated]') | Should Be $true
    }

    It '短命令行不截断（原样保留）' {
        $obj = ConvertFrom-SysmonEventData -Data @{ CommandLine = 'ping 127.0.0.1' } -TimeCreated (Get-Date) -EventId 1
        $obj.CommandLine | Should Be 'ping 127.0.0.1'
        $obj.CmdScan | Should Be 'ping 127.0.0.1'
    }

    It '注册表事件：TargetObject 与 Details 映射' {
        $obj = ConvertFrom-SysmonEventData -Data @{
            TargetObject = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\X'
            Details      = 'C:\evil.exe'
        } -TimeCreated (Get-Date) -EventId 13
        $obj.TargetObject | Should Be 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\X'
        $obj.EventId | Should Be 13
    }

    It '注入相关字段：SourceImage / TargetImage / GrantedAccess / TamperType 映射' {
        $obj = ConvertFrom-SysmonEventData -Data @{
            SourceImage   = 'C:\a.exe'
            TargetImage   = 'C:\Windows\System32\lsass.exe'
            GrantedAccess = '0x1410'
            Type          = 'Image is replaced'
        } -TimeCreated (Get-Date) -EventId 10
        $obj.SourceImage | Should Be 'C:\a.exe'
        $obj.TargetImage | Should Be 'C:\Windows\System32\lsass.exe'
        $obj.GrantedAccess | Should Be '0x1410'
        $obj.TamperType | Should Be 'Image is replaced'
    }

    It '空数据不抛异常，字段为空' {
        $obj = ConvertFrom-SysmonEventData -Data @{} -TimeCreated (Get-Date) -EventId 1
        $obj.Image | Should BeNullOrEmpty
        $obj.CmdScan | Should BeNullOrEmpty
    }

    It 'Data 为 $null 时按空表处理（不崩溃）' {
        { ConvertFrom-SysmonEventData -Data $null -TimeCreated (Get-Date) -EventId 1 } | Should Not Throw
    }
}

Describe 'Test-ImmuneSuppressed（免疫耐受匹配）' {

    $immune = [pscustomobject]@{
        processNames    = @('Code', 'devenv')
        paths           = @('C:\Program Files\Microsoft VS Code\', 'D:\Tools\')
        cmdlinePatterns = @('-File\s+"?C:\\Ops\\')
    }

    It '进程名命中（不区分大小写）' {
        (Test-ImmuneSuppressed -Event ([pscustomobject]@{ Image = 'C:\x\Code.exe' }) -Immune $immune) | Should Be $true
    }

    It '路径前缀命中（不区分大小写）' {
        (Test-ImmuneSuppressed -Event ([pscustomobject]@{ Image = 'C:\PROGRAM FILES\MICROSOFT VS CODE\Code.exe' }) -Immune $immune) | Should Be $true
    }

    It '命令行正则命中' {
        (Test-ImmuneSuppressed -Event ([pscustomobject]@{ CommandLine = 'powershell -File C:\Ops\computer\a.ps1' }) -Immune $immune) | Should Be $true
    }

    It '完全无关事件不命中' {
        (Test-ImmuneSuppressed -Event ([pscustomobject]@{ Image = 'C:\Windows\System32\cmd.exe'; CommandLine = 'cmd /c dir' }) -Immune $immune) | Should Be $false
    }

    It '空事件不命中（防误放行）' {
        (Test-ImmuneSuppressed -Event ([pscustomobject]@{}) -Immune $immune) | Should Be $false
    }
}

Describe 'Get-R16Pattern（注册表自启正则表）' {

    It 'Run 键命中' {
        ('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater' -match (Get-R16Pattern)) | Should Be $true
    }

    It 'RunOnce 键命中' {
        ('HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\Setup' -match (Get-R16Pattern)) | Should Be $true
    }

    It 'Winlogon Shell（无尾随反斜杠）命中' {
        ('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell' -match (Get-R16Pattern)) | Should Be $true
    }

    It 'Winlogon Userinit 命中' {
        ('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit' -match (Get-R16Pattern)) | Should Be $true
    }

    It 'IFEO Debugger 劫持命中' {
        ('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger' -match (Get-R16Pattern)) | Should Be $true
    }

    It '普通注册表键不命中' {
        ('HKLM\SOFTWARE\Contoso\Settings\Theme' -match (Get-R16Pattern)) | Should Be $false
    }

    It 'Winlogon 下无关子键不命中' {
        ('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Autologon' -match (Get-R16Pattern)) | Should Be $false
    }
}

Describe 'Test-RateLimited（速率限制键隔离）' {

    It '不同父进程互不影响（键隔离）' {
        $script:RateState = @{}
        $script:RateMuted = @{}
        $script:Stats.rateLimited = 0

        # 第一个键打满
        for ($i = 0; $i -lt 12; $i++) {
            $a = [pscustomobject]@{
                ts = Get-Date; rule = 'R5'; ruleName = 'r'; level = 'medium'; technique = 'T'
                image = 'x.exe'; parent = 'C:\p1.exe'; target = 'C:\a\b.exe'; detail = 'd'
            }
            $null = Test-RateLimited -Alert $a
        }
        # 第二个键应为首次，不受静默影响
        $b = [pscustomobject]@{
            ts = Get-Date; rule = 'R5'; ruleName = 'r'; level = 'medium'; technique = 'T'
            image = 'y.exe'; parent = 'C:\p2.exe'; target = 'C:\c\d.exe'; detail = 'd'
        }
        $r = Test-RateLimited -Alert $b
        $muted = ($r -is [hashtable]) -and $r.mute
        $muted | Should Be $false
    }

    It '阈值内不静默（前 10 条放行）' {
        $script:RateState = @{}
        $script:RateMuted = @{}
        $script:Stats.rateLimited = 0
        $a = [pscustomobject]@{
            ts = Get-Date; rule = 'R5'; ruleName = 'r'; level = 'medium'; technique = 'T'
            image = 'z.exe'; parent = 'C:\p3.exe'; target = 'C:\e\f.exe'; detail = 'd'
        }
        $r = Test-RateLimited -Alert $a
        $muted = ($r -is [hashtable]) -and $r.mute
        $muted | Should Be $false
    }
}

Describe 'Get-ImmuneTolerance（结构契约）' {

    It '返回对象含 processNames / paths / cmdlinePatterns 三个集合' {
        $imm = Get-ImmuneTolerance
        ($null -ne $imm.processNames) | Should Be $true
        ($null -ne $imm.paths) | Should Be $true
        ($null -ne $imm.cmdlinePatterns) | Should Be $true
    }

    It '白名单内容为字符串数组（不混入对象）' {
        $imm = Get-ImmuneTolerance
        @($imm.paths | Where-Object { $_ -isnot [string] }).Count | Should Be 0
    }
}

# ══════════════════════════════════════════════════════════════════════
# 以下测试**不执行**生产脚本，而是从源码中「提取函数定义」后在测试作用域内验证。
# 理由：
#   1) 生产脚本带 `return` 早退，dot-source 会终止调用方文件（Pester 3 实测）
#   2) 提取法对生产代码零改动、零副作用 —— 符合「已交卷，不改核心代码」的约束
# 局限（诚实声明）：
#   提取的是「函数定义文本」，因此只验证函数体逻辑，不验证它与脚本主流程的接线。
# ══════════════════════════════════════════════════════════════════════

function Get-FunctionDefText {
    <# 从脚本源码中提取指定函数的定义文本（不执行脚本本身）。 #>
    param([string]$Path, [string]$Name)
    $lines = Get-Content -LiteralPath $Path -Encoding UTF8
    $start = $null
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match ('^function\s+' + [regex]::Escape($Name) + '\b')) { $start = $i; break }
    }
    if ($null -eq $start) { throw ('未找到函数定义: ' + $Name) }
    $end = $null
    for ($j = $start + 1; $j -lt $lines.Count; $j++) {
        if ($lines[$j] -match '^\}') { $end = $j; break }
    }
    if ($null -eq $end) { throw ('未找到函数结束: ' + $Name) }
    return (($lines[$start..$end]) -join "`r`n")
}

Describe 'Get-RandomInt（金丝雀随机源）' {

    $rcPath = Join-Path $root 'computer\Rotate-Canaries.ps1'

    It '函数定义可被提取（存在性守卫）' {
        ((Get-FunctionDefText -Path $rcPath -Name 'Get-RandomInt').Length -gt 0) | Should Be $true
    }

    It '100 次取值全部落在 [Min, Max] 区间内' {
        $def = Get-FunctionDefText -Path $rcPath -Name 'Get-RandomInt'; . ([scriptblock]::Create($def))
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $bad = 0
        for ($i = 0; $i -lt 100; $i++) {
            $v = Get-RandomInt -Min 10 -Max 20
            if ($v -lt 10 -or $v -gt 20) { $bad++ }
        }
        $rng.Dispose()
        $bad | Should Be 0
    }

    It 'Min = Max 时恒等于该值（边界包含）' {
        $def = Get-FunctionDefText -Path $rcPath -Name 'Get-RandomInt'; . ([scriptblock]::Create($def))
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $vals = @(for ($i = 0; $i -lt 20; $i++) { Get-RandomInt -Min 7 -Max 7 })
        $rng.Dispose()
        (@($vals | Where-Object { $_ -ne 7 }).Count) | Should Be 0
    }

    It '多次取值不恒定（随机源有效）' {
        $def = Get-FunctionDefText -Path $rcPath -Name 'Get-RandomInt'; . ([scriptblock]::Create($def))
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $vals = @(for ($i = 0; $i -lt 40; $i++) { Get-RandomInt -Min 1 -Max 1000 })
        $rng.Dispose()
        (($vals | Select-Object -Unique).Count -gt 1) | Should Be $true
    }
}

Describe 'Get-ProcessTreeIds（进程树展开）' {

    $gPath = Join-Path $root 'computer\Guerrilla-Response.ps1'

    It '函数定义可被提取（存在性守卫）' {
        ((Get-FunctionDefText -Path $gPath -Name 'Get-ProcessTreeIds').Length -gt 0) | Should Be $true
    }

    It '返回值包含根 PID 本身' {
        $def = Get-FunctionDefText -Path $gPath -Name 'Get-ProcessTreeIds'; . ([scriptblock]::Create($def))
        (@(Get-ProcessTreeIds -RootId $PID) -contains $PID) | Should Be $true
    }

    It '当前进程树至少包含 1 个节点' {
        $def = Get-FunctionDefText -Path $gPath -Name 'Get-ProcessTreeIds'; . ([scriptblock]::Create($def))
        (@(Get-ProcessTreeIds -RootId $PID).Count -ge 1) | Should Be $true
    }

    It '不存在的 PID 只返回根节点且不抛异常' {
        $def = Get-FunctionDefText -Path $gPath -Name 'Get-ProcessTreeIds'; . ([scriptblock]::Create($def))
        $ok = $false
        try { $ok = (@(Get-ProcessTreeIds -RootId 999998).Count -eq 1) } catch { $ok = $false }
        $ok | Should Be $true
    }

    It '递归有效：自己拉起的子进程出现在进程树中' {
        $def = Get-FunctionDefText -Path $gPath -Name 'Get-ProcessTreeIds'; . ([scriptblock]::Create($def))
        $child = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile', '-Command', 'Start-Sleep -Seconds 20' -PassThru -WindowStyle Hidden
        try {
            Start-Sleep -Milliseconds 1200
            (@(Get-ProcessTreeIds -RootId $PID) -contains $child.Id) | Should Be $true
        } finally {
            if ($child -and -not $child.HasExited) { $child.Kill() }
        }
    }}