#Requires -Version 5.1
<#
    Hardening.Tests.ps1 —— 新增加固脚本的回归测试（Pester 3.4 兼容语法）

    覆盖对象：
      · computer/Deny-360Install.ps1      （SRP 拒绝规则生成：Get-DenyPatterns）
      · computer/Remove-360Leftovers.ps1  （服务键清单必须排除华硕 IOMap；保护名单必须含 IOMap64.sys）
      · computer/Watch-360Return.ps1      （任务过滤器必须排除 Aegis* 自身 —— 回归"哨兵自杀"bug）
      · tools/Demo-Aegis.ps1              （免疫耐受深度计数：只数规则条目，不数 label）

    方法：从源码用 AST 提取函数定义 → 在测试作用域内执行（不运行脚本主体、不改系统）。
    这样既覆盖纯逻辑，又不给生产脚本加测试接缝。
#>

$root = Split-Path -Parent $PSScriptRoot

function Get-FunctionSource {
    param([string]$File, [string]$Name)
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$null, [ref]$null)
    $fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true) |
        Select-Object -First 1
    if (-not $fn) { throw ("函数未找到: {0} in {1}" -f $Name, $File) }
    return $fn.Extent.Text
}

function Invoke-Isolated {
    param([string]$File, [string]$Name, [object[]]$Arguments = @())
    $src = Get-FunctionSource -File $File -Name $Name
    $sb = [scriptblock]::Create($src)
    . $sb
    return (& $Name @Arguments)
}

Describe 'Deny-360Install：SRP 拒绝规则生成' {
    $script = Join-Path $root 'computer\Deny-360Install.ps1'

    It '脚本存在且可解析' {
        (Test-Path $script) | Should Be $true
        $errs = $null
        [System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$null, [ref]$errs) | Out-Null
        @($errs).Count | Should Be 0
    }

    It '规则包含 360 默认安装目录' {
        $patterns = @(Invoke-Isolated -File $script -Name 'Get-DenyPatterns')
        ($patterns -contains 'C:\Program Files (x86)\360\*') | Should Be $true
        ($patterns -contains 'C:\Program Files\360\*') | Should Be $true
    }

    It '规则包含用户桌面/下载目录的通配模式' {
        $patterns = @(Invoke-Isolated -File $script -Name 'Get-DenyPatterns')
        $hasDesktop = @($patterns | Where-Object { $_ -match '\\Desktop\\\*360\*\.exe$' }).Count -gt 0
        $hasDownload = @($patterns | Where-Object { $_ -match '\\Downloads\\\*360\*\.exe$' }).Count -gt 0
        $hasDesktop | Should Be $true
        $hasDownload | Should Be $true
    }

    It '规则数量足够（>= 10 条）且无重复' {
        $patterns = @(Invoke-Isolated -File $script -Name 'Get-DenyPatterns')
        ($patterns.Count -ge 10) | Should Be $true
        ($patterns | Select-Object -Unique).Count | Should Be $patterns.Count
    }

    It '不得把华硕 IOMap64.sys 列入拒绝规则（防止误伤华硕驱动）' {
        $patterns = @(Invoke-Isolated -File $script -Name 'Get-DenyPatterns')
        $bad = @($patterns | Where-Object { $_ -match 'IOMap' })
        $bad.Count | Should Be 0
    }
}

Describe 'Remove-360Leftovers：清理边界正确' {
    $script = Join-Path $root 'computer\Remove-360Leftovers.ps1'

    It '服务键清单不包含 IOMap（华硕驱动）' {
        $src = [System.IO.File]::ReadAllText($script)
        $m = [regex]::Match($src, '\$svcKeys\s*=\s*@\(([^)]*)\)')
        $m.Success | Should Be $true
        ($m.Groups[1].Value -match 'IOMap') | Should Be $false
    }

    It '保护名单包含 IOMap64.sys 与用户下载目录' {
        $src = [System.IO.File]::ReadAllText($script)
        $m = [regex]::Match($src, '\$protected\s*=\s*@\(([\s\S]*?)\n\)')
        $m.Success | Should Be $true
        $body = $m.Groups[1].Value
        ($body -match 'IOMap64\.sys') | Should Be $true
        ($body -match '360Downloads') | Should Be $true
    }

    It '包含两阶段开关（PreReboot / PostReboot）' {
        $src = [System.IO.File]::ReadAllText($script)
        ($src -match "'PreReboot'") | Should Be $true
        ($src -match "'PostReboot'") | Should Be $true
    }
}

Describe 'Watch-360Return：回归测试（哨兵不得禁用自己）' {
    $script = Join-Path $root 'computer\Watch-360Return.ps1'

    It '任务过滤器排除 Aegis* 自身任务' {
        $src = [System.IO.File]::ReadAllText($script)
        ($src -match "-notmatch\s+'\^Aegis'") | Should Be $true
    }

    It '过滤器仍能匹配真实的 360 任务模式' {
        $src = [System.IO.File]::ReadAllText($script)
        ($src -match 'qihoo') | Should Be $true
    }
}

Describe 'Demo-Aegis：免疫耐受深度计数' {
    $script = Join-Path $root 'tools\Demo-Aegis.ps1'

    It 'Count-Rules 只统计规则条目，不计 label' {
        $src = Get-FunctionSource -File $script -Name 'Count-Rules'
        . ([scriptblock]::Create($src))

        $sample = [pscustomobject]@{
            systemBaseline = [pscustomobject]@{
                label          = '系统基线'
                processNames   = @('a', 'b', 'c')
                hardPaths      = @('p1', 'p2')
                pathPrefixes   = @()
                cmdlinePatterns = @()
            }
        }
        # label 不计；3 + 2 = 5
        (Count-Rules $sample) | Should Be 5
    }

    It '对空对象返回 0' {
        $src = Get-FunctionSource -File $script -Name 'Count-Rules'
        . ([scriptblock]::Create($src))
        (Count-Rules $null) | Should Be 0
    }
}
