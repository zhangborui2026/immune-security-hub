#Requires -Version 5.1
<#
  P3 硬化：自身加固基线工具的契约测试。
  原则：只做"结构性/干跑"断言，不修改系统；审计脚本的结果因机器而异，不硬编码 PASS/FAIL。
#>

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$audit = Join-Path $root 'computer\Test-SelfHardening.ps1'
$harden = Join-Path $root 'computer\Harden-Self.ps1'

Describe 'Test-SelfHardening：只读审计工具' {
    It '脚本存在且可被 Parser 解析' {
        (Test-Path -LiteralPath $audit) | Should Be $true
        $errs = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($audit, [ref]$null, [ref]$errs)
        @($errs).Count | Should Be 0
    }

    It '声明了 -OpsRoot / -OutFile / -Quiet 参数' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($audit, [ref]$null, [ref]$null)
        $names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        $names -contains 'OpsRoot' | Should Be $true
        $names -contains 'OutFile' | Should Be $true
        $names -contains 'Quiet' | Should Be $true
    }

    It '不包含任何修改系统的命令（AST 只读契约）' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($audit, [ref]$null, [ref]$null)
        # 只读允许：net accounts（读取策略）；其余修改类命令一律禁止
        $danger = @('Set-ItemProperty','Remove-MpPreference','Set-SmbServerConfiguration','Set-SmbClientConfiguration',
                    'icacls','icacls.exe','reg','reg.exe','Disable-WindowsOptionalFeature',
                    'Stop-Service','Set-Service','Enable-BitLocker','Add-MpPreference')
        $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object {
            $_.GetCommandName()
        })
        foreach ($d in $danger) {
            ($cmds -contains $d) | Should Be $false
        }
    }

    It '运行后输出 JSON，含 10 项检查与 verdict' {
        $outFile = Join-Path $env:TEMP ('selfhard-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.json')
        try {
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $audit -OutFile $outFile -Quiet 2>&1 | Out-Null
            (Test-Path -LiteralPath $outFile) | Should Be $true
            $j = Get-Content -LiteralPath $outFile -Raw -Encoding UTF8 | ConvertFrom-Json
            @($j.checks).Count | Should Be 10
            $j.verdict | Should Match 'PASS|FAIL'
            foreach ($c in $j.checks) {
                $c.id | Should Not BeNullOrEmpty
                $c.fix | Should Not BeNullOrEmpty
            }
        } finally { Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Harden-Self：默认干跑，-Apply 才修改' {
    It '脚本可解析；声明 -Apply 与各分项开关' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($harden, [ref]$null, [ref]$null)
        $names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($n in 'Apply', 'OpsAcl', 'SmbSigning', 'NtlmRestrict', 'DefenderExclusions', 'ServiceBinaryAcl', 'EnableUAC', 'LockoutPolicy') {
            $names -contains $n | Should Be $true
        }
    }

    It '默认（不加 -Apply）不改变 C:\Ops 的 ACL' {
        $before = (Get-Acl -LiteralPath 'C:\Ops').Sddl
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $harden 2>&1 | Out-Null
        $after = (Get-Acl -LiteralPath 'C:\Ops').Sddl
        $after | Should Be $before
    }

    It '干跑输出包含"预览，不执行"' {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $harden 2>&1 | Out-String
        $out | Should Match '预览，不执行'
    }

    It 'ACL 修复使用"根设继承 + 只 reset 子项"的安全顺序' {
        $text = Get-Content -LiteralPath $harden -Raw -Encoding UTF8
        $text | Should Match 'icacls\.exe \(Join-Path \$OpsRoot ''\*''\) /reset /T /C'
        $text | Should Match '自检通过'
    }
}

Describe '自身加固文档' {
    It '存在 docs/自身加固基线.md 且覆盖 10 项' {
        $doc = Join-Path $root 'docs\自身加固基线.md'
        (Test-Path -LiteralPath $doc) | Should Be $true
        $t = Get-Content -LiteralPath $doc -Raw -Encoding UTF8
        $t | Should Match 'UAC'
        $t | Should Match 'BitLocker'
        $t | Should Match 'RestrictSendingNTLMTraffic'
    }
}

Describe 'Fix-OpsAccess：UAC 后写权限修复工具' {
    $fix = Join-Path (Split-Path -Parent $here) 'computer\Fix-OpsAccess.ps1'

    It '脚本存在且可解析；声明关键参数' {
        (Test-Path -LiteralPath $fix) | Should Be $true
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($fix, [ref]$null, [ref]$null)
        $names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($n in 'Check', 'Elevate', 'ElevateDSH', 'GrantCurrentUser', 'UndoGrant', 'CreateShortcut', 'Apply') {
            $names -contains $n | Should Be $true
        }
    }

    It '默认只诊断（不修改 ACL）' {
        $before = (Get-Acl -LiteralPath 'C:\Ops').Sddl
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $fix 2>&1 | Out-Null
        $after = (Get-Acl -LiteralPath 'C:\Ops').Sddl
        $after | Should Be $before
    }

    It 'GrantCurrentUser 不加 -Apply 时只预览' {
        $before = (Get-Acl -LiteralPath 'C:\Ops').Sddl
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $fix -GrantCurrentUser 2>&1 | Out-Null
        $after = (Get-Acl -LiteralPath 'C:\Ops').Sddl
        $after | Should Be $before
    }
}

Describe '重启后检查清单文档' {
    It '存在 docs/重启后检查清单.md 且覆盖 UAC 与 C:\Ops 写权限' {
        $doc = Join-Path (Split-Path -Parent $here) 'docs\重启后检查清单.md'
        (Test-Path -LiteralPath $doc) | Should Be $true
        $t = Get-Content -LiteralPath $doc -Raw -Encoding UTF8
        $t | Should Match 'Medium'
        $t | Should Match 'C:\\Ops'
        $t | Should Match 'Fix-OpsAccess'
    }
}
