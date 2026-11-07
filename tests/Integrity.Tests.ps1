#Requires -Version 5.1
<#
    Integrity.Tests.ps1 —— computer/Verify-SysmonIntegrity.ps1 的系统二进制回退静态契约

    背景：2026-11-07 精简仓库后，tools/sysmon/Sysmon64.exe 可能已被归档，
    脚本需要一个"回退到系统安装路径"的分支（$sysBinary）。
    本文件只做静态契约断言（读源码 / 解析 AST），不运行脚本主体、不读取
    真实 Sysmon 状态、不需要管理员权限，因此可在任意 Windows 开发机上跑。

    覆盖：
      · 脚本能被 PowerShell Parser 无错解析；
      · 声明 -Init / -Quiet 参数；
      · 源码含 $sysBinary = Join-Path $env:WINDIR 'Sysmon64.exe' 回退分支；
      · 回退仅在仓库副本不存在时触发，且覆盖 $script:BinaryPath；
      · 顺序契约：$script:BinaryPath 先赋值，$sysBinary 回退在其之后。
#>

$root = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $root 'computer\Verify-SysmonIntegrity.ps1'

function Get-ParseErrors {
    param([string]$Path)
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile(
        $Path, [ref]$tokens, [ref]$errors) | Out-Null
    return @($errors)
}

Describe 'Verify-SysmonIntegrity：解析与参数契约' {
    It '脚本存在' {
        (Test-Path -LiteralPath $scriptPath) | Should Be $true
    }

    It '脚本能被 Parser 无错解析' {
        (Get-ParseErrors -Path $scriptPath).Count | Should Be 0
    }

    It '声明 -Init 与 -Quiet 参数' {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(
            $scriptPath, [ref]$tokens, [ref]$errors)
        ($null -ne $ast.ParamBlock) | Should Be $true
        $names = @($ast.ParamBlock.Parameters |
            ForEach-Object { $_.Name.VariablePath.UserPath })
        ($names -contains 'Init') | Should Be $true
        ($names -contains 'Quiet') | Should Be $true
    }
}

Describe 'Verify-SysmonIntegrity：Sysmon64.exe 系统路径回退' {
    It '源码含 $sysBinary = Join-Path $env:WINDIR ''Sysmon64.exe'' 回退分支' {
        $src = [System.IO.File]::ReadAllText($scriptPath)
        ($src -match '\$sysBinary\s*=\s*Join-Path\s+\$env:WINDIR\s+''Sysmon64\.exe''') | Should Be $true
    }

    It '回退仅在仓库副本不存在时触发（-not Test-Path $script:BinaryPath）' {
        $src = [System.IO.File]::ReadAllText($scriptPath)
        ($src -match 'if\s*\(\s*-not\s*\(\s*Test-Path\s+-LiteralPath\s+\$script:BinaryPath\s*\)\s*\)') | Should Be $true
    }

    It '回退分支用 Test-Path 校验后才覆盖 $script:BinaryPath' {
        $src = [System.IO.File]::ReadAllText($scriptPath)
        ($src -match 'if\s*\(\s*Test-Path\s+-LiteralPath\s+\$sysBinary\s*\)\s*\{\s*\$script:BinaryPath\s*=\s*\$sysBinary\s*\}') | Should Be $true
    }

    It 'AST 中存在两次 $script:BinaryPath 赋值，第二次取值 $sysBinary' {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(
            $scriptPath, [ref]$tokens, [ref]$errors)
        $assignments = @($ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
            $node.Left.Extent.Text -eq '$script:BinaryPath'
        }, $true) | Sort-Object { $_.Extent.StartOffset })
        $assignments.Count | Should Be 2
        ($assignments[0].Right.Extent.Text -match 'Join-Path\s+\$script:Dir\s+''Sysmon64\.exe''') | Should Be $true
        $assignments[1].Right.Extent.Text | Should Be '$sysBinary'
    }

    It '顺序契约：BinaryPath 赋值在 $sysBinary 回退之前' {
        $src = [System.IO.File]::ReadAllText($scriptPath)
        $assignIndex = $src.IndexOf('$script:BinaryPath = Join-Path')
        $fallbackIndex = $src.IndexOf('$sysBinary = Join-Path')
        ($assignIndex -ge 0) | Should Be $true
        ($fallbackIndex -ge 0) | Should Be $true
        ($fallbackIndex -gt $assignIndex) | Should Be $true
    }

    It 'AST 顺序：$sysBinary 赋值位于首个 $script:BinaryPath 赋值之后' {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(
            $scriptPath, [ref]$tokens, [ref]$errors)
        $binaryAssign = $ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
            $node.Left.Extent.Text -eq '$script:BinaryPath'
        }, $true) | Sort-Object { $_.Extent.StartOffset } | Select-Object -First 1
        $sysAssign = $ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
            $node.Left.Extent.Text -eq '$sysBinary'
        }, $true) | Select-Object -First 1
        ($null -ne $binaryAssign) | Should Be $true
        ($null -ne $sysAssign) | Should Be $true
        ($sysAssign.Extent.StartOffset -gt $binaryAssign.Extent.StartOffset) | Should Be $true
    }
}
