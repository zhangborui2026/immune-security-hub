#Requires -Version 5.1
<#
  Install-Aegis 源码部署静态契约。
  说明：本机已安装 Aegis-Immune，不能在未隔离的干净 Windows 上反复执行安装，
  所以这里只验证部署路径、任务识别、Sysmon 依赖和签名校验的静态接线。
  这不替代干净机安装验收，只防止这些关键接线被改回明显错误的状态。
#>

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$installer = Join-Path $root 'Install-Aegis.ps1'
$text = Get-Content -LiteralPath $installer -Raw -Encoding UTF8

Describe 'Install-Aegis：源码部署静态契约' {
    It '脚本可被 PowerShell Parser 无错解析' {
        $errs = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($installer, [ref]$null, [ref]$errs)
        @($errs).Count | Should Be 0
    }

    It '使用精确组件任务名单，不再只按 Aegis* 前缀统计' {
        $text.Contains('function Get-AegisTasks') | Should Be $true
        $text.Contains("Get-ScheduledTask -TaskName 'Aegis*'") | Should Be $false
        $text.Contains("'Guardian', 'PopupBlocker', 'Cleaner', 'Monitor', 'Watchdog'") | Should Be $true
    }

    It '非默认安装目录通过 C:\Ops 目录联接映射' {
        $text.Contains('New-Item -ItemType Junction -Path ''C:\Ops'' -Target $InstallDir') | Should Be $true
        $text.Contains('$root = ''C:\Ops''') | Should Be $true
    }

    It 'Sysmon 缺失时下载并校验 Authenticode 签名后才执行安装' {
        $text.Contains('download.sysinternals.com/files/Sysmon.zip') | Should Be $true
        $text.Contains('Get-AuthenticodeSignature -LiteralPath $bin') | Should Be $true
        $text.Contains('Microsoft Corporation') | Should Be $true
        $verifyAt = $text.IndexOf('Get-AuthenticodeSignature -LiteralPath $bin')
        $installAt = $text.IndexOf('& $bin -accepteula -i $cfg')
        ($verifyAt -ge 0 -and $installAt -gt $verifyAt) | Should Be $true
    }

    It 'Sysmon 未就绪时阻止继续部署，避免只装出半套组件' {
        $text.Contains('if (-not (Ensure-Sysmon -Root $root))') | Should Be $true
        $text.Contains('Sysmon 未就绪，已停止部署') | Should Be $true
    }

    It '本修复不接入 PR !6 的 AMSI 规避、全机 .ps1 排除或默认原生防护' {
        $text.Contains('Enable-NativeProtection') | Should Be $false
        $text.Contains('IncludeScriptExtension') | Should Be $false
        $text.Contains('SubmitSamplesConsent') | Should Be $false
    }

    It '版本横幅与当前版本 v2.0.4 一致' {
        $text.Contains('Aegis-Immune 一键安装 v2.0.4') | Should Be $true
    }
}
