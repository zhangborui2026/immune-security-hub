#Requires -Version 5.1
<#
  Windows 原生防护编排静态安全契约。
  未在测试中执行 -Apply，避免改动本机 Defender；重点验证：
  - 默认预览不写入；
  - 首次 Apply 前必须成功留档；
  - 样本上报默认不改，必须显式开关；
  - SubmitSamplesConsent / CloudExtendedTimeout 可完整回滚。
#>

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$script = Join-Path $root 'computer\Enable-NativeProtection.ps1'
$text = Get-Content -LiteralPath $script -Raw -Encoding UTF8

Describe 'Enable-NativeProtection：安全契约' {
    It '脚本可被 PowerShell Parser 无错解析' {
        $errs = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$null, [ref]$errs)
        @($errs).Count | Should Be 0
    }

    It '默认是预览，必须显式 -Apply' {
        $text.Contains('[switch]$Apply') | Should Be $true
        $text.Contains('if (-not $Apply)') | Should Be $true
    }

    It '首次 Apply 前留档；留档失败会中止写入' {
        $text.Contains('状态留档失败，已中止 Apply') | Should Be $true
        $text.Contains('exit 6') | Should Be $true
    }

    It '快照保存 SubmitSamplesConsent 与 CloudExtendedTimeout' {
        $text.Contains('SubmitSamples = Convert-MpEnum') | Should Be $true
        $text.Contains('CloudTimeout = [string]$pref.CloudExtendedTimeout') | Should Be $true
        $text.Contains('submit        = $state.SubmitSamples') | Should Be $true
        $text.Contains('cloud_timeout = $state.CloudTimeout') | Should Be $true
    }

    It '回滚表包含 SubmitSamplesConsent 与 CloudExtendedTimeout' {
        $text.Contains("Param = 'SubmitSamplesConsent'") | Should Be $true
        $text.Contains("Param = 'CloudExtendedTimeout'") | Should Be $true
    }

    It '样本上报必须显式 -AllowSampleSubmission，默认不改' {
        $text.Contains('if ($AllowSampleSubmission) {') | Should Be $true
        $text.Contains('Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples') | Should Be $false
    }

    It '不引入全机 .ps1 扩展名排除或 AMSI 规避代码' {
        $text.Contains('IncludeScriptExtension') | Should Be $false
        $text.Contains('AMSI 规避') | Should Be $false
    }
}
