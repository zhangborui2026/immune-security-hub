#Requires -Version 5.1
<#
  v2.0.5 部署/自保护集成的静态契约。
  重点看 PR !6 的安全部分是否真的接入，同时确认危险部分没有被带入。
#>

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$deploy = Get-Content -LiteralPath (Join-Path $root 'computer\Deploy-All.ps1') -Raw -Encoding UTF8
$watchdog = Get-Content -LiteralPath (Join-Path $root 'computer\Watchdog.ps1') -Raw -Encoding UTF8
$maintain = Get-Content -LiteralPath (Join-Path $root 'computer\Maintain-DefenderExclusion.ps1') -Raw -Encoding UTF8
$collector = Get-Content -LiteralPath (Join-Path $root 'computer\Sysmon-Collector.ps1') -Raw -Encoding UTF8

Describe 'v2.0.5：部署与自保护集成' {
    It 'Deploy-All 优先使用仓库权威组件，不用内嵌旧版覆盖' {
        $deploy.Contains('function Resolve-ComponentContent') | Should Be $true
        @($deploy -split "`n" | Where-Object { $_ -match 'Resolve-ComponentContent' }).Count | Should BeGreaterThan 5
    }

    It 'Deploy-All 注册 WatchdogSvc 并调用专属路径排除' {
        $deploy.Contains('WatchdogSvc') | Should Be $true
        $deploy.Contains('Maintain-DefenderExclusion.ps1') | Should Be $true
        $deploy.Contains("-ExcludePath 'C:\Ops'") | Should Be $true
        $deploy.Contains('IncludeScriptExtension') | Should Be $false
    }

    It 'Watchdog 会检测并重新启用被禁用的任务' {
        $watchdog.Contains('function Enable-AegisTaskIfDisabled') | Should Be $true
        $watchdog.Contains('task_disabled') | Should Be $true
        $watchdog.Contains('Enable-ScheduledTask') | Should Be $true
    }

    It '已合并 PR #6 的 AMSI 安全字符与手动扩展排除开关，但不把它们默认接线' {
        $maintain.Contains('IncludeScriptExtension') | Should Be $true
        $deploy.Contains('IncludeScriptExtension') | Should Be $false
        $collector.Contains('AMSI 规避') | Should Be $true
        $collector.Contains("FromBase' + '64'") | Should Be $true
    }
}
