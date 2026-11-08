#Requires -Version 5.1
<#
  发布自动化与观察报告工具契约测试（只测静态契约/安全默认/只读汇总，不真正发布）。
#>

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$release = Join-Path $root 'tools\Release.ps1'
$report = Join-Path $root 'tools\Report-AutoRespond.ps1'

Describe 'Release.ps1：一键发布' {
    It '脚本存在且可解析；声明关键参数' {
        (Test-Path -LiteralPath $release) | Should Be $true
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($release, [ref]$null, [ref]$null)
        $names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($n in 'Version', 'SkipCi', 'Push', 'DryRun', 'Date') {
            $names -contains $n | Should Be $true
        }
    }

    It '包含三道安全闸：工作区不干净拒绝 / tag 已存在拒绝 / 版本必须递增' {
        $text = Get-Content -LiteralPath $release -Raw -Encoding UTF8
        $text | Should Match '工作区不干净'
        $text | Should Match '已存在——拒绝移动已发布 tag'
        $text | Should Match '必须大于最新 tag'
    }

    It '必须先有发布说明文档才允许发布' {
        $text = Get-Content -LiteralPath $release -Raw -Encoding UTF8
        $text | Should Match '缺少发布说明'
        $text | Should Match 'RELEASE-NOTES-'
    }

    It '版本格式非法时快速失败（不修改任何东西）' {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $release -Version 'not-a-version' 2>&1 | Out-String
        $out | Should Match '版本格式不对'
    }

    It '会生成 Release 正文并打印 SHA256' {
        $text = Get-Content -LiteralPath $release -Raw -Encoding UTF8
        $text | Should Match 'RELEASE-BODY-'
        $text | Should Match 'SHA256'
        $text | Should Match 'Build-Release.ps1'
    }
}

Describe 'Report-AutoRespond.ps1：自动查杀观察报告' {
    It '脚本存在且可解析；声明 Days/Json/LogFile 参数' {
        (Test-Path -LiteralPath $report) | Should Be $true
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($report, [ref]$null, [ref]$null)
        $names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($n in 'Days', 'Json', 'LogFile', 'PendingFile', 'QuarantineDir') { $names -contains $n | Should Be $true }
    }

    It '日志不存在时输出 0 事件且退出码 0（只读，不报错）' {
        $tmpLog = Join-Path $env:TEMP ('ar-missing-' + [guid]::NewGuid().ToString('N').Substring(0, 6) + '.jsonl')
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $report -LogFile $tmpLog -Json (Join-Path $env:TEMP 'ar-report-0.json') 2>&1 | Out-String
        $out | Should Match '事件总数: 0'
    }

    It '能从合成日志统计总数/规则/结果，并写出 JSON' {
        $tmpDir = Join-Path $env:TEMP ('ar-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
        New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
        $log = Join-Path $tmpDir 'AutoRespond.jsonl'
        $pending = Join-Path $tmpDir 'pending.json'
        $json = Join-Path $tmpDir 'report.json'
        $now = (Get-Date).ToString('o')
        $lines = @(
            (@{ ts = $now; id = 'a1'; pid = 100; name = 'x'; rule = 'R16'; result = 'contained-pending'; actions = @('retreat:suspend-tree') } | ConvertTo-Json -Compress),
            (@{ ts = $now; id = 'a1'; pid = 100; name = 'x'; rule = 'R16'; result = 'terminated'; actions = @('approve', 'kill') } | ConvertTo-Json -Compress),
            (@{ ts = $now; id = 'a2'; pid = 200; name = 'y'; rule = 'R19'; result = 'held'; actions = @('deny') } | ConvertTo-Json -Compress)
        )
        [System.IO.File]::WriteAllLines($log, $lines, (New-Object System.Text.UTF8Encoding($false)))
        try {
            $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $report -LogFile $log -PendingFile $pending -QuarantineDir $tmpDir -Json $json 2>&1 | Out-String
            $out | Should Match '事件总数: 3'
            $out | Should Match 'R16'
            $out | Should Match 'R19'
            (Test-Path -LiteralPath $json) | Should Be $true
            $j = Get-Content -LiteralPath $json -Raw -Encoding UTF8 | ConvertFrom-Json
            $j.total | Should Be 3
        } finally { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It '含"误报判断标准"提示（便于观察期人工核对）' {
        $text = Get-Content -LiteralPath $report -Raw -Encoding UTF8
        $text | Should Match '误报判断标准'
    }
}
