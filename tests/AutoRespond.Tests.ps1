#Requires -Version 5.1
<#
  自动查杀（游击战模式）契约测试。
  原则：只测决策与护栏，不真的杀进程、不改系统。
#>

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$script = Join-Path $root 'computer\Auto-Respond.ps1'
$config = Join-Path $root 'computer\auto-respond.json'

function New-TestAlerts([string]$path) {
    $now = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    $items = @(
        @{ ts = $now; rule = 'R3'; level = 'high'; image = 'C:\Windows\System32\lsass.exe'; pid = '700'; detail = 'protected' },
        @{ ts = $now; rule = 'R2'; level = 'high'; image = 'C:\Program Files\Microsoft VS Code\Code.exe'; pid = '1234'; detail = 'allowlist' },
        @{ ts = $now; rule = 'R3'; level = 'medium'; image = 'C:\Temp\a.exe'; pid = '5555'; detail = 'medium' },
        @{ ts = $now; rule = 'R16'; level = 'high'; image = 'C:\Users\Administrator\AppData\Local\Temp\evil.exe'; pid = '4321'; detail = 'ifeo' },
        @{ ts = $now; rule = 'R19'; level = 'high'; image = 'C:\Users\Administrator\Downloads\trojan.exe'; pid = '9999'; detail = 'tamper' },
        @{ ts = $now; rule = 'R-360'; level = 'high'; image = ''; pid = ''; detail = 'sentinel' }
    )
    $lines = $items | ForEach-Object { ($_ | ConvertTo-Json -Compress) }
    [System.IO.File]::WriteAllLines($path, $lines, (New-Object System.Text.UTF8Encoding($false)))
}

Describe 'Auto-Respond：自动查杀（游击战模式）' {
    It '脚本存在且可解析；声明关键参数' {
        (Test-Path -LiteralPath $script) | Should Be $true
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$null, [ref]$null)
        $names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($n in 'AlertsPath', 'Apply', 'DecideOnly', 'SimulateAlerts', 'KillRules', 'ContainRules', 'MaxPerHour') {
            $names -contains $n | Should Be $true
        }
    }

    It '默认配置为关闭（enabled=false），且 killRules 仅 R16/R19' {
        (Test-Path -LiteralPath $config) | Should Be $true
        $c = Get-Content -LiteralPath $config -Raw -Encoding UTF8 | ConvertFrom-Json
        $c.enabled | Should Be $false
        ($c.killRules -join ',') | Should Be 'R16,R19'
        ($c.containRules -join ',') | Should Be 'R2,R3'
    }

    It 'enabled=false 时 -Apply 拒绝执行' {
        # 用临时配置（临时目录没有 auto-respond.local.json），避免本机 local 覆盖影响测试
        $tmpDir = Join-Path $env:TEMP ('arcfg-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
        $cfgPath = Join-Path $tmpDir 'auto-respond.json'
        '{ "enabled": false }' | Set-Content -LiteralPath $cfgPath -Encoding UTF8
        try {
            $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -Apply -ConfigPath $cfgPath 2>&1 | Out-String
            $out | Should Match 'enabled=false'
        } finally { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It '决策：系统关键进程 / 白名单 / 中危 均被跳过' {
        $tmp = Join-Path $env:TEMP ('ar-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.jsonl')
        try {
            New-TestAlerts $tmp
            $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -DecideOnly -SimulateAlerts $tmp 2>&1 | Out-String
            $out | Should Match '拟处理目标: 2 个'
            $out | Should Match 'evil'
            $out | Should Match 'trojan'
            $out | Should Not Match '\[Code\]'
            $out | Should Not Match '\[lsass\]'
        } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }

    It '不含真实杀进程命令在无 -Apply 时执行（干跑）' {
        $tmp = Join-Path $env:TEMP ('ar2-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.jsonl')
        try {
            New-TestAlerts $tmp
            $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -SimulateAlerts $tmp 2>&1 | Out-String
            # 干跑：模拟 PID 不存在 → 应显示"跳过"，且绝不应出现"已处置"
            $out | Should Match '跳过: 进程已不存在'
            $out | Should Not Match '已处置'
        } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }

    It '安全护栏：保护名单与项目组件名单不为空' {
        $text = Get-Content -LiteralPath $script -Raw -Encoding UTF8
        $text | Should Match 'ProtectedNames'
        $text | Should Match "'lsass'"
        $text | Should Match 'OwnNames'
        $text | Should Match 'skipWindowsDir'
    }
}

$confirm = Join-Path $root 'computer\Confirm-Quarantine.ps1'

Describe 'Confirm-Quarantine：人工确认后查杀' {
    It '脚本存在且可解析；声明交互/批准/拒绝参数' {
        (Test-Path -LiteralPath $confirm) | Should Be $true
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($confirm, [ref]$null, [ref]$null)
        $names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($n in 'Interactive', 'List', 'Approve', 'Deny', 'AllApprove') {
            $names -contains $n | Should Be $true
        }
    }

    It '列表模式在无待确认时输出提示' {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $confirm -List 2>&1 | Out-String
        $out | Should Match '没有待确认|待确认处置项'
    }

    It 'Auto-Respond 支持"先控制后确认"（ContainOnly/Prompt/AutoKill 参数）' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$null, [ref]$null)
        $names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($n in 'ContainOnly', 'Prompt', 'AutoKill') { $names -contains $n | Should Be $true }
    }

    It 'Auto-Respond 含 local 覆盖（本地启用、仓库默认关闭）' {
        $text = Get-Content -LiteralPath $script -Raw -Encoding UTF8
        $text | Should Match 'auto-respond\.local\.json'
        $text | Should Match 'Get-Pending'
    }
}
