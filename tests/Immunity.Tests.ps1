#Requires -Version 5.1
<#
  P0 硬化测试：免疫耐受生命周期工具 + 卸载器安全契约。
  设计原则：
    · 全部在临时目录里跑（Add-ImmuneTolerance -Root），不碰真实 white list；
    · 一律以子进程方式调用脚本（脚本内有 exit，不能在同进程里 & 调用）；
    · 卸载器只验证"预览不产生副作用"，绝不真卸载。
#>

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$tolerance = Join-Path $root 'computer\Add-ImmuneTolerance.ps1'
$uninstall = Join-Path $root 'computer\Uninstall-Aegis.ps1'
$psExe = (Get-Process -Id $PID).Path

function New-ToleranceFixture {
    $dir = Join-Path $env:TEMP ('aegis-tol-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $obj = [ordered]@{
        version    = 2
        categories = [ordered]@{
            systemBaseline = [ordered]@{ label = '系统基线'; processNames = @('explorer', 'dwm'); hardPaths = @(); pathPrefixes = @(); cmdlinePatterns = @() }
            devTools       = [ordered]@{ label = '开发工具'; processNames = @('cmake'); hardPaths = @(); pathPrefixes = @(); cmdlinePatterns = @() }
        }
    }
    [System.IO.File]::WriteAllText((Join-Path $dir 'immune-tolerance.json'), ($obj | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
    return $dir
}

function Invoke-Tolerance {
    param([string]$Root, [string[]]$Extra)
    $args = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $tolerance) + $Extra + @('-Root', $Root, '-NoGit', '-NoReload')
    $out = & $psExe @args 2>&1 | Out-String
    return [pscustomobject]@{ Code = $LASTEXITCODE; Out = $out.Trim() }
}

function Get-Names {
    param([string]$Root, [string]$Category = 'systemBaseline')
    $obj = Get-Content -LiteralPath (Join-Path $Root 'immune-tolerance.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    return @($obj.categories.$Category.processNames)
}

Describe 'Add-ImmuneTolerance：预览与写盘边界' {
    It '预览不写盘，且输出含"预览"' {
        $dir = New-ToleranceFixture
        try {
            $before = (Get-FileHash -LiteralPath (Join-Path $dir 'immune-tolerance.json') -Algorithm SHA256).Hash
            $r = Invoke-Tolerance -Root $dir -Extra @('-ProcessName', 'windbg', '-Preview')
            $after = (Get-FileHash -LiteralPath (Join-Path $dir 'immune-tolerance.json') -Algorithm SHA256).Hash
            $r.Code | Should Be 0
            $r.Out | Should Match '预览'
            ($before -eq $after) | Should Be $true
        } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It '新增后 JSON 包含该进程，且只在指定分类' {
        $dir = New-ToleranceFixture
        try {
            $r = Invoke-Tolerance -Root $dir -Extra @('-ProcessName', 'windbg')
            $r.Code | Should Be 0
            (Get-Names -Root $dir) -contains 'windbg' | Should Be $true
            (Get-Names -Root $dir 'devTools') -contains 'windbg' | Should Be $false
        } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It '重复新增是幂等的（不重复写入）' {
        $dir = New-ToleranceFixture
        try {
            $null = Invoke-Tolerance -Root $dir -Extra @('-ProcessName', 'windbg')
            $r2 = Invoke-Tolerance -Root $dir -Extra @('-ProcessName', 'windbg')
            $r2.Code | Should Be 0
            $r2.Out | Should Match '已存在'
            $names = Get-Names -Root $dir
            @($names | Where-Object { $_ -eq 'windbg' }).Count | Should Be 1
        } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It '撤销后从名单移除' {
        $dir = New-ToleranceFixture
        try {
            $null = Invoke-Tolerance -Root $dir -Extra @('-ProcessName', 'windbg')
            $r = Invoke-Tolerance -Root $dir -Extra @('-ProcessName', 'windbg', '-Undo')
            $r.Code | Should Be 0
            (Get-Names -Root $dir) -contains 'windbg' | Should Be $false
        } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It '撤销一个不存在的进程：不报错、不改文件' {
        $dir = New-ToleranceFixture
        try {
            $before = (Get-FileHash -LiteralPath (Join-Path $dir 'immune-tolerance.json') -Algorithm SHA256).Hash
            $r = Invoke-Tolerance -Root $dir -Extra @('-ProcessName', 'nope', '-Undo')
            $after = (Get-FileHash -LiteralPath (Join-Path $dir 'immune-tolerance.json') -Algorithm SHA256).Hash
            $r.Code | Should Be 0
            ($before -eq $after) | Should Be $true
        } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It '非法进程名（路径穿越/通配符）被参数校验拒绝' {
        $dir = New-ToleranceFixture
        try {
            $r = Invoke-Tolerance -Root $dir -Extra @('-ProcessName', '..\..\evil')
            $r.Code | Should Not Be 0
            (Get-Names -Root $dir).Count | Should Be 2
        } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It '不存在的分类被拒绝（退出码非 0）' {
        $dir = New-ToleranceFixture
        try {
            $r = Invoke-Tolerance -Root $dir -Extra @('-ProcessName', 'x', '-Category', 'nope')
            $r.Code | Should Not Be 0
        } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It '白名单文件不存在时明确报错（不静默创建）' {
        $dir = Join-Path $env:TEMP ('aegis-tol-missing-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        try {
            $r = Invoke-Tolerance -Root $dir -Extra @('-ProcessName', 'windbg')
            $r.Code | Should Not Be 0
            (Test-Path -LiteralPath (Join-Path $dir 'immune-tolerance.json')) | Should Be $false
        } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Uninstall-Aegis：预览不产生副作用' {
    It '声明了 -Confirm / -RemoveFiles / -KeepBackup 参数（静态契约）' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($uninstall, [ref]$null, [ref]$null)
        $names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        $names -contains 'Confirm' | Should Be $true
        $names -contains 'RemoveFiles' | Should Be $true
        $names -contains 'KeepBackup' | Should Be $true
    }

    It '不加 -Confirm 时退出码 0、输出含预览、计划任务数量不变' {
        $before = @(Get-ScheduledTask -TaskName 'Aegis*' -ErrorAction SilentlyContinue).Count
        $out = & $psExe -NoProfile -ExecutionPolicy Bypass -File $uninstall 2>&1 | Out-String
        $code = $LASTEXITCODE
        $after = @(Get-ScheduledTask -TaskName 'Aegis*' -ErrorAction SilentlyContinue).Count
        $code | Should Be 0
        $out | Should Match '预览'
        $after | Should Be $before
        (Test-Path 'C:\Ops') | Should Be $true
    }

    It '-RemoveFiles 但不加 -Confirm 时仍不删文件' {
        $out = & $psExe -NoProfile -ExecutionPolicy Bypass -File $uninstall -RemoveFiles 2>&1 | Out-String
        $code = $LASTEXITCODE
        $code | Should Be 0
        $out | Should Match '删除 C:\\Ops 与 C:\\Logs'
        (Test-Path 'C:\Ops') | Should Be $true
    }

    It '预览分支出现在任何破坏性调用之前（静态顺序契约）' {
        $text = Get-Content -LiteralPath $uninstall -Raw -Encoding UTF8
        $previewIdx = $text.IndexOf('if (-not $Confirm)')
        $unregisterIdx = $text.IndexOf('Unregister-ScheduledTask')
        ($previewIdx -ge 0) | Should Be $true
        ($unregisterIdx -gt $previewIdx) | Should Be $true
    }
}
