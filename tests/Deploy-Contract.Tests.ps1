#Requires -Version 5.1
<#
  P3 硬化：Deploy-All 的"静态幂等契约"。
  说明（诚实）：真幂等需要隔离环境连跑两次并比对系统状态；本机不允许反复部署，
  所以这里只做**静态契约断言**——检查脚本里"可重复执行所需的关键写法"是否存在。
  这不能证明幂等，只能防"被改成明显非幂等"。
#>

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$deploy = Join-Path $root 'computer\Deploy-All.ps1'
$text = Get-Content -LiteralPath $deploy -Raw -Encoding UTF8
$ast = [System.Management.Automation.Language.Parser]::ParseFile($deploy, [ref]$null, [ref]$null)

Describe 'Deploy-All：静态幂等契约' {
    It '脚本可被 PowerShell Parser 无错解析' {
        $errs = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($deploy, [ref]$null, [ref]$errs)
        @($errs).Count | Should Be 0
    }

    It '无参数（部署入口不接受参数，避免误用）' {
        $params = @($ast.ParamBlock.Parameters)
        $params.Count | Should Be 0
    }

    It '创建目录一律带 -Force（重复执行不报错）' {
        $newItemLines = @($text -split "`n" | Where-Object { $_ -match 'New-Item\s+-ItemType\s+Directory' })
        $newItemLines.Count | Should BeGreaterThan 0
        $withForce = @($newItemLines | Where-Object { $_ -match '-Force' })
        $withForce.Count | Should Be $newItemLines.Count
    }

    It '注册计划任务走"覆盖"语义（schtasks /Create ... /F 或 Register-ScheduledTask -Force）' {
        $lines = @($text -split "`n")
        $regLines = @($lines | Where-Object { $_ -match 'Register-ScheduledTask' })
        $schLines = @($lines | Where-Object { $_ -match 'schtasks(\.exe)?\s+/Create|schtasks\.exe.+?/Create' })
        ($regLines.Count + $schLines.Count) | Should BeGreaterThan 0
        # 两种写法都必须带覆盖开关，否则重复部署会失败/残留旧定义
        @($regLines | Where-Object { $_ -notmatch '-Force' }).Count | Should Be 0
        @($schLines | Where-Object { $_ -notmatch '/F' }).Count | Should Be 0
    }

    It '结束进程前做"多进程互拉"防护（Stop-Process -Force 存在）' {
        $text | Should Match 'Stop-Process[^\n]*(-Force|/F)'
    }

    It '不包含"删除整个 C:\Ops"这类破坏性指令' {
        $text | Should Not Match 'Remove-Item[^\n]*C:\\Ops(\s|$|")'
    }

    It '写入的白名单/加载脚本是确定性内容（无随机数、无时间戳参与内容）' {
        # 关键文件的内容若掺入 Get-Random/Get-Date，重复部署会产生不同文件 → 不幂等
        $genLines = @($text -split "`n" | Where-Object { $_ -match 'immune-tolerance|Load-Immunity' })
        $genLines.Count | Should BeGreaterThan 0
        @($genLines | Where-Object { $_ -match 'Get-Random|Get-Date' }).Count | Should Be 0
    }

    It '部署产物清单里有 Load-Immunity.ps1 与 immune-tolerance.json（核心依赖）' {
        $text | Should Match 'Load-Immunity\.ps1'
        $text | Should Match 'immune-tolerance\.json'
    }
}
