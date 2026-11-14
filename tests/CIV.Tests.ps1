#Requires -Version 5.1
<#
.SYNOPSIS
    CIV 响应测试套件：纯函数判定 + 命令翻译（不碰系统、不需要 Sysmon、不需要管理员）。
.DESCRIPTION
    分工：
      · 本文件覆盖 CIV 的判定语义（毒株归因 / 分期 / 四道剿门槛 / 抚剿顺序）；
      · core/civ.py 的同名语义由 tests/test_civ.py 覆盖，两边判据必须一致（改动请双跑）。
    所有用例都点源 -LoadOnly 拿函数，不跑主流程、不探测本机、不写日志。
#>
$ErrorActionPreference = 'Continue'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
. (Join-Path $root 'computer\Invoke-CIVResponse.ps1') -LoadOnly

function New-TestPosture {
    param([hashtable]$Broken = @{})
    $out = @()
    foreach ($spec in $script:Assets) {
        if ($Broken.ContainsKey($spec.id)) {
            $out += [pscustomobject]@{ id = $spec.id; Healthy = [bool]$Broken[$spec.id]; Evidence = '测试' }
        }
        else {
            $out += [pscustomobject]@{ id = $spec.id; Healthy = $true; Evidence = '测试' }
        }
    }
    return $out
}

function New-TestAlert {
    param([string]$Rule = 'R8', [string]$Image = 'C:\Users\u\AppData\Local\Temp\svc.exe',
        [string]$Cmdline = '', [string]$Level = 'high')
    return [pscustomobject]@{ Ts = (Get-Date).ToString('o'); Rule = $Rule; Level = $Level
        Image = $Image; Target = ''; Cmdline = $Cmdline
    }
}

Describe 'Get-CIVStrainFor（毒株归因：共享规则必须靠文本细分）' {

    It 'R8 + 关闭实时防护 → C1（免疫抑制）' {
        (Get-CIVStrainFor -Rule 'R8' -Text 'Set-MpPreference -DisableRealtimeMonitoring $true') -join ',' | Should Be 'C1'
    }

    It 'R8 + 关防火墙 → C4（屏障穿孔）' {
        (Get-CIVStrainFor -Rule 'R8' -Text 'netsh advfirewall set allprofiles state off') -join ',' | Should Be 'C4'
    }

    It 'R8 + 停安全服务 → C2（免疫细胞溶解）' {
        (Get-CIVStrainFor -Rule 'R8' -Text 'net stop WinDefend') -join ',' | Should Be 'C2'
        (Get-CIVStrainFor -Rule 'R8' -Text 'sc stop Sysmon64') -join ',' | Should Be 'C2'
    }

    It '命令行缺失时退回规则号（注入类事件没有命令行）' {
        (Get-CIVStrainFor -Rule 'R17') -join ',' | Should Be 'C2'
        (Get-CIVStrainFor -Rule 'R8' -Text '') -join ',' | Should Be 'C1,C2,C4'
    }

    It '清日志 → C3；删卷影 → C5；无关规则 → 空' {
        (Get-CIVStrainFor -Rule 'R9') -join ',' | Should Be 'C3'
        (Get-CIVStrainFor -Rule 'R10') -join ',' | Should Be 'C5'
        @(Get-CIVStrainFor -Rule 'R99').Count | Should Be 0
    }
}

Describe 'Complete-CIVPosture / Get-CIVIndex（分母永远是全部资产）' {

    It '部分姿态补全为 8 项，缺失记为未探测' {
        $p = Complete-CIVPosture -Posture @([pscustomobject]@{ id = 'sensor'; Healthy = $false; Evidence = 'x' })
        @($p).Count | Should Be $script:Assets.Count
        ($p | Where-Object { $_.id -eq 'sensor' }).Healthy | Should Be $false
        ($p | Where-Object { $_.id -eq 'firewall' }).Healthy | Should Be $null
    }

    It '全部健康 → 指数 100' {
        Get-CIVIndex -Posture (New-TestPosture) | Should Be 100
    }

    It '断两条关键资产（3+3/19）→ 指数 68' {
        Get-CIVIndex -Posture (New-TestPosture -Broken @{ 'av-realtime' = $false; 'sensor' = $false }) | Should Be 68
    }

    It '未探测不计入缺口（否则离线复算会假红）' {
        $p = @($script:Assets | ForEach-Object { [pscustomobject]@{ id = $_.id; Healthy = $null; Evidence = '未探测' } })
        Get-CIVIndex -Posture $p | Should Be 100
    }
}

Describe 'Get-CIVStage（五档分期）' {

    It '无缺口无证据 → 阴性' {
        Get-CIVStage -Index 100 -CriticalBroken 0 -HasBroken $false -EvidenceCount 0 | Should Be '阴性（免疫完整）'
    }

    It '缺口存在但无活动证据 → 潜伏期' {
        Get-CIVStage -Index 90 -CriticalBroken 0 -HasBroken $true -EvidenceCount 0 | Should Be '潜伏期（缺口存在、无活动）'
    }

    It '小缺口 + 有证据 → 急性期' {
        Get-CIVStage -Index 90 -CriticalBroken 0 -HasBroken $true -EvidenceCount 3 | Should Be '急性期（新近受损）'
    }

    It '指数跌破 75 → 免疫缺陷期' {
        Get-CIVStage -Index 68 -CriticalBroken 0 -HasBroken $true -EvidenceCount 0 | Should Be '免疫缺陷期（多层缺失）'
    }

    It '指数跌破 40 或关键资产 ≥3 → 免疫崩溃期' {
        Get-CIVStage -Index 37 -CriticalBroken 0 -HasBroken $true -EvidenceCount 0 | Should Be '免疫崩溃期（机会性感染已发生）'
        Get-CIVStage -Index 68 -CriticalBroken 3 -HasBroken $true -EvidenceCount 0 | Should Be '免疫崩溃期（机会性感染已发生）'
    }
}

Describe 'Test-CIVEradication（以剿为柱：四道门槛）' {

    It '未抚过 → 不剿' {
        (Test-CIVEradication -Rounds 0 -Hits 9 -ToleranceHealthy $true -Image 'C:\Temp\a.exe').Ok | Should Be $false
    }

    It '证据不足（<2 条）→ 不剿' {
        (Test-CIVEradication -Rounds 1 -Hits 1 -ToleranceHealthy $true -Image 'C:\Temp\a.exe').Ok | Should Be $false
    }

    It '白名单不健康 → fail-closed' {
        (Test-CIVEradication -Rounds 1 -Hits 9 -ToleranceHealthy $false -Image 'C:\Temp\a.exe').Reason | Should Match 'fail-closed'
    }

    It '系统关键进程 → 禁区' {
        (Test-CIVEradication -Rounds 1 -Hits 9 -ToleranceHealthy $true -Image 'C:\Windows\System32\lsass.exe').Reason | Should Match '禁区'
    }

    It '系统目录 → 不剿' {
        (Test-CIVEradication -Rounds 1 -Hits 9 -ToleranceHealthy $true -Image 'C:\Windows\Temp\a.exe').Reason | Should Match '系统目录'
    }

    It '路径含引号 → 拒绝（防命令注入）' {
        (Test-CIVEradication -Rounds 1 -Hits 9 -ToleranceHealthy $true -Image 'C:\Temp\a".exe').Reason | Should Match '命令注入'
    }

    It '四道全过 → 允许剿' {
        (Test-CIVEradication -Rounds 1 -Hits 2 -ToleranceHealthy $true -Image 'C:\Temp\a.exe').Ok | Should Be $true
    }
}

Describe 'New-CIVPlan（先抚后剿 / 抚为主 / 剿为柱）' {

    It '首轮只抚：剿为空、且明确说明原因' {
        $d = Get-CIVDiagnosis -Posture (New-TestPosture -Broken @{ 'av-realtime' = $false }) `
            -Alerts @((New-TestAlert), (New-TestAlert -Rule 'R9'))
        $p = New-CIVPlan -Diagnosis $d -Rounds 0 -ToleranceHealthy $true
        @($p.Eradicate).Count | Should Be 0
        @($p.Pacify).Count -gt 0 | Should Be $true
        ($p.Blocked.Count -gt 0) | Should Be $true
        ($p.Notes -join ' ') | Should Match '先抚后剿'
    }

    It '第二轮有重复证据 → 生成剿 + 追击' {
        $d = Get-CIVDiagnosis -Posture (New-TestPosture -Broken @{ 'av-realtime' = $false }) `
            -Alerts @((New-TestAlert), (New-TestAlert -Rule 'R9'))
        $p = New-CIVPlan -Diagnosis $d -Rounds 1 -ToleranceHealthy $true
        @($p.Eradicate | Where-Object { $_.Key -like 'strike:*' }).Count | Should Be 1
        @($p.Eradicate | Where-Object { $_.Key -like 'pursue:*' }).Count | Should Be 1
        $p.DestructiveCount | Should Be 1
    }

    It '关键资产优先修（敌进我退），非关键走扰动' {
        $d = Get-CIVDiagnosis -Posture (New-TestPosture -Broken @{ 'av-realtime' = $false; 'av-signature' = $false }) -Alerts @()
        $p = New-CIVPlan -Diagnosis $d -Rounds 0 -ToleranceHealthy $true
        $repairs = @($p.Pacify | Where-Object { $_.Key -like 'repair:*' })
        $repairs[0].Key | Should Be 'repair:av-realtime'
        $repairs[0].Ladder | Should Be '敌进我退'
        ($repairs | Where-Object { $_.Key -eq 'repair:av-signature' }).Ladder | Should Be '敌驻我扰'
    }

    It '机会性感染先冻结，不当场杀' {
        $d = Get-CIVDiagnosis -Posture (New-TestPosture) -Alerts @((New-TestAlert -Rule 'R3' -Image 'C:\Temp\dl.exe'))
        $p = New-CIVPlan -Diagnosis $d -Rounds 1 -ToleranceHealthy $true
        $freeze = @($p.Pacify | Where-Object { $_.Key -like 'freeze:*' })
        $freeze.Count | Should Be 1
        $freeze[0].Destructive | Should Be $false
    }

    It '白名单不健康时，即使抚了多轮也不剿' {
        $d = Get-CIVDiagnosis -Posture (New-TestPosture -Broken @{ 'sensor' = $false }) `
            -Alerts @((New-TestAlert), (New-TestAlert -Rule 'R9'))
        $p = New-CIVPlan -Diagnosis $d -Rounds 5 -ToleranceHealthy $false
        @($p.Eradicate).Count | Should Be 0
        (($p.Blocked | ForEach-Object { $_.Reason }) -join ' ') | Should Match 'fail-closed'
    }

    It '可疑路径的镜像被拦在处置之外' {
        $d = Get-CIVDiagnosis -Posture (New-TestPosture) -Alerts @((New-TestAlert -Rule 'R3' -Image 'C:\Temp\a".exe'))
        $p = New-CIVPlan -Diagnosis $d -Rounds 1 -ToleranceHealthy $true
        @($p.Pacify | Where-Object { $_.Key -like 'freeze:*' }).Count | Should Be 0
        (($p.Blocked | ForEach-Object { $_.Reason }) -join ' ') | Should Match '可疑字符'
    }
}

Describe 'Get-CIVCommands（动作 → 命令，只翻译不执行）' {

    It '每类修复动作都有命令，且不含占位符' {
        foreach ($id in @('av-realtime', 'av-signature', 'sensor', 'firewall', 'audit', 'log', 'recovery', 'integrity')) {
            $cmds = @(Get-CIVCommands -Key ('repair:' + $id))
            $cmds.Count -gt 0 | Should Be $true
            ($cmds | Where-Object { $_ -like '#*' }).Count | Should Be 0
        }
    }

    It '修复实时防护 = 把开关拨回 False' {
        ((Get-CIVCommands -Key 'repair:av-realtime') -join ' ') | Should Match 'DisableRealtimeMonitoring \$false'
    }

    It '剿的命令必须同时含取证、隔离与终止' {
        $t = (Get-CIVCommands -Key 'strike:C:\Temp\a.exe') -join ' '
        $t | Should Match 'Get-FileHash'
        $t | Should Match 'Move-Item'
        $t | Should Match 'taskkill'
    }

    It '未知动作以注释形式暴露，不静默丢弃' {
        (Get-CIVCommands -Key 'nope:x')[0] | Should Match '^#'
    }

    It '退守复用游击战引擎（不重复实现）' {
        (Get-CIVCommands -Key 'freeze:C:\Temp\a.exe') -join ' ' | Should Match 'Guerrilla-Response.ps1'
    }
}
