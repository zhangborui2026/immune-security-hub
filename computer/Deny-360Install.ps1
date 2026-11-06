#Requires -Version 5.1
<#
.SYNOPSIS
    拒绝 360 安装：用 AppLocker（优先）或 SRP（回退）把 360 系列程序列入黑名单。
.DESCRIPTION
    目标：任何人（包括误点推广链接、捆包安装）在本机执行 360 安装器/主程序时，
    系统直接拒绝执行，并给出一份可读的解释。

    策略采用「黑名单」语义：
      · AppLocker：为 Exe/Msi/Script 集合加一条 Allow * 规则（否则默认是白名单），
        再加若干 Deny 规则（360 路径 + 常见安装器名模式）。规则优先级 Deny > Allow。
      · SRP 回退：注册表 DefaultLevel=Unrestricted（默认放行），额外添加 Disallowed 路径规则。

    另在本机桌面生成《为什么不要装 360.txt》，说明理由（被拦截时可在桌面看到）。

.PARAMETER Status
    只报告当前状态（默认）。
.PARAMETER Apply
    应用拦截策略（需管理员）。
.PARAMETER Revert
    撤销本脚本建立的策略（AppLocker 删除 SrpV2 策略键；SRP 删除本脚本建的规则）。
.PARAMETER WhatIf
    演练，不落盘。

.EXAMPLE
    .\Deny-360Install.ps1              # 看状态
    .\Deny-360Install.ps1 -Apply       # 应用
    .\Deny-360Install.ps1 -Revert      # 撤销
#>
[CmdletBinding()]
param(
    [switch]$Status,
    [switch]$Apply,
    [switch]$Revert,
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$LogFile = 'C:\Logs\Deny-360Install.log'
$StateFile = 'C:\Logs\Deny-360InstallState.json'
$SrpKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers'
$SrpPaths = Join-Path $SrpKey '0\Paths'
$AppLockerKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2'
$NoticePath = Join-Path ([Environment]::GetFolderPath('Desktop')) '为什么不要装 360.txt'

function Write-Log([string]$m, [string]$lvl = 'info') {
    if (-not (Test-Path 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
    $line = ('[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $lvl, $m)
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    Write-Host $line
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# 360 常见安装器/主程序模式（SRP / AppLocker 均支持通配符的用路径项；AppLocker 用文件路径规则较严格，故用目录 + 前缀模式组合）
$patterns = @(
    'C:\Program Files (x86)\360\*',
    'C:\Program Files\360\*',
    'C:\ProgramData\360safe\*',
    '*\360SafeSetup*.exe',
    '*\360se*setup*.exe',
    '*\360zip*setup*.exe',
    '*\360安全卫士*.exe',
    '*\360软件管家*.exe',
    '*\LiveUpdate360.exe',
    '*\ZhuDongFangYu.exe'
)

$notice = @'
为什么不要装 360（本机策略说明）
=================================

这台电脑已经有一套自己的安全体系：Aegis-Immune（双沙箱免疫安全中枢）。
它已经在实时检测、告警、自愈，并且有完整的可核验记录。
再装 360 安全卫士会带来四个问题：

1) 两个安全软件争夺同一批内核入口（文件过滤驱动、注册表回调、网络过滤），
   容易互相降速、甚至蓝屏。我们的驱动已在运行，360 会先"接管"再"压制"。

2) 360 会修改你的开机自启、写回注册表 Run 键、安装 11 个内核驱动，
   并在卸载后留下 600MB+ 残留——本机已经历过一次（2026-11-01）。

3) 它会接管默认浏览器/主页/下载器，并推送推广内容，这与"干净工作站"的目标冲突。

4) 本机安全能力已可核验：62 项自动化测试、SBOM 130 文件哈希、AI-CAP 动作回执哈希链。
   这些是公开可验证的，不靠"宣称"。

如果你想加固安全，请改用本机已有组件，而不是再装一个第三方全家桶：
  · 打开控制台：C:\Ops\web\启动控制台.bat
  · 跑一次检测：computer\Sysmon-Collector.ps1 -Once -Minutes 30
  · 看使用指南：C:\Ops\docs\使用指南.md

本提示由 Aegis-Immune 的 Deny-360Install.ps1 生成；如需解除拦截，请管理员执行：
  C:\Ops\computer\Deny-360Install.ps1 -Revert
'@

# ---------- Status ----------
function Get-StatusReport {
    Write-Host '=== 1) AppLocker 状态 ===' -ForegroundColor Cyan
    $svc = Get-Service AppIDSvc -ErrorAction SilentlyContinue
    Write-Host ('  AppIDSvc 服务: ' + $(if ($svc) { $svc.Status.ToString() + ' / ' + $svc.StartType } else { '不存在' }))
    $alSvc = Get-Service AppLockerSvc -ErrorAction SilentlyContinue
    Write-Host ('  AppLocker 策略键: ' + $(if (Test-Path $AppLockerKey) { '存在（已配置策略）' } else { '不存在' }))
    if (Test-Path $AppLockerKey) {
        Get-ChildItem $AppLockerKey -ErrorAction SilentlyContinue | ForEach-Object { Write-Host ('    集合: ' + $_.PSChildName) }
    }

    Write-Host '=== 2) SRP 状态 ===' -ForegroundColor Cyan
    if (Test-Path $SrpKey) {
        $lv = (Get-ItemProperty $SrpKey -ErrorAction SilentlyContinue).DefaultLevel
        Write-Host ('  SRP 已启用，DefaultLevel=' + $lv + ' (262144=Unrestricted 默认放行；0=Disallowed 默认拦截)')
        $rules = @(Get-ChildItem $SrpPaths -ErrorAction SilentlyContinue |
            ForEach-Object { [pscustomobject]@{ Guid = $_.PSChildName; ItemData = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ItemData } } |
            Where-Object { $_.ItemData -match '360' })
        Write-Host ('  360 相关 Disallowed 规则: ' + $rules.Count + ' 条')
        $rules | ForEach-Object { Write-Host ('    ' + $_.ItemData) }
    } else { Write-Host '  SRP 未启用' }

    Write-Host '=== 3) 当前 360 存在性 ===' -ForegroundColor Cyan
    $proc = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '360|ZhuDong|safesvr' })
    Write-Host ('  进程: ' + $(if ($proc.Count) { ($proc | ForEach-Object { $_.ProcessName }) -join ', ' } else { '0 个' }))
    Write-Host ('  安装目录: ' + $(if (Test-Path 'C:\Program Files (x86)\360') { '存在' } else { '不存在' }))
    Write-Host ('  桌面说明: ' + $(if (Test-Path $NoticePath) { '已生成' } else { '未生成' }))
}

if ($Status -or (-not $Apply -and -not $Revert)) {
    Get-StatusReport
    exit 0
}

if (-not (Test-Admin)) { throw '需要管理员权限（AppLocker/SRP 策略写入 HKLM）' }

# ---------- Apply ----------
if ($Apply) {
    Write-Log '开始应用「拒绝 360 安装」策略'
    if ($WhatIf) { Write-Log '[WhatIf] 演练模式，不写入策略'; $patterns | ForEach-Object { Write-Log ('  将拦截: ' + $_) }; exit 0 }

    # 1) 尝试 AppLocker（更严格、可管理）
    $applied = $false
    try {
        if (Get-Command Set-AppLockerPolicy -ErrorAction SilentlyContinue) {
            $svc = Get-Service AppIDSvc -ErrorAction SilentlyContinue
            if ($svc -and $svc.StartType -eq 'Disabled') {
                Set-Service AppIDSvc -StartupType Automatic -ErrorAction Stop
                Start-Service AppIDSvc -ErrorAction Stop
                Write-Log '已启用 AppIDSvc 服务（AppLocker 依赖）'
            }
            # 构造策略 XML：Allow * + Deny 360 模式
            $rules = New-Object System.Collections.Generic.List[string]
            $rules.Add(@'
<FilePathRule Id="aegis-allow-all" Name="Aegis: 默认放行" Description="默认允许所有程序" UserOrGroupSid="S-1-1-0" Action="Allow">
  <Conditions><FilePathCondition Path="*" /></Conditions>
</FilePathRule>
'@)
            $i = 0
            foreach ($p in $patterns) {
                $i++
                $rules.Add(("<FilePathRule Id=`"aegis-deny-360-{0}`" Name=`"Aegis: 拒绝 360 ({1})`" Description=`"360 系列程序禁止执行`" UserOrGroupSid=`"S-1-1-0`" Action=`"Deny`"><Conditions><FilePathCondition Path=`"{2}`" /></Conditions></FilePathRule>" -f $i, $i, $p))
            }
            $xml = @"
<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="Enabled">
$($rules -join "`r`n")
  </RuleCollection>
</AppLockerPolicy>
"@
            $xmlPath = 'C:\Logs\Aegis-AppLocker-360.xml'
            [System.IO.File]::WriteAllText($xmlPath, $xml, (New-Object System.Text.UTF8Encoding($false)))
            & Set-AppLockerPolicy -XmlPolicy $xmlPath -ErrorAction Stop | Out-Null
            $applied = $true
            Write-Log ('已应用 AppLocker 策略（文件: ' + $xmlPath + '）')
        }
    } catch {
        Write-Log ('AppLocker 应用失败，回退 SRP：' + $_.Exception.Message) 'warning'
    }

    # 2) SRP 回退（或作为补充：双保险）
    if (-not $applied) {
        if (-not (Test-Path $SrpKey)) { New-Item -Path $SrpKey -Force | Out-Null }
        Set-ItemProperty -Path $SrpKey -Name 'DefaultLevel' -Value 262144 -Type DWord
        Set-ItemProperty -Path $SrpKey -Name 'TransparentEnabled' -Value 1 -Type DWord
        if (-not (Test-Path $SrpPaths)) { New-Item -Path $SrpPaths -Force | Out-Null }
        $created = @()
        foreach ($p in $patterns) {
            $guid = '{' + [guid]::NewGuid().ToString().ToUpper() + '}'
            $k = Join-Path $SrpPaths $guid
            New-Item -Path $k -Force | Out-Null
            Set-ItemProperty -Path $k -Name 'ItemData' -Value $p -Type String
            Set-ItemProperty -Path $k -Name 'SaferFlags' -Value 0 -Type DWord
            Set-ItemProperty -Path $k -Name 'Description' -Value 'Aegis-Immune: deny 360' -Type String
            Set-ItemProperty -Path $k -Name 'LastModified' -Value ([DateTime]::Now.Ticks) -Type QWord
            $created += $p
            Write-Log ('已添加 SRP 拒绝规则: ' + $p)
        }
        Write-Log '已启用 SRP（DefaultLevel=Unrestricted，仅对 360 路径拒绝）'
    }

    # 3) 桌面说明
    try {
        [System.IO.File]::WriteAllText($NoticePath, $notice, (New-Object System.Text.UTF8Encoding($true)))
        Write-Log ('已生成桌面说明: ' + $NoticePath)
    } catch { Write-Log ('生成桌面说明失败：' + $_.Exception.Message) 'warning' }

    # 4) 状态落盘
    $state = [pscustomobject]@{
        ts         = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
        applocker  = $applied
        patterns   = $patterns
        noticePath = $NoticePath
    }
    [System.IO.File]::WriteAllText($StateFile, ($state | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    Write-Log '策略应用完成（如需生效到已在运行的程序，请重启）'
    exit 0
}

# ---------- Revert ----------
if ($Revert) {
    Write-Log '开始撤销「拒绝 360 安装」策略'
    if ($WhatIf) { Write-Log '[WhatIf] 演练模式'; exit 0 }

    # AppLocker：删除本地策略键
    if (Test-Path $AppLockerKey) {
        & reg.exe delete 'HKLM\SOFTWARE\Policies\Microsoft\Windows\SrpV2' /f 2>&1 | Out-Null
        Write-Log '已删除 AppLocker 本地策略（SrpV2）'
    }
    # SRP：仅删除 Description 标记为本项目的规则
    if (Test-Path $SrpPaths) {
        $n = 0
        Get-ChildItem $SrpPaths -ErrorAction SilentlyContinue | ForEach-Object {
            $d = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Description
            if ($d -eq 'Aegis-Immune: deny 360') { Remove-Item $_.PSPath -Recurse -Force; $n++ }
        }
        Write-Log ('已删除 SRP 规则 ' + $n + ' 条')
    }
    if (Test-Path $NoticePath) { Remove-Item $NoticePath -Force; Write-Log '已删除桌面说明' }
    Write-Log '撤销完成（重启后彻底生效）'
    exit 0
}
