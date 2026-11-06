#Requires -Version 5.1
<#
.SYNOPSIS
    拒绝 360 安装（SRP 策略版，本机实测有效）。
.DESCRIPTION
    2026-11-06 实测结论：
      · SRP 目录规则有效：C:\Program Files (x86)\360\* 内的 exe 被系统拒绝
      · SRP 文件名通配规则有效：C:\Users\管理员\Desktop\*360*.exe 被系统拒绝
      · AppLocker 在本机不可用：其"允许所有"规则未能正确建立，一旦启用会拦截全部程序（已实测并回滚）
    因此本脚本采用 SRP 黑名单模式：
      · DefaultLevel = Unrestricted（默认放行一切程序）
      · 追加 Disallowed 路径规则（360 安装目录 + 各用户下载/桌面/临时目录中的 *360* 程序 + 其它盘符的安装包命名）
    同时生成桌面说明《为什么不要装 360.txt》。

.PARAMETER Status   查看当前状态（默认）
.PARAMETER Apply    应用策略
.PARAMETER Revert   撤销本脚本建立的规则
.PARAMETER WhatIf   演练，不写入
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

$SrpKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers'
$SrpPaths = Join-Path $SrpKey '0\Paths'
$Mark = 'Aegis-Immune: deny 360'
$LogFile = 'C:\Logs\Deny-360Install.log'
$NoticePath = Join-Path ([Environment]::GetFolderPath('Desktop')) '为什么不要装 360.txt'

function Write-Log([string]$m, [string]$lvl = 'info') {
    if (-not (Test-Path 'C:\Logs')) { New-Item -ItemType Directory -Path 'C:\Logs' -Force | Out-Null }
    $line = ('[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $lvl, $m)
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    Write-Host $line
}

function Get-DenyPatterns {
    $list = [System.Collections.Generic.List[string]]::new()
    # 默认安装位置（不论谁装到这儿都拦）
    $list.Add('C:\Program Files (x86)\360\*')
    $list.Add('C:\Program Files\360\*')
    $list.Add('C:\ProgramData\360safe\*')
    $list.Add('C:\ProgramData\360\*')
    $list.Add('C:\ProgramData\360SD\*')
    # 每个用户的可疑来源目录
    foreach ($u in @(Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
        $base = $u.FullName
        foreach ($sub in @('Desktop', 'Downloads')) {
            $list.Add((Join-Path $base "$sub\*360*.exe"))
            $list.Add((Join-Path $base "$sub\*360*.msi"))
        }
        $list.Add((Join-Path $base 'AppData\Local\Temp\*360*.exe'))
        $list.Add((Join-Path $base 'AppData\Roaming\*360*.exe'))
    }
    # 其它盘符下的常见安装包命名
    foreach ($d in @('D:', 'E:', 'F:')) {
        if (Test-Path ($d + '\')) {
            $list.Add($d + '\*\*360*Setup*.exe')
            $list.Add($d + '\*\*360*Setup*.msi')
        }
    }
    return @($list | Select-Object -Unique)
}

$notice = @'
为什么这台电脑不建议装 360
==========================

一句话：这台电脑已经有一个"自己家的保安"在值班，不需要再请一个。


【一、已经有保安了】

你电脑里装着一套叫 Aegis-Immune 的东西（作者自己做的那套）。它每天在干这些事：

  · 有程序想偷偷设成"开机自动运行"，它会记下来并提醒；
  · 有程序偷偷连奇怪的网络地址，它会记下来；
  · 它自己被关掉，会自己爬起来（有专门负责"看门"的部分）。

这些记录都在 C:\Logs 文件夹里，随时能查。


【二、再装 360 会怎样】

1. 两个保安抢同一个门
   它们都要盯着系统最底层。装两个，容易互相卡住：电脑变慢，
   严重时蓝屏、开不了机。

2. 360 会改你自己的东西
   浏览器主页被换成它的、桌面上多出一堆图标、时不时弹广告、
   悄悄装一堆你用不上的"助手"和"管家"。

3. 请神容易送神难
   这台电脑 11 月 1 日被装过一次：卸载之后还剩下 600 多 MB 的垃圾、
   十几个底层驱动，而且隔几天它又自己冒出来。
   （11 月 6 日花了一个多小时才彻底清干净。）


【三、所以系统会拦你】

你双击 360 安装包时，会看到这样一句英文：

    This program is blocked by group policy.

翻译过来就是：这个程序被系统策略拦住了。

这不是电脑坏了，也不是中病毒——是这台电脑在说"我不需要它"。


【四、如果你真想装（不建议）】

找作者或管理员，让他执行这一句：

    C:\Ops\computer\Deny-360Install.ps1 -Revert

提醒：装回去之后，电脑会变慢，之前清掉的垃圾和广告也会回来。


【五、想保护电脑，做三件简单的事】

1. 双击 C:\Ops\web\启动控制台.bat，打开控制台；
2. 看一眼首页那几个"守护进程"是不是都在正常运行；
3. 有看不懂的，打开 C:\Ops\docs\使用指南.md
   （这份是写给人看的，不是写给程序员的）。


最后一句：
安全不是"装得越多越安全"，而是"装得对、看得懂、出了问题查得到"。
'@

function Show-Status {
    Write-Host '=== SRP 策略状态 ===' -ForegroundColor Cyan
    if (-not (Test-Path $SrpKey)) { Write-Host '  SRP 未配置'; }
    else {
        Write-Host ('  DefaultLevel = ' + (Get-ItemProperty $SrpKey -ErrorAction SilentlyContinue).DefaultLevel + '（262144=默认放行 / 0=默认拦截）')
        $ours = @()
        if (Test-Path $SrpPaths) {
            $ours = @(Get-ChildItem $SrpPaths -ErrorAction SilentlyContinue | Where-Object {
                    (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Description -eq $Mark
                })
        }
        Write-Host ('  Aegis 规则: ' + $ours.Count + ' 条')
        $ours | ForEach-Object { Write-Host ('    ' + (Get-ItemProperty $_.PSPath).ItemData) }
    }
    Write-Host ''
    Write-Host '=== 360 存在性 ===' -ForegroundColor Cyan
    $proc = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '360|ZhuDong|safesvr' })
    Write-Host ('  进程: ' + $(if ($proc.Count) { ($proc | ForEach-Object { $_.ProcessName }) -join ', ' } else { '0 个 ✅' }))
    Write-Host ('  安装目录: ' + $(if (Test-Path 'C:\Program Files (x86)\360') { '存在' } else { '不存在 ✅' }))
    Write-Host ('  桌面说明: ' + $(if (Test-Path $NoticePath) { '已生成' } else { '未生成' }))
}

if ($Status -or (-not $Apply -and -not $Revert)) { Show-Status; exit 0 }

$isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw '需要管理员权限' }

if ($Apply) {
    Write-Log '开始应用 SRP 拒绝规则'
    $patterns = @(Get-DenyPatterns)
    if ($WhatIf) { $patterns | ForEach-Object { Write-Log ('[WhatIf] 将拒绝: ' + $_) }; exit 0 }

    if (-not (Test-Path $SrpKey)) { New-Item -Path $SrpKey -Force | Out-Null }
    Set-ItemProperty -Path $SrpKey -Name 'DefaultLevel' -Value 262144 -Type DWord
    if (-not (Test-Path $SrpPaths)) { New-Item -Path $SrpPaths -Force | Out-Null }

    $added = 0; $skipped = 0
    foreach ($p in $patterns) {
        $dup = @(Get-ChildItem $SrpPaths -ErrorAction SilentlyContinue | Where-Object {
                (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ItemData -eq $p
            })
        if ($dup.Count) { $skipped++; continue }
        $guid = '{' + [guid]::NewGuid().ToString().ToUpper() + '}'
        $k = Join-Path $SrpPaths $guid
        New-Item -Path $k -Force | Out-Null
        Set-ItemProperty -Path $k -Name 'ItemData' -Value $p -Type String
        Set-ItemProperty -Path $k -Name 'SaferFlags' -Value 0 -Type DWord
        Set-ItemProperty -Path $k -Name 'Description' -Value $Mark -Type String
        $added++
    }
    Write-Log ('规则写入完成：新增 ' + $added + ' 条 / 跳过重复 ' + $skipped + ' 条 / 共 ' + $patterns.Count + ' 条')

    try {
        [System.IO.File]::WriteAllText($NoticePath, $notice, (New-Object System.Text.UTF8Encoding($true)))
        Write-Log ('已生成桌面说明: ' + $NoticePath)
    } catch { Write-Log ('生成桌面说明失败: ' + $_.Exception.Message) 'warning' }

    Write-Log '策略已生效（对新启动的进程立即生效）'
    exit 0
}

if ($Revert) {
    Write-Log '开始撤销 SRP 拒绝规则'
    if ($WhatIf) { Write-Log '[WhatIf] 演练模式'; exit 0 }
    $n = 0
    if (Test-Path $SrpPaths) {
        Get-ChildItem $SrpPaths -ErrorAction SilentlyContinue | ForEach-Object {
            $d = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Description
            if ($d -eq $Mark) { Remove-Item $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue; $n++ }
        }
    }
    Write-Log ('已删除规则 ' + $n + ' 条')
    if (Test-Path $SrpKey) { Remove-ItemProperty -Path $SrpKey -Name 'DefaultLevel' -Force -ErrorAction SilentlyContinue }
    if (Test-Path $NoticePath) { Remove-Item $NoticePath -Force -ErrorAction SilentlyContinue; Write-Log '已删除桌面说明' }
    Write-Log '撤销完成'
    exit 0
}
