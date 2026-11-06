<#
.SYNOPSIS
    免疫耐受生命周期管理工具：添加 / 预览 / 回滚 / 热生效。
.DESCRIPTION
    修改 immune-tolerance.json -> Git 提交 -> 重启 Guardian/PopupBlocker，使白名单瞬间热加载。
.PARAMETER ProcessName
    进程名（不带 .exe）。
.PARAMETER Category
    分类，默认 systemBaseline；可选 edrSelf / dshHost / networkComponents / devTools / inputMethodBrowser。
.PARAMETER Undo
    从白名单移除该进程（回滚），并重新提交、重启守护。
.PARAMETER Preview
    仅预览变更（不写盘、不提交、不重启）。
.EXAMPLE
    .\Add-ImmuneTolerance.ps1 windbg
    .\Add-ImmuneTolerance.ps1 windbg -Preview
    .\Add-ImmuneTolerance.ps1 windbg -Undo
#>
param(
    # 进程名（不带 .exe）：只允许字母数字与 . _ -，防止把路径/通配符写进白名单
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')]
    [string]$ProcessName,
    [string]$Category = 'systemBaseline',
    [switch]$Undo,
    [switch]$Preview,
    [string]$Git = '',
    # 白名单目录（默认 C:\Ops\computer；测试/多实例时可指向临时目录）
    [string]$Root = 'C:\Ops\computer',
    # 不提交 Git（测试/离线场景）
    [switch]$NoGit,
    # 不重启守护进程（测试/预览场景）
    [switch]$NoReload
)
$ErrorActionPreference = 'Continue'

# ==================== Git 自动探测（-NoGit 时跳过）====================
# 顺序：PATH(git.exe) -> 硬编码 G 盘便携版 -> 友好报错
if (-not $NoGit -and -not $Git) {
    $found = Get-Command git.exe -ErrorAction SilentlyContinue
    if ($found) {
        $Git = $found.Source
    } elseif (Test-Path -LiteralPath 'G:\05_Development\Git\cmd\git.exe') {
        $Git = 'G:\05_Development\Git\cmd\git.exe'
    } else {
        throw '找不到 git.exe：请安装 Git 并加入 PATH，或修改本脚本开头的 $Git 默认路径（当前: G:\05_Development\Git\cmd\git.exe）。'
    }
}
if (-not $NoGit) { Write-Host ("Git: " + $Git) }
$Json = Join-Path $Root 'immune-tolerance.json'
if (-not (Test-Path -LiteralPath $Json)) { throw ('白名单不存在: ' + $Json) }

function Restart-Daemons {
    $targets = @(
        @{ Task = 'Guardian';     Pattern = '-File.*Guardian\.ps1' },
        @{ Task = 'PopupBlocker'; Pattern = '-File.*PopupBlocker\.ps1' }
    )
    foreach ($t in $targets) {
        $procs = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -and $_.CommandLine -match $t.Pattern })
        foreach ($p in $procs) { & taskkill.exe /F /PID $p.ProcessId 2>&1 | Out-Null }
        if ($procs.Count -gt 0) { Start-Sleep -Milliseconds 900 }
        & schtasks.exe /Run /TN $t.Task 2>&1 | Out-Null
        Write-Host ("  [reload] {0} 已重启（旧进程 {1} 个）" -f $t.Task, $procs.Count)
    }
}

$obj = Get-Content -LiteralPath $Json -Raw -Encoding UTF8 | ConvertFrom-Json
$cat = $obj.categories.$Category
if (-not $cat) { throw ("分类不存在: $Category（可选: " + ($obj.categories.PSObject.Properties.Name -join ', ') + "）") }
$list = @($cat.processNames)

if ($Undo) {
    if (-not ($list -contains $ProcessName)) { Write-Host ("i 不存在: {0}" -f $ProcessName); exit 0 }
    $newList = @($list | Where-Object { $_ -ne $ProcessName })
    $action = '移除'
} else {
    if ($list -contains $ProcessName) { Write-Host ("i 已存在: {0}" -f $ProcessName); exit 0 }
    $newList = @($list + $ProcessName)
    $action = '新增'
}

if ($Preview) {
    Write-Host ("=== 预览（{0} {1}）===" -f $action, $ProcessName)
    Write-Host ("分类: {0}" -f $Category)
    Write-Host ("变更前: {0}" -f ($list -join ', '))
    Write-Host ("变更后: {0}" -f ($newList -join ', '))
    Write-Host '（未写盘、未提交、未重启）'
    exit 0
}

$cat.processNames = $newList
$obj | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Json -Encoding UTF8
Write-Host ("OK 已{0} [{1}]: {2}" -f $action, $Category, $ProcessName)

if (-not $NoGit) {
    Push-Location $Root
    try {
        # 只 add/commit 白名单文件本身，防止把工作区其它未提交改动一起带进 commit
        & $Git add -- immune-tolerance.json 2>&1 | Out-Null
        $msg = if ($Undo) { "revert: 免疫耐受移除 $ProcessName" } else { "chore: 免疫耐受新增 $ProcessName" }
        & $Git commit -m $msg -- immune-tolerance.json 2>&1 | Out-Null
        Write-Host ("OK 已提交: {0}" -f ((& $Git log --oneline -1 2>&1) | Out-String).Trim())
    } finally { Pop-Location }
}

if (-not $NoReload) {
    Write-Host '=== 热生效：重启守护 ==='
    Restart-Daemons
} else {
    Write-Host '（已跳过重启守护：-NoReload）'
}