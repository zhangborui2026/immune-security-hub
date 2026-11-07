#Requires -Version 5.1
<#
.SYNOPSIS
    处置确认：把 Auto-Respond 冻结的待处置项弹窗报告给用户，由人决定是否立即查杀。
.DESCRIPTION
    用法：
      powershell -File computer\Confirm-Quarantine.ps1 -Interactive   # 弹窗逐个询问
      powershell -File computer\Confirm-Quarantine.ps1 -List          # 只列出待确认
      powershell -File computer\Confirm-Quarantine.ps1 -Approve <id>  # 命令行确认某个（无 UI 场景）
      powershell -File computer\Confirm-Quarantine.ps1 -Deny <id>     # 保持冻结，不查杀
      powershell -File computer\Confirm-Quarantine.ps1 -AllApprove    # 全部立即查杀

    弹窗选项（每个待处置项）：
      是   = 立即查杀（隔离文件 SHA256 → taskkill /T /F）
      否   = 保持冻结（进程继续挂起，留待人工处理）
      取消 = 稍后再说（保持 pending，下次还会问）
#>
[CmdletBinding()]
param(
    [switch]$Interactive,
    [switch]$List,
    [string]$Approve = '',
    [string]$Deny = '',
    [switch]$AllApprove,
    [string]$PendingFile = 'C:\Logs\AutoRespond-pending.json',
    [string]$LogFile = 'C:\Logs\AutoRespond.jsonl',
    [string]$QuarantineDir = 'C:\Ops\quarantine\auto'
)

$ErrorActionPreference = 'Continue'

function Get-Pending {
    if (-not (Test-Path -LiteralPath $PendingFile)) { return @() }
    try { return @(Get-Content -LiteralPath $PendingFile -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { return @() }
}
function Save-Pending($items) {
    $arr = @(@($items) | Where-Object { $_ -ne $null })
    if ($arr.Count -eq 0) { Remove-Item -LiteralPath $PendingFile -Force -ErrorAction SilentlyContinue; return }
    $arr | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $PendingFile -Encoding UTF8
}
function Write-Log($obj) {
    Add-Content -LiteralPath $LogFile -Value ($obj | ConvertTo-Json -Depth 8 -Compress) -Encoding UTF8
}
function Quarantine-File([string]$path) {
    if (-not $path -or -not (Test-Path -LiteralPath $path)) { return $null }
    $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    if (-not (Test-Path $QuarantineDir)) { New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null }
    $qName = ([IO.Path]::GetFileNameWithoutExtension($path) + '_' + (Get-Date -Format 'yyyyMMddHHmmss') + [IO.Path]::GetExtension($path))
    $qPath = Join-Path $QuarantineDir $qName
    try { Move-Item -LiteralPath $path -Destination $qPath -Force -ErrorAction Stop }
    catch { try { Copy-Item -LiteralPath $path -Destination $qPath -Force -ErrorAction Stop } catch { return $null } }
    return [pscustomobject]@{ OriginalPath = $path; QuarantinePath = $qPath; Sha256 = $sha }
}

function Invoke-Approve($record) {
    $wasAlive = [bool](Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$record.pid) -ErrorAction SilentlyContinue)
    $q = Quarantine-File ([string]$record.image)
    if ($wasAlive) { & taskkill.exe /PID ([int]$record.pid) /T /F 2>&1 | Out-Null }
    $still = Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$record.pid) -ErrorAction SilentlyContinue
    $result = if (-not $wasAlive) { 'already-gone' } elseif ($still) { 'failed' } else { 'terminated' }
    Write-Log ([pscustomobject]@{
            ts = (Get-Date).ToString('o'); id = $record.id; pid = $record.pid; name = $record.name; image = $record.image
            rule = $record.rule; actions = @('approve', $(if ($q) { 'strike:quarantined sha256=' + $q.Sha256 } else { 'strike:skip' }), 'kill'); result = $result
        })
    $items = @(@(Get-Pending) | Where-Object { ([string]$_.id) -ne ([string]$record.id) })
    if ($items.Count -eq 0) { Remove-Item -LiteralPath $PendingFile -Force -ErrorAction SilentlyContinue }
    else { Save-Pending $items }
    Write-Host ('  [已查杀] ' + $record.name + ' PID=' + $record.pid + ' 结果=' + $result) -ForegroundColor Green
}

function Invoke-Deny($record, [string]$why = 'user-deny') {
    $items = @(Get-Pending) | ForEach-Object {
        if ($_.id -eq $record.id) { $_.status = 'held' }
        $_
    }
    Save-Pending $items
    Write-Log ([pscustomobject]@{ ts = (Get-Date).ToString('o'); id = $record.id; pid = $record.pid; name = $record.name; rule = $record.rule; actions = @('deny'); result = 'held(' + $why + ')' })
    Write-Host ('  [保持冻结] ' + $record.name + ' PID=' + $record.pid) -ForegroundColor Yellow
}

$pending = @(Get-Pending)
if ($List -or (-not $Interactive -and -not $Approve -and -not $Deny -and -not $AllApprove)) {
    if ($pending.Count -eq 0) { Write-Host '没有待确认的处置项。' }
    else {
        Write-Host ('待确认处置项：' + $pending.Count + ' 个')
        $pending | ForEach-Object {
            Write-Host ('  id=' + $_.id + ' | ' + $_.name + ' (PID ' + $_.pid + ') | 规则 ' + $_.rule + ' | 状态 ' + $_.status + ' | 文件 ' + $_.image)
        }
        Write-Host ''
        Write-Host '用 -Interactive 弹窗确认，或 -Approve <id> / -Deny <id>'
    }
    exit 0
}

if ($AllApprove) {
    foreach ($r in @($pending | Where-Object { $_.status -eq 'pending' })) { Invoke-Approve $r }
    exit 0
}
if ($Approve) {
    $r = @($pending | Where-Object { $_.id -eq $Approve -and $_.status -eq 'pending' })
    if (-not $r) { Write-Host ('未找到待确认 id: ' + $Approve); exit 1 }
    Invoke-Approve $r[0]; exit 0
}
if ($Deny) {
    $r = @($pending | Where-Object { $_.id -eq $Deny -and $_.status -eq 'pending' })
    if (-not $r) { Write-Host ('未找到待确认 id: ' + $Deny); exit 1 }
    Invoke-Deny $r[0]; exit 0
}

# 交互式弹窗
if ($Interactive) {
    Add-Type -AssemblyName System.Windows.Forms
    $todo = @($pending | Where-Object { $_.status -eq 'pending' })
    if ($todo.Count -eq 0) { Write-Host '没有待确认的处置项。'; exit 0 }
    foreach ($r in $todo) {
        $still = Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$r.pid) -ErrorAction SilentlyContinue
        $msg = @(
            'Aegis 发现可疑程序（已冻结控制）',
            '',
            ('名称 : ' + $r.name),
            ('PID  : ' + $r.pid + $(if ($still) { '（仍在运行/挂起）' } else { '（进程已退出）' })),
            ('规则 : ' + $r.rule + ' ' + $r.ruleName),
            ('技术 : ' + $r.technique),
            ('文件 : ' + $r.image),
            ('取证 : ' + $r.evidence),
            '',
            '是否立即查杀（隔离文件并结束进程）？',
            '',
            '  是  = 立即查杀',
            '  否  = 保持冻结（不查杀，稍后处理）',
            '  取消 = 稍后再问'
        ) -join "`r`n"
        $ans = [System.Windows.Forms.MessageBox]::Show($msg, 'Aegis-Immune 处置确认', [System.Windows.Forms.MessageBoxButtons]::YesNoCancel, [System.Windows.Forms.MessageBoxIcon]::Warning)
        switch ($ans) {
            'Yes' { Invoke-Approve $r }
            'No' { Invoke-Deny $r 'user-decline' }
            default { Write-Host ('  [稍后] ' + $r.name) -ForegroundColor DarkGray }
        }
    }
    Write-Host '确认流程结束。'
}
