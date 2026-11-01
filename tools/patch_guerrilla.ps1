# patch_guerrilla.ps1 —— 按红队复盘加固游击战战术：
#   ① Retreat：挂起整棵进程树（而非单进程）
#   ② Harass：稀疏文件（逻辑大、物理近 0）+ 按磁盘余量动态阈值
#   ③ Pursue：可选 procdump（签名工具）优先，失败回落 MiniDumpWriteDump
#   ④ 网络：per-program 阻断 + 可选「全部阻止出站」策略，并提供恢复阶段
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$p = 'C:\Ops\computer\Guerrilla-Response.ps1'
$t = [System.IO.File]::ReadAllText($p)
$changed = @()

# ---------- ① 参数块 ----------
$oldParam = @'
    [ValidateSet('Retreat', 'Harass', 'Strike', 'Pursue')][string]$Phase = 'Harass',
    [string]$Target,
    [switch]$Upload,
'@
$newParam = @'
    [ValidateSet('Retreat', 'Harass', 'Strike', 'Pursue', 'RestoreNetwork')][string]$Phase = 'Harass',
    [string]$Target,
    [switch]$Upload,
    [switch]$BlockAllOutbound,
    [string]$ProcDumpPath = 'C:\Ops\tools\procdump\procdump64.exe',
'@
if ($t.Contains($oldParam)) { $t = $t.Replace($oldParam, $newParam); $changed += '参数块' }

# ---------- ② 新增函数（插在 Block-ProcessNetwork 之前）----------
$newFuncs = @'
# ── 进程树（多进程守护对抗）────────────────────────────────────────────────
function Get-ProcessTreeIds([int]$RootId) {
    <# 递归按 ParentProcessId 展开整棵进程树，返回所有 PID（含根）。 #>
    $all = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Select-Object ProcessId, ParentProcessId, Name)
    $result = New-Object System.Collections.Generic.List[int]
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue($RootId)
    $seen = @{}
    while ($queue.Count -gt 0) {
        $id = [int]$queue.Dequeue()
        if ($seen.ContainsKey($id)) { continue }
        $seen[$id] = $true
        $result.Add($id)
        foreach ($child in ($all | Where-Object { [int]$_.ParentProcessId -eq $id })) {
            $queue.Enqueue([int]$child.ProcessId)
        }
    }
    return @($result)
}

function Block-AllNetwork {
    <# 把防火墙策略切到「全部阻止出站」——比按程序阻断更难被恢复（可被管理员改回）。 #>
    $prev = (& netsh advfirewall show allprofiles firewallpolicy 2>&1) | Out-String
    Write-GLog ('网络策略(变更前): ' + (($prev -split "`n" | Where-Object { $_ -match '防火墙策略|Firewall Policy' }) -join ' | '))
    & netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound 2>&1 | Out-Null
    $now = (& netsh advfirewall show allprofiles firewallpolicy 2>&1) | Out-String
    Write-GLog ('网络策略(变更后): ' + (($now -split "`n" | Where-Object { $_ -match '防火墙策略|Firewall Policy' }) -join ' | '))
    return ($now -match '阻止出站|BlockOutbound')
}

function Restore-NetworkPolicy {
    <# 恢复默认出站策略，并清理按程序阻断规则。 #>
    & netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound 2>&1 | Out-Null
    Get-NetFirewallRule -DisplayName 'Aegis-Guerrilla-Block-*' -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
    & netsh advfirewall firewall delete rule name="Aegis-Guerrilla-Block-*" 2>&1 | Out-Null
    Write-GLog '网络策略已恢复（blockinbound,allowoutbound）+ 清理按程序规则'
}

'@
if (-not $t.Contains('function Get-ProcessTreeIds')) {
    $t = $t.Replace('function Block-ProcessNetwork([string]$procPath) {', $newFuncs + 'function Block-ProcessNetwork([string]$procPath) {')
    $changed += '进程树/网络策略函数'
}

# ---------- ③ Deploy-Decoys 重写：稀疏文件 + 动态阈值 ----------
$oldDecoyStart = 'function Deploy-Decoys([string]$baseName, [int]$count) {'
$i1 = $t.IndexOf($oldDecoyStart)
if ($i1 -ge 0) {
    $i2 = $t.IndexOf('function Quarantine-ProcessById', $i1)
    if ($i2 -gt $i1) {
        $newDecoy = @'
function Deploy-Decoys([string]$baseName, [int]$count) {
    <#
      红队复盘改进：
        · 稀疏文件（Sparse File）：逻辑大小 8–64MB，物理占用接近 0，避免 SSD 上大量写入拖慢系统
        · 动态阈值：按目标盘剩余空间自动下调投放数量（剩余 < 5GB 时最多 8 个）
    #>
    $dirs = @($env:TEMP, (Join-Path $env:LOCALAPPDATA 'Temp'), $env:APPDATA, $env:LOCALAPPDATA) |
        Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
    if (-not $baseName) { $baseName = 'aegis_svc' }

    # 动态阈值
    $limit = $count
    try {
        $drive = (Get-Item $dirs[0]).PSDrive
        $freeGB = if ($drive) { [math]::Round($drive.Free / 1GB, 1) } else { 999 }
        if ($freeGB -lt 5) { $limit = [math]::Min($count, 8) }
        elseif ($freeGB -lt 20) { $limit = [math]::Min($count, 20) }
        Write-GLog ('诱饵阈值: 请求 ' + $count + ' / 实际 ' + $limit + ' / 目标盘剩余 ' + $freeGB + ' GB')
    } catch { }

    $made = @()
    $perDir = [math]::Ceiling($limit / [math]::Max(1, $dirs.Count))
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()

    foreach ($d in $dirs) {
        foreach ($ext in '.exe', '.dll') {
            $pf = Join-Path $d ($baseName + $ext)
            if (-not (Test-Path -LiteralPath $pf)) { [IO.File]::WriteAllBytes($pf, @()); $made += $pf }
        }
        for ($i = 0; $i -lt $perDir; $i++) {
            $rand = -join ((48..57) + (97..102) | Get-Random -Count 6 | ForEach-Object { [char]$_ })
            $ext = @('.dll', '.exe')[$i % 2]
            $path = Join-Path $d ($baseName + '_' + $rand + $ext)
            $logicalMB = Get-Random -Minimum 8 -Maximum 64
            try {
                # 先创建空文件并置稀疏标记，再 SetLength —— 逻辑大、物理近 0
                $fs = [IO.File]::Open($path, 'Create', 'Write')
                $fs.Close()
                & fsutil sparse setflag "$path" 2>&1 | Out-Null
                & fsutil file setvaliddata "$path" 0 2>&1 | Out-Null
                $fs2 = [IO.File]::Open($path, 'Open', 'Write')
                $fs2.SetLength([int64]$logicalMB * 1MB)
                $fs2.Close()
                # 写少量随机内容伪装文件头
                $head = New-Object byte[] 512
                $rng.GetBytes($head)
                $fs3 = [IO.File]::Open($path, 'Open', 'Write')
                $fs3.Write($head, 0, $head.Length)
                $fs3.Close()
                $made += $path
            } catch {
                # 稀疏不可用时回退为小文件，绝不大量写盘
                try { [IO.File]::WriteAllBytes($path, (New-Object byte[] 1024)); $made += $path } catch { }
            }
        }
    }
    $rng.Dispose()
    return $made
}

'@
        $t = $t.Substring(0, $i1) + $newDecoy + $t.Substring($i2)
        $changed += '稀疏诱饵+动态阈值'
    }
}

# ---------- ④ Pursue：优先 procdump ----------
$oldDumpHead = @'
function Dump-Memory([int]$procId, [string]$outFile) {
    if (-not ('AegisDumpApi' -as [type])) {
'@
$newDumpHead = @'
function Dump-Memory([int]$procId, [string]$outFile) {
    # 红队复盘改进：优先用微软签名的 procdump（用户态调用不依赖 dbghelp 导出表，
    # 可规避内核 Hook 对 MiniDumpWriteDump 的篡改）；失败再回落自实现。
    $pd = $null
    if ($ProcDumpPath -and (Test-Path -LiteralPath $ProcDumpPath)) { $pd = $ProcDumpPath }
    elseif (Get-Command 'procdump64.exe' -ErrorAction SilentlyContinue) { $pd = 'procdump64.exe' }
    if ($pd) {
        try {
            & $pd -accepteula -ma $procId "$outFile" 2>&1 | Out-Null
            if ((Test-Path -LiteralPath $outFile) -and ((Get-Item -LiteralPath $outFile).Length -gt 1024)) {
                Write-GLog ('Dump 使用 procdump 成功: ' + $outFile)
                return $true
            }
            Write-GLog ('Dump procdump 未产出有效文件，回落 MiniDumpWriteDump')
        } catch { Write-GLog ('Dump procdump 异常: ' + $_.Exception.Message) }
    } else {
        Write-GLog 'Dump 未找到 procdump，使用 MiniDumpWriteDump（存在被内核 Hook 篡改风险）'
    }

    if (-not ('AegisDumpApi' -as [type])) {
'@
if ($t.Contains($oldDumpHead)) { $t = $t.Replace($oldDumpHead, $newDumpHead); $changed += 'procdump 优先' }

# ---------- ⑤ Retreat：整棵进程树 ----------
$oldRetreat = @'
    'Retreat' {
        $procs = @(Resolve-TargetProcess $Target)
        if ($procs.Count -eq 0) { Write-Host '未找到目标进程'; break }
        foreach ($p in $procs) {
            $ok = Suspend-ProcessById $p.ProcessId
            if ($p.ExecutablePath) { Block-ProcessNetwork $p.ExecutablePath }
            Write-Host ('  [挂起] ' + $p.Name + ' PID=' + $p.ProcessId + ' ok=' + $ok + ' | [断网]')
            Write-GLog ('挂起 ' + $p.Name + ' PID=' + $p.ProcessId + ' ok=' + $ok)
        }
'@
$newRetreat = @'
    'Retreat' {
        $procs = @(Resolve-TargetProcess $Target)
        if ($procs.Count -eq 0) { Write-Host '未找到目标进程'; break }

        # 红队复盘改进：多进程守护会互相重启 —— 先展开整棵进程树再统一挂起
        $treeIds = New-Object System.Collections.Generic.List[int]
        foreach ($p in $procs) {
            foreach ($id in (Get-ProcessTreeIds ([int]$p.ProcessId))) {
                if (-not $treeIds.Contains([int]$id)) { $treeIds.Add([int]$id) }
            }
        }
        Write-Host ('  [进程树] 根 ' + $procs.Count + ' 个 → 展开共 ' + $treeIds.Count + ' 个进程')
        Write-GLog ('进程树展开: ' + ($treeIds -join ','))

        foreach ($id in $treeIds) {
            $ok = Suspend-ProcessById $id
            $info = Get-CimInstance Win32_Process -Filter "ProcessId=$id" -ErrorAction SilentlyContinue
            $name = if ($info) { $info.Name } else { '?' }
            if ($info -and $info.ExecutablePath) { Block-ProcessNetwork $info.ExecutablePath }
            Write-Host ('  [挂起] ' + $name + ' PID=' + $id + ' ok=' + $ok)
            Write-GLog ('挂起 ' + $name + ' PID=' + $id + ' ok=' + $ok)
        }

        if ($BlockAllOutbound) {
            $blk = Block-AllNetwork
            Write-Host ('  [全阻断] 防火墙策略已切换为「阻止全部出站」ok=' + $blk)
            Write-GLog ('BlockAllOutbound ok=' + $blk)
        } else {
            Write-Host '  （未指定 -BlockAllOutbound，仅按程序阻断出站）'
        }
'@
if ($t.Contains($oldRetreat)) { $t = $t.Replace($oldRetreat, $newRetreat); $changed += 'Retreat 进程树' }

# ---------- ⑥ RestoreNetwork 分支 ----------
$endAnchor = @'
}
Write-Host '=== 完成 ==='
'@
if (-not $t.Contains("'RestoreNetwork' {")) {
    $newBranch = @'
    'RestoreNetwork' {
        Restore-NetworkPolicy
        Write-Host '  [恢复] 网络策略已复位（blockinbound, allowoutbound），按程序阻断规则已清理'
    }
}
Write-Host '=== 完成 ==='
'@
    if ($t.Contains($endAnchor)) { $t = $t.Replace($endAnchor, $newBranch); $changed += 'RestoreNetwork 分支' }
}

[System.IO.File]::WriteAllText($p, $t, $utf8Bom)
Write-Output ('已应用: ' + ($changed -join '; '))

$err = @()
$null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$err)
if ($err.Count -eq 0) { Write-Output '语法: OK' }
else {
    Write-Output ('语法错误: ' + (($err | Select-Object -First 3 | ForEach-Object { $_.Message + ' @L' + $_.Extent.StartLineNumber }) -join ' | '))
    exit 1
}
