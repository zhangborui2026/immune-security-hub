#Requires -Version 5.1
<#
.SYNOPSIS
    Aegis-Immune：反侦察金丝雀（Deception Canaries, Anti-Analysis 强化版）。

.DESCRIPTION
    红队推演 攻击路径四 指出：只改文件名的金丝雀会被高级勒索的"反蜜罐"逻辑识破——
    它们只要发现"一批文件大小集中、修改时间一致、文件头是伪造的 PK"，就直接跳过。

    本脚本每小时轮换金丝雀，并在**统计特征**上与真实用户文件对齐：
      ① 文件名随机（伪装成照片 / 扫描件 / 报表 / 压缩包）
      ② 文件大小随机（默认 1–10 MB，每个文件独立随机）
      ③ 文件头 Magic Number 随机（PNG / ZIP / PDF / JPEG / 混合噪声）
      ④ 修改/创建时间随机（过去 90 天内随机分布，各不相同）
      ⑤ 内容高熵随机填充（不可压缩，避免被"高压缩比"判定为诱饵）

    命中原语：一旦有进程批量修改/加密这些文件，Rotate 或 Guardian 侧的告警即为高置信信号。

.PARAMETER Root
    金丝雀投放根目录，默认 C:\Logs\canaries\active（本地，避免占用可移动盘），禁止指向系统盘根目录。

.PARAMETER Count
    金丝雀数量，默认 6。

.PARAMETER MinMB / MaxMB
    文件大小区间，默认 1–10 MB。

.EXAMPLE
    .\Rotate-Canaries.ps1
    .\Rotate-Canaries.ps1 -Root 'C:\Logs\canaries\active' -Count 8
#>
[CmdletBinding()]
param(
    [string]$Root = 'C:\Logs\canaries\active',
    [int]$Count = 6,
    [int]$MinMB = 1,
    [int]$MaxMB = 10,
    [string]$StateFile = 'C:\Logs\CanariesState.json',
    [string]$LogFile = 'C:\Logs\Canaries.log'
)

$ErrorActionPreference = 'Stop'

function Write-CanaryLog {
    param([string]$Msg)
    $dir = Split-Path -Parent $LogFile
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Add-Content -LiteralPath $LogFile -Value ('{0} | {1}' -f (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss'), $Msg) -Encoding UTF8
}

# ---- 安全护栏：禁止在系统盘根目录投放 ----
if (-not (Test-Path $Root)) { New-Item -ItemType Directory -Path $Root -Force | Out-Null }
if (-not (Test-Path $Root)) { throw "根目录不存在：$Root" }
$rootFull = (Resolve-Path $Root).Path
if ($rootFull -match '^[A-Za-z]:\\$' -and $rootFull -like 'C:*') {
    throw "拒绝在系统盘根目录投放金丝雀：$rootFull"
}
if ($MinMB -lt 1) { $MinMB = 1 }
if ($MaxMB -le $MinMB) { $MaxMB = $MinMB + 4 }

# ---- 随机源 ----
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()

function Get-RandomInt {
    param([int]$Min, [int]$Max)
    $bytes = New-Object byte[] 4
    $rng.GetBytes($bytes)
    $v = [BitConverter]::ToUInt32($bytes, 0)
    return $Min + [int]($v % [uint32]($Max - $Min + 1))
}

# 文件头候选（每种都伪装成真实格式）
$magics = @(
    @{ ext = '.png'; head = [byte[]](0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A) },
    @{ ext = '.jpg'; head = [byte[]](0xFF, 0xD8, 0xFF, 0xE0) },
    @{ ext = '.zip'; head = [byte[]](0x50, 0x4B, 0x03, 0x04) },
    @{ ext = '.pdf'; head = [byte[]](0x25, 0x50, 0x44, 0x46, 0x2D) },
    @{ ext = '.docx'; head = [byte[]](0x50, 0x4B, 0x03, 0x04) }
)

$namePatterns = @(
    'IMG_{0}_{1}', '扫描件_{0}', '项目预算_v{0}_{1}', '会议纪要_{0}', '备份_{0}_{1}',
    '截图_{0}_{1}', '合同扫描_{0}', '报销单_{0}_{1}', '通讯录备份_{0}', '实验数据_{0}_{1}'
)

# ---- 清理上一批 ----
$old = @()
if (Test-Path $StateFile) {
    try {
        $prev = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json
        $old = @($prev.files)
        foreach ($f in $old) {
            if ($f.path -and (Test-Path -LiteralPath $f.path)) {
                try { Remove-Item -LiteralPath $f.path -Force -ErrorAction Stop } catch { }
            }
        }
    } catch { Write-CanaryLog ('读取旧状态失败：' + $_.Exception.Message) }
}

# ---- 生成新一批 ----
$created = @()
for ($i = 0; $i -lt $Count; $i++) {
    $m = $magics[(Get-RandomInt 0 ($magics.Count - 1))]
    $tpl = $namePatterns[(Get-RandomInt 0 ($namePatterns.Count - 1))]
    $a = (Get-Date).AddDays(-1 * (Get-RandomInt 1 90))
    $name = ($tpl -f $a.ToString('yyyyMMdd'), (Get-RandomInt 100 999)) + $m.ext
    $path = Join-Path $rootFull $name

    # 大小独立随机（1–10MB）
    $sizeMB = (Get-RandomInt ($MinMB * 100) ($MaxMB * 100)) / 100.0
    $sizeBytes = [int64]($sizeMB * 1MB)

    # 高熵随机内容 + 伪装文件头
    $buf = New-Object byte[] 65536
    $fs = [System.IO.File]::Open($path, 'Create', 'Write')
    try {
        $fs.Write($m.head, 0, $m.head.Length)
        $written = $m.head.Length
        while ($written -lt $sizeBytes) {
            $rng.GetBytes($buf)
            $n = [Math]::Min($buf.Length, $sizeBytes - $written)
            $fs.Write($buf, 0, $n)
            $written += $n
        }
    } finally { $fs.Dispose() }

    # 随机时间（各自不同）
    try {
        $stamp = (Get-Date).AddDays(-1 * (Get-RandomInt 1 90)).AddMinutes((Get-RandomInt 0 1440))
        [System.IO.File]::SetLastWriteTime($path, $stamp)
        [System.IO.File]::SetCreationTime($path, $stamp)
    } catch { }

    $created += [pscustomobject]@{
        path  = $path
        size  = $sizeBytes
        magic = $m.ext
        mtime = if (Test-Path $path) { (Get-Item -LiteralPath $path).LastWriteTime.ToString('yyyy-MM-ddTHH:mm:ss') } else { '' }
    }
    Write-CanaryLog ('create ' + $path + ' (' + [math]::Round($sizeMB, 2) + ' MB, head=' + $m.ext + ')')
}

# ---- 保存状态 ----
$state = [ordered]@{
    time      = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    root      = $rootFull
    count     = $created.Count
    sizeRange = ('{0}-{1} MB' -f $MinMB, $MaxMB)
    files     = @($created)
}
$dir3 = Split-Path -Parent $StateFile
if ($dir3 -and -not (Test-Path $dir3)) { New-Item -ItemType Directory -Path $dir3 -Force | Out-Null }
[System.IO.File]::WriteAllText($StateFile, ($state | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))

Write-Host ('=== 金丝雀轮换完成 ===') -ForegroundColor Cyan
Write-Host ('  投放目录 : ' + $rootFull)
Write-Host ('  数量     : ' + $created.Count + '（大小 ' + $MinMB + '–' + $MaxMB + ' MB 随机）')
$created | ForEach-Object {
    Write-Host ('  - ' + (Split-Path $_.path -Leaf) + '  ' + [math]::Round($_.size / 1MB, 2) + ' MB  mtime=' + $_.mtime) -ForegroundColor DarkGray
}
Write-Host ('  状态文件 : ' + $StateFile) -ForegroundColor DarkGray
Write-Host ('  日志     : ' + $LogFile) -ForegroundColor DarkGray
