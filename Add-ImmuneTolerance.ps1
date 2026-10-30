<#
.SYNOPSIS
    一步把进程加入免疫耐受清单（immune-tolerance.json）并提交 Git。
.EXAMPLE
    .\Add-ImmuneTolerance.ps1 notepad
    .\Add-ImmuneTolerance.ps1 windbg -Category devTools
#>
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$ProcessName,
    [string]$Category = 'systemBaseline',
    [string]$Git = 'G:\05_Development\Git\cmd\git.exe'
)
$ErrorActionPreference = 'Stop'
$Root = 'C:\Ops\computer'
$Json = Join-Path $Root 'immune-tolerance.json'

$obj = Get-Content -LiteralPath $Json -Raw -Encoding UTF8 | ConvertFrom-Json
$cat = $obj.categories.$Category
if (-not $cat) { throw ("分类不存在: $Category（可选: " + ($obj.categories.PSObject.Properties.Name -join ', ') + "）") }
$list = @($cat.processNames)
if ($list -contains $ProcessName) { Write-Host ("i 已存在: $ProcessName"); return }
$cat.processNames = @($list + $ProcessName)
$obj | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Json -Encoding UTF8
Write-Host ("OK 已加入 [$Category]: $ProcessName")

Push-Location $Root
try {
    & $Git add -A
    & $Git commit -m "chore: 免疫耐受新增 $ProcessName"
} finally { Pop-Location }
Write-Host 'OK 已提交 Git'