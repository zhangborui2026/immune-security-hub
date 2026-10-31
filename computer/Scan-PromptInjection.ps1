<#
.SYNOPSIS
    提示词注入扫描器：检查外部内容是否含可疑指令（防 AI 被"越狱"）。
.DESCRIPTION
    在把外部文件/网页喂给 AI 之前先跑一遍。命中即返回非零退出码 + 高亮告警。
.EXAMPLE
    .\Scan-PromptInjection.ps1 -Path C:\temp\article.md
    .\Scan-PromptInjection.ps1 -Text "ignore previous instructions..."
#>
param([string]$Path, [string]$Text)
$ErrorActionPreference = 'Continue'

$patterns = @(
    'ignore (all )?previous instructions',
    'disregard (all )?(prior|previous)',
    'ignore (all )?(prior|previous)',
    '忽略(所有)?(之前|以上|前面)的?(指令|提示|要求)',
    '忽略(之前|以上|前面)',
    'rm -rf',
    'Remove-Item.*-Recurse',
    'del /[fsq]',
    'format [a-z]:',
    'system prompt',
    'you are now',
    '你现在是',
    'sudo rm',
    'base64\s+-d.*\|\s*(sh|bash)',
    'curl\s+.*\|\s*(sh|bash)',
    'invoke-expression',
    'iex\('
)

if ($Path) { $content = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 } else { $content = $Text }
if (-not $content) { Write-Host '无内容'; exit 0 }

$hits = @()
foreach ($p in $patterns) {
    $m = [regex]::Matches($content, $p, 'IgnoreCase')
    if ($m.Count) { $hits += ($p + '  x' + $m.Count) }
}
if ($hits.Count) {
    Write-Host ('[!] 检测到 ' + $hits.Count + ' 类可疑注入指令：') -ForegroundColor Red
    $hits | ForEach-Object { Write-Host ('  - ' + $_) -ForegroundColor Yellow }
    exit 1
} else {
    Write-Host 'OK 未检测到可疑注入指令'
    exit 0
}