#Requires -Version 5.1
<#
.SYNOPSIS
    AI-CAP v1.0 回执工具：生成 / 校验回执哈希链。
.DESCRIPTION
    规范化规则（生成与校验共用）：
      · 取回执对象除 hash 外的全部字段
      · 键按名称升序，紧凑 JSON（无空格/换行），嵌套对象递归规范化
      · UTF-8 → SHA-256 → 小写十六进制 → 前缀 "sha256:"
      · prev_hash = 前一条回执的 hash（首条为 64 个 0）

.PARAMETER Mode
    Verify（默认）/ Add
.PARAMETER File
    回执文件，默认 <repo>\docs\AI-CAP-receipts.jsonl
.PARAMETER AddFile
    Mode=Add：包含一条回执正文的 JSON 文件（hash/prev_hash 由本脚本计算）
.PARAMETER AddJson
    Mode=Add：回执正文 JSON 字符串（注意命令行引号转义，建议用 -AddFile）

.EXAMPLE
    .\AI-CAP-Receipt.ps1 -Mode Verify
    .\AI-CAP-Receipt.ps1 -Mode Add -AddFile C:\temp\r1.json
#>
[CmdletBinding()]
param(
    [ValidateSet('Verify', 'Add')][string]$Mode = 'Verify',
    [string]$File,
    [string]$AddFile,
    [string]$AddJson
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
if (-not $File) {
    $File = Join-Path (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)) 'docs\AI-CAP-receipts.jsonl'
}

$ZERO = 'sha256:' + ('0' * 64)

function Get-CanonicalJson($obj) {
    $names = @($obj.PSObject.Properties.Name | Sort-Object)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('{')
    $first = $true
    foreach ($n in $names) {
        if (-not $first) { [void]$sb.Append(',') }
        $first = $false
        $val = $obj.$n
        if ($null -eq $val) {
            $json = 'null'
        } elseif ($val -is [string]) {
            $json = ConvertTo-Json -InputObject $val -Compress
        } elseif ($val -is [bool] -or $val -is [int] -or $val -is [long] -or $val -is [double]) {
            $json = ConvertTo-Json -InputObject $val -Compress
        } else {
            $json = Get-CanonicalJson $val
        }
        $keyJson = ConvertTo-Json -InputObject ([string]$n) -Compress
        [void]$sb.Append($keyJson).Append(':').Append($json)
    }
    [void]$sb.Append('}')
    return $sb.ToString()
}

function Get-ReceiptHash($receipt) {
    $clone = [ordered]@{}
    foreach ($p in $receipt.PSObject.Properties) {
        if ($p.Name -eq 'hash') { continue }
        $clone[$p.Name] = $p.Value
    }
    $canonical = Get-CanonicalJson ([pscustomobject]$clone)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($canonical)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $h = $sha.ComputeHash($bytes)
        return 'sha256:' + (($h | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally { $sha.Dispose() }
}

function Get-LastHash([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return $ZERO }
    $last = Get-Content -LiteralPath $path -Encoding UTF8 | Where-Object { $_.Trim() } | Select-Object -Last 1
    if (-not $last) { return $ZERO }
    return ($last | ConvertFrom-Json).hash
}

switch ($Mode) {
    'Verify' {
        if (-not (Test-Path -LiteralPath $File)) { throw "回执文件不存在：$File" }
        Write-Host '=== AI-CAP 回执链校验 ===' -ForegroundColor Cyan
        $lines = @(Get-Content -LiteralPath $File -Encoding UTF8 | Where-Object { $_.Trim() })
        $i = 0
        $expectedPrev = $ZERO
        $fail = 0
        foreach ($line in $lines) {
            $i++
            $r = $line | ConvertFrom-Json
            $calc = Get-ReceiptHash $r
            $okHash = ($calc -eq $r.hash)
            $okPrev = ($r.prev_hash -eq $expectedPrev)
            $okSchema = ($r.cap_version -eq '1.0' -and $r.action_class -match '^AC-[1-7]$' -and (@('Allow', 'Confirm', 'Deny') -contains $r.decision))
            $ok = $okHash -and $okPrev -and $okSchema
            if (-not $ok) { $fail++ }
            $color = if ($ok) { 'Green' } else { 'Red' }
            Write-Host ('  [{0,-4}] #{1} {2}  {3}/{4}  prev={5}' -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $i, $r.receipt_id, $r.action_class, $r.decision, $(if ($okPrev) { 'OK' } else { 'BROKEN' })) -ForegroundColor $color
            if (-not $okHash) { Write-Host ('          hash 不匹配：记录 {0} / 计算 {1}' -f $r.hash, $calc) -ForegroundColor DarkYellow }
            $expectedPrev = $calc
        }
        Write-Host ''
        if ($fail -eq 0) { Write-Host ('✓ 哈希链完整：{0} 条回执全部通过' -f $i) -ForegroundColor Green; exit 0 }
        Write-Host ('✗ {0} 条失败' -f $fail) -ForegroundColor Red
        exit 1
    }

    'Add' {
        if (-not $AddFile -and -not $AddJson) { throw 'Mode=Add 需要 -AddFile 或 -AddJson' }
        $raw = if ($AddFile) { Get-Content -LiteralPath $AddFile -Raw -Encoding UTF8 } else { $AddJson }
        $r = $raw | ConvertFrom-Json

        $prev = Get-LastHash $File
        $r | Add-Member -NotePropertyName prev_hash -NotePropertyValue $prev -Force
        $r | Add-Member -NotePropertyName hash -NotePropertyValue $ZERO -Force
        $h = Get-ReceiptHash $r
        $r.hash = $h
        $json = $r | ConvertTo-Json -Compress -Depth 6
        Add-Content -LiteralPath $File -Value $json -Encoding UTF8
        Write-Host ('已追加 {0}  hash={1}' -f $r.receipt_id, $h) -ForegroundColor Green
    }
}
