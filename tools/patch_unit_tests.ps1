# patch_unit_tests.ps1 —— ① 重构：抽出可单测的纯函数 ConvertFrom-SysmonEventData ② 新增单元测试文件
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$p = 'C:\Ops\computer\Sysmon-Collector.ps1'
$t = [System.IO.File]::ReadAllText($p)
$done = @()

# ---------- ① 重构为纯函数 + 薄包装 ----------
if (-not $t.Contains('function ConvertFrom-SysmonEventData')) {
    $oldHead = @'
function ConvertFrom-SysmonEvent {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Record)
    $x = [xml]$Record.ToXml()
    $h = @{}
    foreach ($d in $x.Event.EventData.Data) { $h[[string]$d.Name] = [string]$d.'#text' }
'@
    $newHead = @'
function ConvertFrom-SysmonEventData {
    <#
      纯函数：把 Sysmon 事件字段表标准化为内部对象。
      与 EventRecord 解耦，便于单元测试（不依赖真实事件日志）。
    #>
    param(
        [hashtable]$Data,
        $TimeCreated,
        [int]$EventId
    )
    $h = $Data
    if ($null -eq $h) { $h = @{} }
'@
    if ($t.Contains($oldHead)) { $t = $t.Replace($oldHead, $newHead); $done += '重构纯函数' }
    else { throw '未匹配 ConvertFrom-SysmonEvent 头部' }

    $t = $t.Replace('        TimeCreated     = $Record.TimeCreated', '        TimeCreated     = $TimeCreated')
    $t = $t.Replace('        EventId         = $Record.Id', '        EventId         = $EventId')

    # 在 Invoke-RuleEngine 之前插入薄包装
    $wrapper = @'
function ConvertFrom-SysmonEvent {
    <# 薄包装：从 EventRecord 解析 XML 后交给纯函数。 #>
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Record)
    $x = [xml]$Record.ToXml()
    $h = @{}
    foreach ($d in $x.Event.EventData.Data) { $h[[string]$d.Name] = [string]$d.'#text' }
    return ConvertFrom-SysmonEventData -Data $h -TimeCreated $Record.TimeCreated -EventId $Record.Id
}

'@
    $anchor = 'function Invoke-RuleEngine {'
    if ($t.Contains($anchor)) { $t = $t.Replace($anchor, $wrapper + $anchor); $done += '薄包装' }
    else { throw '未找到 Invoke-RuleEngine 锚点' }

    [System.IO.File]::WriteAllText($p, $t, $utf8Bom)
}
Write-Output ('已应用: ' + ($done -join '; '))

$err = @()
$null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$err)
if ($err.Count -eq 0) { Write-Output '语法: OK' }
else { Write-Output ('语法错误: ' + (($err | Select-Object -First 3 | ForEach-Object { $_.Message + ' @L' + $_.Extent.StartLineNumber }) -join ' | ')); exit 1 }
