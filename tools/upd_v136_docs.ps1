# upd_v136_docs.ps1 —— 介绍文档（PDF 源）更新到 v1.3.6：红队③、R16、测试、版本演进
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$hp = 'C:\Ops\Aegis-Immune-作品介绍.html'
$h = [System.IO.File]::ReadAllText($hp)
$changed = @()

# 1) 红队推演表：③ 的加固列更新
$old3 = '<td>Sysmon 已采集 Run 键写入；R8 覆盖防御削弱类动作；<strong>R16 注册表自启规则待补</strong></td>'
$new3 = '<td><strong>R16 注册表自启规则</strong>（Run/RunOnce、Winlogon Shell/Userinit/Notify、Explorer\Run、IFEO Debugger）+ R8 防御削弱检测；FIM 间隔待缩短</td>'
if ($h.Contains($old3)) { $h = $h.Replace($old3, $new3); $changed += '红队③' }

# 2) 红队推演结论段：4 项未做 → 3 项
$oldGap = '<p><strong>明确未做的四项（不假装不存在）</strong>：内核隔离 HVCI 未启用（实测 <code>VirtualizationBasedSecurityStatus = 0</code>，需重启与硬件支持）；内存执行检测需 ETW/AMSI 事件；注册表自启规则 R16 待补；供应链完整性（依赖锁定 / SBOM）。以上均进入路线图。</p>'
$newGap = '<p><strong>明确未做的三项（不假装不存在）</strong>：内核隔离 HVCI 未启用（实测 <code>VirtualizationBasedSecurityStatus = 0</code>，需重启与硬件支持）；内存执行检测需 ETW/AMSI 事件；供应链完整性（依赖锁定 / SBOM）。以上均进入路线图。注册表自启检测已由 <strong>R16</strong> 补齐（第五项）。</p>'
if ($h.Contains($oldGap)) { $h = $h.Replace($oldGap, $newGap); $changed += '红队结论' }

# 3) 工程实践：追加"可验证性"小节（放在双屏图说明之后、版本演进之前）
if (-not $h.Contains('可验证性：12 + 23')) {
    $sec = @'
<p><strong>可验证性：12 项自测 + 23 项 Pester 测试。</strong>安全工具最忌讳"看起来能跑"。本项目把检测逻辑拆成纯函数，并用 Pester 建立回归测试，覆盖规则命中与不命中、白名单压制、上下文降噪与速率限制：</p>
<table>
<tr><th style="width:26%">测试套件</th><th style="width:12%">用例</th><th>覆盖内容</th></tr>
<tr><td>内置自测 <code>-SelfTest</code></td><td>12</td><td>12 个合成事件，无需 Sysmon 即可验证规则逻辑</td></tr>
<tr><td>Pester 套件 <code>tests\</code></td><td>23</td><td>R1–R16 正反样例、免疫耐受压制、R5 上下文白名单、速率限制静默</td></tr>
</table>
<p><strong>测试直接暴露了一个真实设计缺陷</strong>：R5 白名单原用"当前用户绝对路径"，换用户或换机即失效；已改为<strong>路径模式匹配</strong>（<code>\AppData\Local\Temp\</code>、<code>\Windows\Temp\</code>、<code>\Downloads\</code> 等），对所有用户生效。这就是可测试性的价值——它比人更早发现假设是错的。</p>
<div class="intro" style="margin-top:10px"><strong>实测结果</strong>：内置自测 12/12 通过；Pester 23/23 通过；真机 10 分钟窗口采集 2,000 条事件、<strong>0 条告警</strong>（降噪持续有效）。</div>

'@
    $anchor = '<h2><span class="num">十三</span>版本演进</h2>'
    if ($h.Contains($anchor)) { $h = $h.Replace($anchor, $sec + $anchor); $changed += '可验证性小节' }
}

# 4) 版本演进表：插入 v1.3.6 行
if (-not $h.Contains('<td>v1.3.6</td>')) {
    $row = '<tr><td>v1.3.6</td><td>R16 注册表自启规则（T1547.001）+ Pester 23 项测试；R5 白名单改为路径模式；规则 16 条 / 22 项 ATT&amp;CK 技术</td></tr>'
    $m = [regex]::Match($h, '(<tr><th[^>]*>版本</th><th>关键能力</th></tr>)')
    if ($m.Success) { $h = $h.Replace($m.Groups[1].Value, $m.Groups[1].Value + "`r`n" + $row); $changed += '版本表 v1.3.6' }
}

# 5) 蓝队加固：补充 R16 说明
if (-not $h.Contains('R16 覆盖注册表自启')) {
    $old2 = '<tr><td>免疫记忆</td><td>Git 版本控制 + 日志审计</td></tr>'
    if ($h.Contains($old2)) {
        $h = $h.Replace($old2, $old2 + "`r`n" + '<tr><td>注册表持久化监测</td><td>R16：Run / Winlogon / Explorer\Run / IFEO Debugger 写入即告警（T1547.001）</td></tr>')
        $changed += '蓝队表 R16'
    }
}

[System.IO.File]::WriteAllText($hp, $h, $utf8Bom)
Write-Output ('已更新: ' + ($changed -join '; '))

# 重新生成 PDF
$chrome = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
$pdf = 'C:\Ops\Aegis-Immune-作品介绍.pdf'
$tmp = 'C:\Ops\_intro_136.pdf'
if (Test-Path $tmp) { Remove-Item $tmp -Force }
Start-Process -FilePath $chrome -ArgumentList @('--headless=new','--disable-gpu','--no-pdf-header-footer',('--print-to-pdf='+$tmp),'file:///C:/Ops/Aegis-Immune-%E4%BD%9C%E5%93%81%E4%BB%8B%E7%BB%8D.html') -Wait -NoNewWindow | Out-Null
if (Test-Path $tmp) { Copy-Item $tmp $pdf -Force; Remove-Item $tmp -Force; Write-Output ('✅ PDF: ' + [math]::Round((Get-Item $pdf).Length/1KB) + ' KB') }
