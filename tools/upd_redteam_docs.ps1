# upd_redteam_docs.ps1 —— ① 作品介绍插入「红队推演」章节并重编号 ② README 增补
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)

# ---------- 1) 作品介绍：重编号（反向） ----------
$hp = 'C:\Ops\Aegis-Immune-作品介绍.html'
$h = [System.IO.File]::ReadAllText($hp)

$h = $h.Replace('<h2><span class="num">十四</span>致谢</h2>', '<h2><span class="num">十五</span>致谢</h2>')
$h = $h.Replace('<h2><span class="num">十三</span>结语</h2>', '<h2><span class="num">十四</span>结语</h2>')
$h = $h.Replace('<h2><span class="num">十二</span>版本演进</h2>', '<h2><span class="num">十三</span>版本演进</h2>')

# ---------- 2) 插入红队推演章节 ----------
if (-not $h.Contains('红队推演')) {
    $sec = @'
<h2><span class="num">十二</span>红队推演：我可以被打穿的地方</h2>
<p>安全体系的可信度，不取决于"写了多少规则"，而取决于<strong>是否知道自己会在哪里漏</strong>。本节以<strong>定向 APT 攻击者</strong>的视角对 Aegis-Immune 自我建模，逐条推演攻击路径、给出加固与残余风险。完整版见仓库 <code>docs/Threat-Model-APT-红队推演.md</code>。</p>
<img src="docs/images/redteam-paths.png" style="width:100%;border:1px solid #D8CBB8;border-radius:8px;margin:12px 0 6px">
<p style="text-align:center;color:#6B7785;font-size:12px;margin-bottom:16px">图：5 条攻击路径与加固状态（脚本小子会绕道，定向 APT 会攻击"检测链的上游"）</p>
<table>
<tr><th style="width:20%">攻击路径</th><th style="width:32%">关键破绽（诚实承认）</th><th>已落地的加固</th></tr>
<tr><td>① 致盲 Sysmon</td><td>采集器只读日志，<strong>不验证 Sysmon 自身配置是否被篡改</strong></td><td><code>Verify-SysmonIntegrity.ps1</code>：比对配置/二进制哈希、服务与驱动状态、事件通道是否被禁用；计划任务每 30 分钟</td></tr>
<tr><td>② 绕过 R1–R15</td><td>规则依赖<strong>命令行文本</strong>；改用 <code>Add-Type</code> 内存执行则全部失效</td><td>规则扩至 15 条 / 21 项技术；但行为链引擎与内存扫描<strong>仍是缺口</strong></td></tr>
<tr><td>③ 欺骗 FIM</td><td>FIM 定时执行存在<strong>真空期</strong>；过度信任 <code>.git</code>；注册表持久化无规则</td><td>Sysmon 已采集 Run 键写入；R8 覆盖防御削弱类动作；<strong>R16 注册表自启规则待补</strong></td></tr>
<tr><td>④ 躲避金丝雀</td><td>仅改文件名的金丝雀可被"大小/时间/文件头"聚类识别</td><td><code>Rotate-Canaries.ps1</code> 重写：随机文件名、<strong>大小 1–10MB</strong>、<strong>文件头 Magic</strong>、随机修改时间，内容高熵不可压缩</td></tr>
<tr><td>⑤ 反向利用信任链</td><td><strong>最大风险</strong>：向 AI 投放隐藏提示词，诱导其执行破坏性命令</td><td><code>docs/AI-协作安全边界.md</code>：7 类破坏性操作必须人工二次确认</td></tr>
</table>
<p><strong>明确未做的四项（不假装不存在）</strong>：内核隔离 HVCI 未启用（实测 <code>VirtualizationBasedSecurityStatus = 0</code>，需重启与硬件支持）；内存执行检测需 ETW/AMSI 事件；注册表自启规则 R16 待补；供应链完整性（依赖锁定 / SBOM）。以上均进入路线图。</p>
<p style="text-align:center;color:#6B7785;font-size:12px;margin:6px 0 0">下面这张不是截图装饰，而是加固跑通后的真实输出——"检测源完整性 PASS"与"金丝雀已随机化轮换"。</p>
<img src="docs/images/redteam-terminal.png" style="width:86%;display:block;margin:12px auto 4px;border:1px solid #D8CBB8;border-radius:8px">
<p style="text-align:center;color:#6B7785;font-size:12px;margin-bottom:16px">图：Sysmon 完整性校验 PASS + 金丝雀轮换（真实命令输出）</p>

'@
    $anchor = '<h2><span class="num">十三</span>版本演进</h2>'
    if (-not $h.Contains($anchor)) { throw '版本演进锚点未找到' }
    $h = $h.Replace($anchor, $sec + $anchor)
    [System.IO.File]::WriteAllText($hp, $h, $utf8Bom)
    Write-Output '作品介绍: 已插入第十二章 红队推演'
} else {
    [System.IO.File]::WriteAllText($hp, $h, $utf8Bom)
    Write-Output '作品介绍: 已存在红队推演章节（仅重编号）'
}

# ---------- 3) README 增补 ----------
$rp = 'C:\Ops\README.md'
$r = [System.IO.File]::ReadAllText($rp)
if (-not $r.Contains('红队推演：我可以被打穿的地方')) {
    $sec2 = @'
## 🎯 红队推演：我可以被打穿的地方

安全体系的可信度不在于"写了多少规则"，而在于**是否知道自己会在哪里漏**。本项目以定向 APT 视角自我建模，推演 5 条攻击路径：

| 攻击路径 | 关键破绽 | 加固状态 |
| :--- | :--- | :--- |
| ① 致盲 Sysmon | 采集器不验证 Sysmon 自身是否被篡改 | ✅ `Verify-SysmonIntegrity.ps1`（每 30 分钟） |
| ② 绕过 R1–R15 | 规则依赖命令行文本，内存执行不可见 | 🟡 15 条规则 / 21 项技术；行为链与内存扫描仍缺 |
| ③ 欺骗 FIM | 定时执行有真空期；注册表持久化无规则 | 🟡 R8 覆盖部分；R16 待补 |
| ④ 躲避金丝雀 | 只改名字会被"大小/时间/文件头"聚类识破 | ✅ 随机大小 / 文件头 / 时间 / 高熵内容 |
| ⑤ 反向利用信任链 | 提示词注入诱导 AI 执行破坏命令 | ✅ AI 破坏性操作人工二次确认 |

**明确未做**：内核隔离 HVCI（实测未启用）、内存执行检测（ETW/AMSI）、注册表自启规则、供应链完整性 —— 全部进入路线图，不假装不存在。

详见 [红队推演文档](docs/Threat-Model-APT-红队推演.md) 与 [AI 协作安全边界](docs/AI-协作安全边界.md)。

'@
    $anchor2 = '## 🙏 致谢'
    if ($r.Contains($anchor2)) { $r = $r.Replace($anchor2, $sec2 + $anchor2) }
    else { $r = $r.TrimEnd() + "`r`n`r`n" + $sec2 }
    [System.IO.File]::WriteAllText($rp, $r, $utf8Bom)
    Write-Output 'README: 已补红队推演章节'
}

# ---------- 4) 重新生成 PDF ----------
$chrome = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
$pdf = 'C:\Ops\Aegis-Immune-作品介绍.pdf'
$tmp = 'C:\Ops\_intro_rt.pdf'
if (Test-Path $tmp) { Remove-Item $tmp -Force }
Start-Process -FilePath $chrome -ArgumentList @('--headless=new','--disable-gpu','--no-pdf-header-footer',('--print-to-pdf='+$tmp),'file:///C:/Ops/Aegis-Immune-%E4%BD%9C%E5%93%81%E4%BB%8B%E7%BB%8D.html') -Wait -NoNewWindow | Out-Null
if (Test-Path $tmp) { Copy-Item $tmp $pdf -Force; Remove-Item $tmp -Force; Write-Output ('✅ PDF: ' + [math]::Round((Get-Item $pdf).Length/1KB) + ' KB') }
