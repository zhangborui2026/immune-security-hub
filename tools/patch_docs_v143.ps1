# patch_docs_v143.ps1 —— 文档更新：介绍文档（PDF 源）/ README / TESTING，加入"抓 Bug"故事与群友鸣谢
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$done = @()

# ══════════════ ① 作品介绍 HTML ══════════════
$hp = 'C:\Ops\Aegis-Immune-作品介绍.html'
$h = [System.IO.File]::ReadAllText($hp)

# 版本号
$h = $h.Replace('<div><b>版本</b>　v1.3.6</div>', '<div><b>版本</b>　v1.4.3</div>')
$h = $h.Replace('Aegis-Immune v1.3.6', 'Aegis-Immune v1.4.3')
$h = $h.Replace('v1.3.6（已发布）', 'v1.4.3（已发布）')
# 测试数字
$h = $h.Replace('12 项自测 + 23 项 Pester 测试', '16 项自测 + 62 项 Pester 测试')
$h = $h.Replace('<tr><td>内置自测 <code>-SelfTest</code></td><td>12</td>', '<tr><td>内置自测 <code>-SelfTest</code></td><td>16</td>')
$h = $h.Replace('<tr><td>Pester 套件 <code>tests\</code></td><td>23</td>', '<tr><td>Pester 套件 <code>tests\</code></td><td>62</td>')
$h = $h.Replace('可验证性：12 + 23', '可验证性：16 + 62')

# 版本演进表：加 v1.4.x 行
if (-not $h.Contains('<td>v1.4.3</td>')) {
    $row = '<tr><td>v1.4.3</td><td>阶段三 M1（R17–R19 注入检测）+ 驱动工程骨架 + SBOM + 工程化补齐（CI/架构/测试文档）+ 单元测试 62 项</td></tr>'
    $m = [regex]::Match($h, '(<tr><th[^>]*>版本</th><th>关键能力</th></tr>)')
    if ($m.Success) { $h = $h.Replace($m.Groups[1].Value, $m.Groups[1].Value + "`r`n" + $row); $done += '版本表' }
}

# 十一 工程实践：新增"抓 Bug"小节
if (-not $h.Contains('测试抓出一个真实盲区')) {
    $sec = @'
<p><strong>工程化的一次真实翻车：测试抓出一个"永远匹配不上"的规则。</strong>补齐单元测试时，一条用例红了——R16 的 IFEO 劫持正则多了一个转义括号（<code>\\(Image File Execution Options\\)</code>，应为 <code>\\Image File Execution Options\\</code>），导致 <code>IFEO\&lt;程序&gt;\Debugger</code> 这条持久化手法的检测<strong>一直是失效的</strong>。规则写了、测试没写，等于没写。</p>
<p><strong>补测方式：源码提取法。</strong>为了不惊动已交卷的生产代码，测试不 dot-source 执行脚本，而是从源码文本中截取函数定义、在测试作用域内运行：<strong>不执行生产脚本、不加测试接缝、生产代码零改动</strong>。因为代码一个字节没变，<strong>行为等价是构造性保证，而非抽样验证</strong>。</p>
<p><strong>一个主动放弃。</strong><code>Wallpaper-Guard</code> 每 2 分钟运行、依赖系统状态；为它补测试只能换来约 +2% 覆盖率，却要动一台已交卷机器上的常驻脚本。<strong>权衡后明确不做，并写进《测试说明》的"诚实清单"</strong>——这比刷到 100% 更有说服力。</p>
<div class="intro" style="margin-top:10px"><strong>结果</strong>：测试 53 → <strong>62 项全绿</strong>；生产代码改动 <strong>0 个文件</strong>；抓出真实规则盲区 <strong>1 处</strong>。感谢群内同学「陈卓」的一句"单元测试呢"——它补齐了工程化的最后一块拼图。</div>

'@
    $anchor = '<h2><span class="num">十二</span>红队推演：我可以被打穿的地方</h2>'
    if ($h.Contains($anchor)) { $h = $h.Replace($anchor, $sec + $anchor); $done += '工程实践小节' }
}

# 十五 致谢：加群友
if (-not $h.Contains('群内同学「陈卓」')) {
    $thanks = @'
<p>此外，感谢群内同学<strong>「陈卓」</strong>的一句追问——"单元测试呢"。正是这句话，让本项目多出 62 项自动化测试，并抓出一个"永远匹配不上"的规则盲区（见第十一章）。也感谢所有在开发过程中提出质疑与建议的同学：<strong>别人随口一问，往往是你最不愿承认的盲区。</strong></p>

'@
    $anchor2 = '<h2><span class="num">十五</span>致谢</h2>'
    if ($h.Contains($anchor2)) { $h = $h.Replace($anchor2, $anchor2 + "`r`n" + $thanks); $done += '致谢' }
}
[System.IO.File]::WriteAllText($hp, $h, $utf8Bom)

# ══════════════ ② README ══════════════
$rp = 'C:\Ops\README.md'
$r = [System.IO.File]::ReadAllText($rp)
$r = $r.Replace('> 当前 v1.4.3 · Apache-2.0', '> 当前 v1.4.3 · Apache-2.0')
if (-not $r.Contains('测试抓出一个真实盲区')) {
    $sec2 = @'
## 🐞 工程化的一次真实翻车（诚实记录）

补齐单元测试时，一条用例红了：**R16 的 IFEO 劫持正则多了一个转义括号**（`\\(Image File Execution Options\\)`），导致 `IFEO\<程序>\Debugger` 这条持久化手法的**检测一直失效**。规则写了、测试没写，等于没写。

| 环节 | 做法 |
| :--- | :--- |
| **怎么补测** | **源码提取法**：从源码文本截取函数定义，在测试作用域内运行——不执行生产脚本、不加测试接缝、**生产代码零改动** |
| **为何等价** | 代码一个字节没变 → 行为等价是**构造性保证**，不是抽样验证 |
| **主动放弃** | `Wallpaper-Guard` 每 2 分钟运行、依赖系统状态，为 +2% 覆盖率去动已交卷的常驻脚本**不值得** → 写进诚实清单 |

结果：测试 **53 → 62 全绿**，生产代码改动 **0 文件**，抓出真实盲区 **1 处**。

> 感谢群内同学「陈卓」的一句"单元测试呢"——它补齐了工程化的最后一块拼图。

'@
    $anchor3 = '## 🧪 测试'
    if ($r.Contains($anchor3)) { $r = $r.Replace($anchor3, $sec2 + $anchor3); $done += 'README 故事' }
}
$r = $r.Replace('| Pester | 53 | ✅ 全通过 |', '| Pester | 62 | ✅ 全通过 |')
[System.IO.File]::WriteAllText($rp, $r, $utf8Bom)

# ══════════════ ③ TESTING.md 顶部 ══════════════
$tp = 'C:\Ops\docs\TESTING.md'
$t = [System.IO.File]::ReadAllText($tp)
if (-not $t.Contains('这一节是一次真实的翻车记录')) {
    $story = @'
# 测试说明（Testing）

> **这一节是一次真实的翻车记录，建议先读。**
>
> 补齐单元测试时，有一条用例红了：**R16 的 IFEO 劫持正则多写了一个转义括号**
> （`\\(Image File Execution Options\\)`，正确为 `\\Image File Execution Options\\`），
> 导致 `IFEO\<程序>\Debugger` 这条持久化手法的检测**从未生效**。
> **规则写了、测试没写，等于没写。**
>
> 补测方式刻意选择了"不打扰生产代码"：**源码提取法**——从源码文本中截取函数定义，
> 在测试作用域内 dot-source 运行。不执行生产脚本、不加测试接缝、**生产代码零改动**，
> 因此"行为等价"是**构造性保证**（代码字节未变），而不是抽样验证。
>
> 也有主动放弃：`Wallpaper-Guard` 每 2 分钟运行、依赖系统状态，为它补测只能换来约 +2%
> 覆盖率，却要动一台已交卷机器上的常驻脚本 —— **不做，写进下方诚实清单**。
>
> 结果：**53 → 62 项全绿，生产代码改动 0 文件**。
> 感谢群内同学「陈卓」的一句"单元测试呢"。

'@
    # 替换原首个标题行
    $t = [regex]::Replace($t, '^# 测试说明（Testing）\r?\n', $story, 1)
    $done += 'TESTING 顶部故事'
}
[System.IO.File]::WriteAllText($tp, $t, $utf8Bom)

Write-Output ('已更新: ' + ($done -join '; '))
