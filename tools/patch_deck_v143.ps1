# patch_deck_v143.ps1 —— PPT 新增「工程化：测试抓 Bug」一页 + 结语加鸣谢
$ErrorActionPreference = 'Stop'
$utf8Bom = New-Object System.Text.UTF8Encoding($false)
$p = 'C:\Ops\docs\ppt\build_deck.py'
$raw = [System.IO.File]::ReadAllText($p)
$t = $raw -replace "`r`n", "`n"
$done = @()

# ---------- ① 新页：插在 S10 产业价值 之前 ----------
$anchor = '# ---------------- S10 产业价值 ----------------'
if (-not $t.Contains('S10 工程化：测试抓 Bug')) {
    $slide = @'
# ---------------- S10 工程化：测试抓 Bug ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '工程化：测试抓出一个「永远匹配不上」的规则', '有人问“单元测试呢” —— 补 33 个用例，红了 1 条，牵出 1 个真实盲区')

card(s, Inches(0.9), Inches(1.78), Inches(6.0), Inches(1.72), fill=CARD, border=COPPER)
text(s, Inches(1.15), Inches(1.92), Inches(5.5), Inches(0.4), '① Bug 本身', 18, bold=True, color=COPPER)
text(s, Inches(1.15), Inches(2.3), Inches(5.5), Inches(1.1),
     'R16 的 IFEO 劫持正则多了一个转义括号：\\(Image File Execution Options\\)\n'
     '应为  \\Image File Execution Options\\\n'
     '→ IFEO\<程序>\Debugger 劫持检测，一直是瞎的', 12, color=INK, line_spacing=1.4)

card(s, Inches(0.9), Inches(3.62), Inches(6.0), Inches(1.62), fill=RGBColor(0xE9, 0xF3, 0xF0), border=TEAL)
text(s, Inches(1.15), Inches(3.76), Inches(5.5), Inches(0.4), '② 怎么补：源码提取法', 18, bold=True, color=TEAL)
text(s, Inches(1.15), Inches(4.14), Inches(5.5), Inches(1.0),
     '从源码文本截取函数定义，在测试作用域 dot-source\n'
     '不执行生产脚本 / 不加测试接缝 / 生产代码 0 改动\n'
     '代码一个字节没变 → 行为等价是「构造性保证」', 12, color=INK, line_spacing=1.4)

card(s, Inches(7.12), Inches(1.78), Inches(5.3), Inches(1.72), fill=CARD, border=LINE)
text(s, Inches(7.36), Inches(1.92), Inches(4.9), Inches(0.4), '③ 一个主动放弃', 18, bold=True, color=INK)
text(s, Inches(7.36), Inches(2.3), Inches(4.9), Inches(1.1),
     'Wallpaper-Guard 每 2 分钟运行、依赖系统状态\n'
     '为它补测试：覆盖率 +2 个点\n'
     '风险：动一台已交卷的机器\n'
     '→ 不做，写进「诚实清单」', 12, color=INK, line_spacing=1.4)

x = 7.12
for n, l in [('62', '测试全绿\n53 → 62'), ('0', '生产代码\n改动文件'), ('1', '真实规则 Bug\n被抓出'), ('2%', '主动放弃的\n覆盖率')]:
    card(s, Inches(x), Inches(3.62), Inches(1.22), Inches(1.62), fill=INK, border=INK)
    text(s, Inches(x), Inches(3.8), Inches(1.22), Inches(0.5), n, 28, bold=True, color=COPPER, align=PP_ALIGN.CENTER)
    text(s, Inches(x + 0.04), Inches(4.38), Inches(1.14), Inches(0.8), l, 10, color=BONE, align=PP_ALIGN.CENTER, line_spacing=1.15)
    x += 1.37

text(s, Inches(0.9), Inches(5.5), Inches(11.6), Inches(0.5),
     '测试的价值不在于数字，而在于它会红 —— 红的那一条，往往是你最不愿承认的盲区。', 13, color=MUTED)
notes(s, '这一页讲“翻车现场”。评委最愿意听的不是“我的系统多完美”，而是“我踩了什么坑、怎么用工程手段填上”。① 单测抓出 R16 IFEO 正则永不匹配（真实检测盲区，覆盖 T1547.001 的 IFEO 劫持）；② 补测用“源码提取法”：从源码文本截取函数定义、在测试作用域跑，生产代码零改动，因此行为等价是构造性保证；③ 主动放弃 Wallpaper-Guard 的覆盖率——它每 2 分钟运行、依赖系统状态，为 +2% 去动已交卷的常驻脚本不值得。')

'@
    if ($t.Contains($anchor)) { $t = $t.Replace($anchor, ($slide -replace "`r`n", "`n") + $anchor); $done += '新页 S10' }
    else { throw '未找到 S10 锚点' }
}

# ---------- ② 结语加鸣谢 ----------
$oldLine = "['分层 · 特异 · 自愈 · 有记忆', '感谢各位评委，欢迎提问。'], 18, color=MUTED, line_spacing=1.8)"
$newLine = "['分层 · 特异 · 自愈 · 有记忆', '感谢各位评委，欢迎提问。'], 18, color=MUTED, line_spacing=1.6)"
if ($t.Contains($oldLine)) { $t = $t.Replace($oldLine, $newLine); $done += '结语行距' }

if (-not $t.Contains('特别致谢：群内同学')) {
    $anchor2 = '感谢各位评委，欢迎提问。'
    $thanks = @'
感谢各位评委，欢迎提问。'], 18, color=MUTED, line_spacing=1.6)
text(s, Inches(1.6), Inches(6.5), Inches(10.2), Inches(0.5),
     '特别致谢：群内同学「陈卓」—— 一句“单元测试呢”，补齐了工程化的最后一块拼图。', 11, color=COPPER)
text(s, Inches(1.6), Inches(5.6), Inches(10.2), Inches(0.5),
     'PLACEHOLDER_TAIL', 1, color=BONE)
'@
    # 简化处理：直接在结语正文后追加一行小字
    $body = "['分层 · 特异 · 自愈 · 有记忆', '感谢各位评委，欢迎提问。'], 18, color=MUTED, line_spacing=1.6)"
    $bodyNew = $body + "`n" + "text(s, Inches(1.6), Inches(6.55), Inches(10.2), Inches(0.5), '特别致谢：群内同学「陈卓」—— 一句“单元测试呢”，补齐了工程化的最后一块拼图。', 11, color=COPPER)"
    if ($t.Contains($body)) { $t = $t.Replace($body, ($bodyNew -replace "`r`n", "`n")); $done += '结语鸣谢' }
}

[System.IO.File]::WriteAllText($p, ($t -replace "`n", "`r`n"), $utf8Bom)
Write-Output ('已更新: ' + ($done -join '; '))

# 语法检查（Python）
$py = 'C:\Users\Administrator\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
$env:PYTHONIOENCODING = 'utf-8'
(& $py -c "import ast,sys; ast.parse(open(r'C:\Ops\docs\ppt\build_deck.py',encoding='utf-8').read()); print('python 语法: OK')" 2>&1) | ForEach-Object { Write-Output $_ }
