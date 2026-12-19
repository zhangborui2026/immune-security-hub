# -*- coding: utf-8 -*-
"""生成 Aegis-Immune v2.0.3 正式项目介绍 PDF 与使用指南 PDF。"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import base64
import markdown

ROOT = Path(os.environ.get('AEGIS_MATERIALS_ROOT', r'C:\Ops'))
CHROME = Path(r'C:\Program Files\Google\Chrome\Application\chrome.exe')
OUT = ROOT / 'dist' / 'materials'
OUT.mkdir(parents=True, exist_ok=True)

CSS = r'''
@page { size: A4; margin: 18mm 16mm; }
* { box-sizing: border-box; }
body { font-family: "Microsoft YaHei","PingFang SC",sans-serif; color:#1F2933; font-size:10.5pt; line-height:1.78; margin:0; background:#fff; }
h1 { font-size:24pt; margin:0 0 6pt; padding-bottom:8pt; border-bottom:3pt solid #C17A45; }
h2 { font-size:16pt; margin:22pt 0 8pt; padding-left:9pt; border-left:5pt solid #C17A45; page-break-after:avoid; }
h3 { font-size:12.5pt; color:#8A4B22; margin:15pt 0 6pt; page-break-after:avoid; }
p { margin:6pt 0; text-align:justify; }
table { width:100%; border-collapse:collapse; margin:8pt 0 12pt; font-size:9pt; }
th,td { border:.6pt solid #D8CBB8; padding:5pt 7pt; vertical-align:top; text-align:left; }
th { background:#EFE7DB; font-weight:600; }
tr:nth-child(even) td { background:#FFFDF9; }
img { max-width:100%; height:auto; }
.figure { text-align:center; page-break-inside:avoid; margin:10pt 0 8pt; }
.cap { font-size:9pt; color:#6B5B4A; margin-top:3pt; line-height:1.5; }
code { font-family:Consolas,monospace; font-size:9pt; background:#EFE7DB; padding:1pt 3pt; }
pre { background:#1F2933; color:#F3EDE4; padding:9pt 11pt; border-radius:4pt; font-family:Consolas,monospace; font-size:8.5pt; line-height:1.55; white-space:pre-wrap; }
pre code { background:transparent; color:inherit; padding:0; }
blockquote { margin:8pt 0; padding:7pt 10pt; background:#FBEFE6; border-left:3pt solid #C17A45; color:#5C3A22; }
ul,ol { margin:6pt 0; padding-left:20pt; }
li { margin:2pt 0; }
hr { border:none; border-top:.8pt solid #D8CBB8; margin:14pt 0; }
a { color:#A9683A; text-decoration:none; word-break:break-all; }
.cover { height:257mm; page-break-after:always; display:flex; flex-direction:column; justify-content:space-between; padding:18mm 4mm 12mm; }
.cover .brand { width:80mm; }
.cover h1 { border:none; font-size:34pt; margin-top:38mm; padding:0; line-height:1.25; }
.cover .sub { font-size:16pt; color:#C17A45; margin:8pt 0 0; }
.cover .meta { font-size:10pt; color:#6B5B4A; line-height:1.9; border-top:1pt solid #D8CBB8; padding-top:9pt; }
.toc { page-break-after:always; }
.toc h2 { border-left:none; padding-left:0; font-size:20pt; margin-top:0; }
.toc ol { list-style:none; padding-left:0; }
.toc li { margin:8pt 0; font-size:11pt; border-bottom:.5pt dotted #D8CBB8; padding-bottom:4pt; }
.toc li span { color:#A9683A; font-weight:600; margin-right:8pt; }
.content h1 { display:none; }
.small { font-size:9pt; color:#6B5B4A; }
'''


def _data_uri(path: Path) -> str:
    mime = 'image/svg+xml' if path.suffix.lower() == '.svg' else ('image/png' if path.suffix.lower() == '.png' else 'image/jpeg')
    return 'data:%s;base64,%s' % (mime, base64.b64encode(path.read_bytes()).decode('ascii'))


def embed_local_images(html: str) -> str:
    import re as _re
    def repl(m):
        src = m.group(1)
        if src.startswith(('data:', 'http:', 'https:')):
            return m.group(0)
        candidate = Path(src)
        if not candidate.is_absolute():
            candidate = ROOT / candidate
        if candidate.is_file():
            return 'src="%s"' % _data_uri(candidate)
        return m.group(0)
    return _re.sub(r'src="([^"]+)"', repl, html)


def make_html(md_path, title, subtitle, version, out_html, doc_date='2026-12-19'):
    text = md_path.read_text(encoding='utf-8')
    # 去掉第一行 H1；封面已有标题
    text = re.sub(r'^#\s+.*\n', '', text, count=1)
    body = markdown.markdown(text, extensions=['tables', 'fenced_code', 'sane_lists', 'attr_list'])
    # 图片加 figure 样式和编号/图注
    body = re.sub(r'<p><img alt="([^"]*)" src="([^"]+)"\s*/?></p>',
                  lambda m: '<div class="figure"><img src="%s" alt="%s"><div class="cap">%s</div></div>' % (m.group(2), m.group(1), m.group(1)),
                  body)
    # 目录：取 h2
    heads = re.findall(r'<h2>(.*?)</h2>', body, flags=re.S)
    toc = ''.join('<li><span>%02d</span>%s</li>' % (i + 1, re.sub('<[^>]+>', '', h)) for i, h in enumerate(heads))
    logo_uri = _data_uri(ROOT / 'assets' / 'aegis-logo-h.svg')
    cover = f'''
    <section class="cover">
      <img class="brand" src="{logo_uri}" alt="Aegis-Immune">
      <div>
        <h1>{title}</h1>
        <p class="sub">{subtitle}</p>
        <p class="meta">版本 {version} · {doc_date}<br>Windows 10/11 · Electron 桌面端 + 本地控制台<br>Aegis-Immune 项目文档</p>
      </div>
      <p class="small">本文件由项目文档自动生成；截图来自真实运行环境。</p>
    </section>
    <section class="toc"><h2>目录</h2><ol>{toc}</ol></section>
    '''
    html = ('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
            '<base href="file:///C:/Ops/"><title>%s</title><style>%s</style></head>'
            '<body>%s<section class="content">%s</section></body></html>' % (title, CSS, cover, body))
    html = embed_local_images(html)
    Path(out_html).write_text(html, encoding='utf-8')


def chrome_pdf(html, pdf):
    pdf = Path(pdf)
    cmd = ['node', str(ROOT / 'tools' / 'html-to-pdf-cdp.js'), str(Path(html)), str(pdf)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if p.returncode != 0 or not pdf.exists() or pdf.stat().st_size < 10000:
        raise RuntimeError('CDP PDF 失败: %s %s %s' % (p.returncode, (p.stdout or '')[-500:], (p.stderr or '')[-800:]))
    print('PDF', pdf, pdf.stat().st_size)


def main():
    jobs = [
        ('项目介绍-通用版.md', 'Aegis-Immune · 双沙箱免疫安全中枢', '项目介绍（正式版）', 'v2.0.3', 'Aegis-Immune-项目介绍.html', 'Aegis-Immune-项目介绍.pdf'),
        ('使用指南.md', 'Aegis-Immune 使用指南', '安装、AI 权限、杀毒与报告', 'v2.0.3', 'Aegis-Immune-使用指南.html', 'Aegis-Immune-使用指南.pdf'),
    ]
    for md, title, subtitle, version, html_name, pdf_name in jobs:
        html = OUT / html_name
        make_html(ROOT / 'docs' / md, title, subtitle, version, html)
        chrome_pdf(html, OUT / pdf_name)


if __name__ == '__main__':
    main()
