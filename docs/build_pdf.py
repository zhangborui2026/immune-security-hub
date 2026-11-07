# -*- coding: utf-8 -*-
"""Markdown → 品牌样式 HTML（供 Chrome headless 打印为 PDF）。

用法：
    python build_pdf.py <input.md> <output.html> [标题]
"""
import sys
import markdown

CSS = """
@page { size: A4; margin: 18mm 16mm; }
* { box-sizing: border-box; }
body {
  font-family: "Microsoft YaHei", "PingFang SC", sans-serif;
  color: #1F2933; background: #F3EDE4;
  font-size: 10.5pt; line-height: 1.75; margin: 0;
}
h1 {
  font-size: 24pt; color: #1F2933; margin: 0 0 4pt 0;
  padding-bottom: 8pt; border-bottom: 3pt solid #C17A45;
}
h2 {
  font-size: 15pt; color: #1F2933; margin: 20pt 0 8pt 0;
  padding-left: 8pt; border-left: 4pt solid #C17A45;
  page-break-after: avoid;
}
h3 { font-size: 12pt; color: #8A4B22; margin: 14pt 0 6pt 0; page-break-after: avoid; }
h4 { font-size: 11pt; color: #1F2933; margin: 10pt 0 4pt 0; }
p { margin: 5pt 0; text-align: justify; }
table {
  width: 100%; border-collapse: collapse; margin: 8pt 0 12pt 0;
  font-size: 9pt; page-break-inside: auto;
}

img { max-width: 100%; height: auto; }
.figure { text-align: center; page-break-inside: avoid; margin: 10pt 0 6pt 0; }
.figure img { max-width: 100%; height: auto; }
.cap { font-size: 9pt; color: #6B5B4A; margin-top: 3pt; line-height: 1.5; }
tr, thead { page-break-inside: avoid; }
  th, td { border: 0.6pt solid #D8CBB8; padding: 4pt 6pt; text-align: left; vertical-align: top; }
th { background: #EFE7DB; font-weight: 600; }
tr:nth-child(even) td { background: #FFFDF9; }
code {
  font-family: Consolas, monospace; font-size: 9pt;
  background: #EFE7DB; padding: 1pt 3pt; border-radius: 2pt;
}
pre {
  background: #1F2933; color: #F3EDE4; padding: 8pt 10pt; border-radius: 4pt;
  font-family: Consolas, monospace; font-size: 8.5pt; line-height: 1.5;
  white-space: pre-wrap; page-break-inside: auto;
}
pre code { background: transparent; color: inherit; padding: 0; }
blockquote {
  margin: 8pt 0; padding: 6pt 10pt;
  background: #FBEFE6; border-left: 3pt solid #C17A45; color: #5C3A22;
}
blockquote p { margin: 2pt 0; }
ul, ol { margin: 5pt 0 5pt 0; padding-left: 18pt; }
li { margin: 2pt 0; }
hr { border: none; border-top: 0.8pt solid #D8CBB8; margin: 14pt 0; }
a { color: #A9683A; text-decoration: none; word-break: break-all; }
strong { color: #1F2933; }
em { color: #6B7785; }
"""


def convert(md_path, html_path, title=None):
    with open(md_path, 'r', encoding='utf-8') as f:
        text = f.read()
    body = markdown.markdown(
        text,
        extensions=['tables', 'fenced_code', 'sane_lists', 'nl2br', 'attr_list'],
        output_format='html5',
    )
    doc_title = title or os.path.basename(md_path).replace('.md', '')
    html = (
        '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
        '<title>%s</title><style>%s</style></head><body>%s</body></html>'
        % (doc_title, CSS, body)
    )
    with open(html_path, 'w', encoding='utf-8') as f:
        f.write(html)
    return len(body)


import os  # noqa: E402

if __name__ == '__main__':
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    src, dst = sys.argv[1], sys.argv[2]
    ttl = sys.argv[3] if len(sys.argv) > 3 else None
    n = convert(src, dst, ttl)
    print('OK  %s -> %s  (body %d chars)' % (src, dst, n))
