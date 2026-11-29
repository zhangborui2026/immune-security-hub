# -*- coding: utf-8 -*-
"""生成 Aegis-Immune 项目介绍 PPT（v2.0.1，深色/橙色品牌风格，16:9，含讲稿备注）。

数据口径（与 lead 提供的最新事实一致）：
- v2.0.1（tag e8f0ac2）；1025 项测试（Pester 254 + Python 771）；CI 6/6；
- CIV：core/civ.py（8 项免疫资产 + 免疫指数/分期/毒株）+ Invoke-CIVResponse.ps1 受控根除；
- 控制台 /api/civ 只读诊断 + 手动「抚」；
- R2 白名单收窄（powershell 编码命令实测告警）；
- 蜜罐月报 220,222 事件（13/30 天覆盖）；本机 6 次处置演练（自建样本，非真实木马）；
- Windows/Linux 已验证；macOS/Android/FreeBSD 未真机验证（如实标注）。

运行：
  G:\\05_Development\\Miniconda3\\python.exe "C:\\Ops\\docs\\ppt\\Aegis-Immune-项目介绍-更新.py"
输出：
  C:\\Ops\\Aegis-Immune-项目介绍.pptx
"""
import os

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt

# ---------------------------------------------------------------- 品牌色
BG = RGBColor(0x0D, 0x12, 0x17)          # 近黑底
PANEL = RGBColor(0x15, 0x1E, 0x26)       # 卡片底
PANEL2 = RGBColor(0x1B, 0x27, 0x32)      # 次级卡片
ORANGE = RGBColor(0xE6, 0x7E, 0x2D)      # 品牌橙
ORANGE_SOFT = RGBColor(0xF0, 0x9A, 0x4A)
COPPER = RGBColor(0xC1, 0x7A, 0x45)
TEXT = RGBColor(0xF2, 0xEC, 0xE3)        # 米白
MUTED = RGBColor(0x93, 0xA2, 0xB1)
DIM = RGBColor(0x6D, 0x7C, 0x8A)
LINE = RGBColor(0x2A, 0x38, 0x45)
TEAL = RGBColor(0x3F, 0x9A, 0x86)        # 已验证
RED = RGBColor(0xCF, 0x64, 0x55)         # 风险/未验证
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

FONT = 'Microsoft YaHei'
IMGDIR = r'C:\Ops\docs\images'
OUT = r'C:\Ops\Aegis-Immune-项目介绍.pptx'

VERSION = 'v2.0.1'
TAG = 'e8f0ac2'
TESTS = '1025 项测试（Pester 254 + Python 771）'
TOTAL_PAGES = 16

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
SW, SH = prs.slide_width, prs.slide_height
BLANK = prs.slide_layouts[6]

TITLES = []          # 每页标题（用于交付报告）
PAGE = {'n': 0}      # 当前页码


# ---------------------------------------------------------------- 基础组件
def _rect(slide, x, y, w, h, fill, line=None, radius=None):
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if radius is not None else MSO_SHAPE.RECTANGLE
    shp = slide.shapes.add_shape(shape_type, Inches(x), Inches(y), Inches(w), Inches(h))
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill
    if line is None:
        shp.line.fill.background()
    else:
        shp.line.color.rgb = line
        shp.line.width = Pt(1)
    shp.shadow.inherit = False
    if radius is not None:
        try:
            shp.adjustments[0] = radius
        except Exception:
            pass
    return shp


def bg(slide, color=BG):
    _rect(slide, 0, 0, SW.inches, SH.inches, color)


def panel(slide, x, y, w, h, fill=PANEL, line=LINE, radius=0.06):
    return _rect(slide, x, y, w, h, fill, line, radius)


def add_text(slide, x, y, w, h, lines, size=14, color=TEXT, bold=False,
             align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, line_spacing=1.3,
             space_after=4):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = 0
    tf.margin_right = 0
    tf.margin_top = 0
    tf.margin_bottom = 0
    if isinstance(lines, str):
        lines = [lines]
    for i, item in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = line_spacing
        p.space_after = Pt(space_after)
        if isinstance(item, tuple) and len(item) == 2 and isinstance(item[1], dict):
            text, opts = str(item[0]), item[1]
            p.space_before = Pt(opts.get('space_before', 0))
            run_size = opts.get('size', size)
            run_bold = opts.get('bold', bold)
            run_color = opts.get('color', color)
        elif isinstance(item, dict):
            text = str(item.get('t', ''))
            p.space_before = Pt(item.get('space_before', 0))
            run_size = item.get('size', size)
            run_bold = item.get('bold', bold)
            run_color = item.get('color', color)
        else:
            text = str(item)
            run_size, run_bold, run_color = size, bold, color
        run = p.add_run()
        run.text = text
        run.font.name = FONT
        run.font.size = Pt(run_size)
        run.font.bold = run_bold
        run.font.color.rgb = run_color
    return tb


def pill(slide, x, y, w, h, text, fill=ORANGE, color=BG, size=10, bold=True):
    _rect(slide, x, y, w, h, fill, None, radius=0.5)
    add_text(slide, x, y + (h - 0.26) / 2.0, w, 0.26, text, size=size, bold=bold,
             color=color, align=PP_ALIGN.CENTER)


def pic(slide, name, x, y, w=None, h=None):
    path = os.path.join(IMGDIR, name)
    if not os.path.isfile(path):
        return None
    kwargs = {}
    if w:
        kwargs['width'] = Inches(w)
    if h:
        kwargs['height'] = Inches(h)
    return slide.shapes.add_picture(path, Inches(x), Inches(y), **kwargs)


def footer(slide, tag='Aegis-Immune · 双沙箱免疫安全中枢'):
    _rect(slide, 0.55, 7.04, 12.23, 0.012, LINE)
    add_text(slide, 0.55, 7.1, 8.0, 0.24, '%s · %s' % (tag, VERSION),
             size=9, color=DIM)
    add_text(slide, 11.7, 7.1, 1.08, 0.24, '%02d / %d' % (PAGE['n'], TOTAL_PAGES),
             size=9, color=ORANGE, align=PP_ALIGN.RIGHT)


def title(slide, kicker, main, sub=''):
    _rect(slide, 0.55, 0.45, 0.065, 0.5, ORANGE)
    add_text(slide, 0.75, 0.4, 11.8, 0.26, kicker or '', size=11, bold=True,
             color=ORANGE)
    add_text(slide, 0.75, 0.62, 12.0, 0.52, main, size=26, bold=True, color=TEXT)
    if sub:
        add_text(slide, 0.75, 1.17, 12.0, 0.3, sub, size=12, color=MUTED)
    TITLES.append(main)


def new_slide(kicker=None, main=None, sub='', with_footer=True):
    slide = prs.slides.add_slide(BLANK)
    PAGE['n'] += 1
    bg(slide)
    if main is not None:
        title(slide, kicker, main, sub)
    if with_footer:
        footer(slide)
    return slide


def notes(slide, text):
    slide.notes_slide.notes_text_frame.text = text


def add_table(slide, x, y, width, col_widths, rows, row_heights=None,
              header_fill=ORANGE, body_size=9.5, header_size=10.5):
    """深色主题表格：No Style/No Grid + 手工单元格填色，避免默认白边/蓝底。"""
    n_rows, n_cols = len(rows), len(col_widths)
    heights = row_heights or [0.45] + [0.62] * (n_rows - 1)
    shape = slide.shapes.add_table(n_rows, n_cols, Inches(x), Inches(y),
                                   Inches(width), Inches(sum(heights)))
    table = shape.table
    table.first_row = True
    table.horz_banding = False

    # 把默认表格样式换成 "No Style, No Grid"，后面全部手工填色
    tbl = shape._element.graphic.graphicData.find(qn('a:tbl'))
    tbl_pr = tbl.tblPr
    for child in list(tbl_pr):
        if child.tag == qn('a:tableStyleId'):
            tbl_pr.remove(child)
    style = tbl_pr.makeelement(qn('a:tableStyleId'), {})
    style.text = '{2D5ABB26-0587-4C30-8999-92F81FD0307C}'
    tbl_pr.append(style)

    for index, col_width in enumerate(col_widths):
        table.columns[index].width = Inches(col_width)
    for row_index in range(n_rows):
        table.rows[row_index].height = Inches(heights[row_index])
        for col_index in range(n_cols):
            cell = table.cell(row_index, col_index)
            cell.fill.solid()
            if row_index == 0:
                cell.fill.fore_color.rgb = header_fill
            else:
                cell.fill.fore_color.rgb = PANEL if row_index % 2 else PANEL2
            cell.margin_left = Inches(0.09)
            cell.margin_right = Inches(0.07)
            cell.margin_top = Inches(0.03)
            cell.margin_bottom = Inches(0.03)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            frame = cell.text_frame
            frame.word_wrap = True
            paragraph = frame.paragraphs[0]
            paragraph.alignment = PP_ALIGN.LEFT
            paragraph.line_spacing = 1.15
            run = paragraph.add_run()
            run.text = str(rows[row_index][col_index])
            run.font.name = FONT
            run.font.size = Pt(header_size if row_index == 0 else body_size)
            run.font.bold = (row_index == 0)
            run.font.color.rgb = BG if row_index == 0 else TEXT
    return shape


def stat(slide, x, y, w, h, number, label, sub='', color=ORANGE):
    panel(slide, x, y, w, h, PANEL2, LINE)
    add_text(slide, x + 0.28, y + 0.16, w - 0.56, 0.55, number, size=34, bold=True,
             color=color)
    add_text(slide, x + 0.28, y + 0.78, w - 0.56, 0.3, label, size=12, bold=True,
             color=TEXT)
    if sub:
        add_text(slide, x + 0.28, y + 1.12, w - 0.56, h - 1.2, sub, size=10.5,
                 color=MUTED, line_spacing=1.35)


# ================================================================ S1 封面
s = new_slide(with_footer=False)
bg(s, BG)
# 右上角圆形装饰，呼应品牌
_oval = s.shapes.add_shape(MSO_SHAPE.OVAL, Inches(10.2), Inches(-1.9),
                           Inches(5.2), Inches(5.2))
_oval.fill.solid()
_oval.fill.fore_color.rgb = RGBColor(0x18, 0x14, 0x11)
_oval.line.fill.background()
_oval.shadow.inherit = False
_rect(s, 11.55, 0.0, 0.16, 3.2, ORANGE)
pic(s, 'logo-white.png', 0.82, 0.62, h=0.55)
add_text(s, 0.84, 1.28, 9.0, 0.3,
         '开源 · Apache-2.0 · %s（tag %s）· 2026-11' % (VERSION, TAG),
         size=12, color=ORANGE_SOFT)
add_text(s, 0.8, 1.72, 11.0, 0.95, 'Aegis-Immune', size=54, bold=True, color=TEXT)
add_text(s, 0.84, 2.92, 11.0, 0.55, '双沙箱免疫安全中枢', size=30, color=ORANGE)
add_text(s, 0.84, 3.6, 11.2, 0.4,
         '看得见 · 拦得住 · 能恢复 · 不动你的东西', size=18, color=MUTED)
_rect(s, 0.84, 4.35, 11.6, 0.02, ORANGE)
add_text(s, 0.84, 4.68, 11.8, 1.1,
         [('把人体免疫系统的「分层防御 · 特异性识别 · 自愈 · 记忆」',
           {'size': 15, 'color': TEXT}),
          ('工程化为一组可审计、可回滚、可热更新的组件。',
           {'size': 15, 'color': TEXT})],
         line_spacing=1.45)
add_text(s, 0.84, 5.95, 11.8, 0.7,
         ['%s · CI 6/6' % TESTS,
          'gitee.com/zhangborui_2026/immune-security-hub'],
         size=11.5, color=DIM, line_spacing=1.5)
TITLES.append('封面：Aegis-Immune 双沙箱免疫安全中枢')
notes(s, '开场一句话：这不是又一个杀毒软件，而是把免疫系统的分层、特异、自愈、记忆做成可审计、可回滚的工程组件。')

# ================================================================ S2 一句话定位
s = new_slide('01 / 定位', '一句话讲清它是什么',
              '个人与小团队可自托管、可审计、可回滚的终端安全体系')
cards = [
    ('它是什么', '把人体免疫系统的分层防御、特异性识别、自愈与记忆，工程化为一组可审计、可回滚、可热更新的组件。', ORANGE),
    ('它保护什么', '你的电脑与文件：默认只告警、动作先干跑；查杀必须人工确认，隔离保留 SHA256 可恢复。', TEAL),
    ('设计哲学', '不追求“绝对防御”，追求“可检测、可自愈、可回滚、可审计”；宁可漏报，不可误杀。', ORANGE_SOFT),
]
for i, (head, body, accent) in enumerate(cards):
    x = 0.55 + i * 4.16
    panel(s, x, 1.7, 3.9, 2.55)
    _rect(s, x, 1.7, 3.9, 0.05, accent)
    add_text(s, x + 0.28, 1.98, 3.34, 0.35, head, size=16, bold=True, color=accent)
    add_text(s, x + 0.28, 2.42, 3.34, 1.65, body, size=12.5, color=TEXT,
             line_spacing=1.5)
panel(s, 0.55, 4.5, 12.23, 1.5, PANEL2, LINE)
add_text(s, 0.9, 4.72, 11.6, 1.1,
         [('“安全不是一层铁壁，而是一个能自我调节的生态系统。”',
           {'size': 19, 'bold': True, 'color': TEXT}),
          ('它承认自己会误判、会失败、会被攻破，因此把「可恢复 · 可追溯 · 可学习」放在「绝对防御」之前。',
           {'size': 12, 'color': MUTED, 'space_before': 6})],
         line_spacing=1.35)
add_text(s, 0.75, 6.25, 11.9, 0.55,
         [('当前状态：Windows / Linux 已验证真机；macOS / Android / FreeBSD 适配器就绪但未真机验证（详见第 4、13 页）。',
           {'size': 11, 'color': DIM})], line_spacing=1.3)
notes(s, '定位：不卖“绝对安全”，卖可审计、可回滚、不误杀。平台状态如实标注。')

# ================================================================ S3 双沙箱架构
s = new_slide('02 / 架构', '架构：双沙箱 · 物理隔离',
              '本地电脑与云端服务器各干各的，只通过 WireGuard 单向传日志')
# 左：本地沙箱
panel(s, 0.55, 1.68, 5.3, 3.45)
_rect(s, 0.55, 1.68, 5.3, 0.05, ORANGE)
add_text(s, 0.85, 1.9, 4.7, 0.35, 'computer 沙箱（本地 PC）', size=15, bold=True, color=ORANGE)
add_text(s, 0.85, 2.33, 4.7, 2.1,
         ['· 实时行为采集：Sysmon 事件驱动',
          '· 规则引擎：19 条规则 / 23 项 ATT&CK',
          '· 免疫耐受：统一白名单（热生效、可回滚）',
          '· 自愈守护：4 个守护进程 + 服务级 WatchdogSvc',
          '· 处置：先干跑，查杀/根除须人工确认'],
         size=11.5, color=TEXT, line_spacing=1.55)
add_text(s, 0.85, 4.5, 4.7, 0.4, '事件格式：aegis-event/v1（跨平台统一）',
         size=9.5, color=DIM)
# 右：云端沙箱
panel(s, 7.48, 1.68, 5.3, 3.45)
_rect(s, 7.48, 1.68, 5.3, 0.05, TEAL)
add_text(s, 7.78, 1.9, 4.7, 0.35, 'server 沙箱（阿里云 ECS）', size=15, bold=True, color=TEAL)
add_text(s, 7.78, 2.33, 4.7, 2.1,
         ['· OpenCanary 蜜罐诱捕',
          '· 日报 / 月报聚合分析',
          '· 服务器脚本审计',
          '· 威胁情报：Top 恶意 IP → 防火墙阻断',
          '· 与本地物理隔离：失陷也互不牵连'],
         size=11.5, color=TEXT, line_spacing=1.55)
add_text(s, 7.78, 4.5, 4.7, 0.4, '传输内容：仅日志与情报，单向',
         size=9.5, color=DIM)
# 中间连接
arrow = s.shapes.add_shape(MSO_SHAPE.LEFT_RIGHT_ARROW, Inches(5.98), Inches(3.02),
                           Inches(1.38), Inches(0.5))
arrow.fill.solid()
arrow.fill.fore_color.rgb = ORANGE
arrow.line.fill.background()
arrow.shadow.inherit = False
add_text(s, 5.85, 2.62, 1.64, 0.3, 'WireGuard 内网', size=9.5, bold=True, color=ORANGE,
         align=PP_ALIGN.CENTER)
add_text(s, 5.85, 3.58, 1.64, 0.5, '仅单向传日志', size=9.5, color=MUTED,
         align=PP_ALIGN.CENTER)
panel(s, 0.55, 5.35, 12.23, 1.45, PANEL2, LINE)
add_text(s, 0.9, 5.55, 11.6, 1.1,
         [('为什么双沙箱：一侧失陷，另一侧照常运行；任何单点失败都不会让整个体系崩溃。',
           {'size': 14, 'bold': True, 'color': TEXT}),
          ('内核 core/ 与平台解耦；适配器按 Tier 分级：Windows、Linux 已验证，macOS、Android、FreeBSD 未真机验证。',
           {'size': 10.5, 'color': MUTED, 'space_before': 4})],
         line_spacing=1.4)
notes(s, '双沙箱：本地负责实时检测与自愈，云端负责蜜罐与情报；物理隔离，只单向传日志。')

# ================================================================ S4 平台矩阵
s = new_slide('03 / 平台', '平台：1 个内核 + N 个适配器，按 Tier 分级',
              '不承诺每个平台同等能力；未验证就标注未验证')
headers = [('平台', 0.85, 2.3), ('Tier', 3.2, 0.9), ('数据源', 4.2, 2.7),
           ('真机验证状态', 7.1, 5.4)]
add_text(s, 0.85, 1.72, 2.0, 0.3, '平台', size=10.5, bold=True, color=DIM)
add_text(s, 3.2, 1.72, 0.9, 0.3, 'Tier', size=10.5, bold=True, color=DIM)
add_text(s, 4.2, 1.72, 2.7, 0.3, '数据源', size=10.5, bold=True, color=DIM)
add_text(s, 7.1, 1.72, 5.4, 0.3, '真机验证状态', size=10.5, bold=True, color=DIM)
rows = [
    ('Windows 11', 'Tier 1', 'Sysmon', '✅ 已验证：双跑差异 0 + E2E', TEAL),
    ('Linux（Ubuntu 22.04）', 'Tier 1', 'auditd + systemd 自愈', '✅ 已验证：E2E + 24h 压测', TEAL),
    ('macOS', 'Tier 2', 'OpenBSM', '🟡 适配器就绪 · 未真机验证', ORANGE),
    ('Android', 'Tier 3', 'ADB 旁路', '🟡 适配器就绪 · 未真机验证', ORANGE),
    ('FreeBSD', 'Tier 2', 'audit(4)', '🟡 适配器就绪 · 未真机验证', ORANGE),
    ('鸿蒙 HarmonyOS', 'Tier 4', '（已取消）', '⛔ 无真机、需求薄，实验代码归档', RED),
]
y = 2.08
for name, tier, source, status, color in rows:
    panel(s, 0.55, y, 12.23, 0.68, PANEL, LINE)
    _rect(s, 0.55, y, 0.05, 0.68, color)
    add_text(s, 0.85, y + 0.17, 2.3, 0.34, name, size=12, bold=True, color=TEXT)
    add_text(s, 3.2, y + 0.17, 0.9, 0.34, tier, size=11, color=ORANGE_SOFT)
    add_text(s, 4.2, y + 0.17, 2.7, 0.34, source, size=11, color=MUTED)
    add_text(s, 7.1, y + 0.17, 5.5, 0.34, status, size=11, color=color)
    y += 0.73
add_text(s, 0.75, 6.55, 11.9, 0.4,
         '规则引擎、白名单、回执链、控制台与测试基建跨平台复用；采集与动作层按平台重写。',
         size=11, color=DIM)
notes(s, '平台矩阵：Windows/Linux 真机已验证；其余三个适配器就绪但未真机验证，不写“已验证”。')

# ================================================================ S5 R2 降噪
s = new_slide('04 / 降噪', 'R2 降噪：白名单收窄，编码命令不再被吞',
              '强特征优先于白名单（仅脚本宿主）——高置信恶意行为必须告警')
panel(s, 0.55, 1.7, 5.45, 3.35)
add_text(s, 0.85, 1.9, 4.9, 0.3, '白名单收窄前后', size=14, bold=True, color=ORANGE)
add_text(s, 0.85, 2.3, 4.9, 2.6,
         [('旧：白名单按“进程名”放行 powershell', {'size': 12, 'bold': True, 'color': RED}),
          ('→ 编码命令被白名单吞掉，R2 = 0（漏报）。', {'size': 11, 'color': MUTED}),
          ('新：脚本宿主只按“标准系统路径 + 受管脚本命令行模式”放行；', {'size': 12, 'bold': True, 'color': TEAL}),
          ('powershell / pwsh 不再进入 processNames。', {'size': 11, 'color': MUTED}),
          ('强特征：-EncodedCommand / FromBase64String / IEX( / Invoke-Expression / ::Load(；', {'size': 11, 'color': TEXT}),
          ('命中即跳过白名单压制 → 交给 R2 告警。', {'size': 11, 'color': TEXT})],
         line_spacing=1.45)
panel(s, 6.25, 1.7, 6.53, 3.35)
add_text(s, 6.55, 1.9, 5.9, 0.3, '实测三种代表性事件', size=14, bold=True, color=ORANGE)
cases = [
    ('受管脚本：-File C:\\Ops\\computer\\Guardian.ps1', '继续压制（自身任务不产生噪声）', TEAL),
    ('标准路径 + -EncodedCommand（CIV T1059 样本）', 'R2 告警（修复前被吞，实测已告警）', ORANGE),
    ('C:\\Users\\Public\\powershell.exe（伪装路径）', '永不放行，按命令行判定', RED),
]
yy = 2.33
for desc, result, color in cases:
    panel(s, 6.55, yy, 5.93, 0.78, PANEL2, LINE)
    add_text(s, 6.72, yy + 0.09, 5.6, 0.3, desc, size=10.5, color=TEXT)
    add_text(s, 6.72, yy + 0.43, 5.6, 0.3, '→ ' + result, size=10, color=color)
    yy += 0.88
panel(s, 0.55, 5.25, 12.23, 1.5, PANEL2, LINE)
add_text(s, 0.9, 5.45, 11.6, 1.15,
         [('回归与证据', {'size': 13, 'bold': True, 'color': ORANGE}),
          ('13 项「R2 白名单盲区」回归用例（2026-11-14）；本机实测白名单仍压制 1,016 条无关噪声；普通管理命令（如 Get-Service）不误报。',
           {'size': 11, 'color': TEXT, 'space_before': 4}),
          ('约束：只对脚本宿主生效；-WindowStyle Hidden 单独出现不算强特征。不把 powershell 加回 processNames。',
           {'size': 10.5, 'color': MUTED, 'space_before': 4})],
         line_spacing=1.4)
notes(s, 'R2 是“高置信特征优先”的典型：收窄白名单不等于关白名单，而是从进程名收窄到脚本路径模式。')

# ================================================================ S6 CIV 诊断
s = new_slide('05 / CIV 诊断', 'CIV 诊断：换一个问题问机器',
              '现有规则问“这条事件像不像攻击”；CIV 问“这台机器的免疫系统还完整吗”')
panel(s, 0.55, 1.68, 4.75, 4.55)
add_text(s, 0.85, 1.86, 4.2, 0.3, '攻击链：先拆免疫，再放载荷', size=13, bold=True, color=ORANGE)
chain = [
    ('T1562', '削弱防御：关防护 / 停探针 / 拆防火墙'),
    ('T1070', '抹除痕迹：清日志 / 改审计策略'),
    ('T1490', '摧毁恢复力：删卷影 / 关还原'),
    ('载荷', '机会性感染进场（下载、执行、持久化）'),
]
yy = 2.26
for tag, text in chain:
    panel(s, 0.85, yy, 4.15, 0.66, PANEL2, LINE)
    add_text(s, 1.0, yy + 0.08, 0.95, 0.5, tag, size=12, bold=True, color=ORANGE_SOFT)
    add_text(s, 1.95, yy + 0.08, 2.95, 0.52, text, size=10.5, color=TEXT,
             line_spacing=1.2)
    yy += 0.78
add_text(s, 0.85, 5.42, 4.1, 0.8, '类比 HIV：先拆掉 CD4+ T 细胞，机会性病原体才能长驱直入。',
         size=10, color=MUTED, line_spacing=1.35)
panel(s, 5.6, 1.68, 7.18, 4.55)
add_text(s, 5.9, 1.86, 6.6, 0.3, '8 项免疫资产 → 0–100 免疫指数（含 CD4 等效计数）',
         size=13, bold=True, color=ORANGE)
assets = [
    ('实时防护', 3), ('特征库', 2), ('行为探针', 3), ('防火墙', 2),
    ('审计策略', 2), ('日志通道', 2), ('恢复能力', 2), ('自身完整性', 3),
]
for i, (name, weight) in enumerate(assets):
    col, row = i % 2, i // 2
    x = 5.9 + col * 3.3
    y = 2.28 + row * 0.72
    panel(s, x, y, 3.1, 0.6, PANEL2, LINE)
    add_text(s, x + 0.15, y + 0.13, 1.95, 0.35, name, size=10.5, bold=True, color=TEXT)
    add_text(s, x + 2.0, y + 0.14, 1.0, 0.32,
             '权重 %d' % weight, size=9.5, color=ORANGE_SOFT, align=PP_ALIGN.RIGHT)
add_text(s, 5.9, 5.35, 6.5, 0.7,
         ['五档分期：阴性 / 急性期 / 潜伏期 / 免疫缺陷期 / 免疫崩溃期',
          '免疫指数 < 75 → 免疫缺陷期；< 40 或关键资产失效 ≥ 3 项 → 免疫崩溃期'],
         size=10.5, color=MUTED, line_spacing=1.35)
s_pills = [('阴性', TEAL), ('急性期', ORANGE_SOFT), ('潜伏期', ORANGE_SOFT),
           ('免疫缺陷期', ORANGE), ('免疫崩溃期', RED)]
x = 0.85
for name, color in s_pills:
    pill(s, x, 6.42, 2.1, 0.38, name, fill=color, color=BG, size=10)
    x += 2.3
notes(s, 'CIV 不是新增检测规则，而是换一个判定对象：免疫资产姿态 + 近期告警 → 分期与处置计划。')

# ================================================================ S7 毒株谱
s = new_slide('06 / 毒株谱', 'CIV 毒株谱 C1–C6：把已有告警解释成“免疫系统被拆”',
              '不新增检测规则；共享规则（如 R8）用命令行特征细分，避免 C1/C2/C4 串味')
headers = [('毒株', 0.85, 2.5), ('对应 ATT&CK', 3.5, 2.3),
           ('Aegis 里的证据（现有规则）', 6.0, 6.5)]
add_text(s, 0.85, 1.72, 2.4, 0.3, '毒株', size=10.5, bold=True, color=DIM)
add_text(s, 3.5, 1.72, 2.3, 0.3, '对应 ATT&CK', size=10.5, bold=True, color=DIM)
add_text(s, 6.0, 1.72, 6.5, 0.3, 'Aegis 里的证据（现有规则）', size=10.5, bold=True, color=DIM)
strains = [
    ('C1 免疫抑制', 'T1562.001', 'R8：关闭实时防护 / 加排除项 / 下调云保护'),
    ('C2 免疫细胞溶解', 'T1562.001 / T1489', 'R8 / R17 / R18：停安全服务、卸载 Sysmon、注入'),
    ('C3 记忆抹除', 'T1070.001 / T1562.002', 'R9：清事件日志、删 USN 日志、改审计为“无审计”'),
    ('C4 屏障穿孔', 'T1562.004', 'R8：关防火墙、默认入站改放行、批量删规则'),
    ('C5 恢复力摧毁', 'T1490', 'R10：删卷影副本与备份、关系统还原'),
    ('C6 抗原伪装', 'T1546.012 / T1112', 'R16 / R4：IFEO 劫持安全工具、白名单投毒、伪装合法工具'),
]
y = 2.08
for sid, tech, evidence in strains:
    panel(s, 0.55, y, 12.23, 0.66, PANEL, LINE)
    _rect(s, 0.55, y, 0.05, 0.66, ORANGE)
    add_text(s, 0.85, y + 0.16, 2.4, 0.34, sid, size=12, bold=True, color=TEXT)
    add_text(s, 3.5, y + 0.16, 2.4, 0.34, tech, size=10.5, color=ORANGE_SOFT)
    add_text(s, 6.0, y + 0.16, 6.6, 0.36, evidence, size=10.5, color=TEXT)
    y += 0.71
add_text(s, 0.75, 6.6, 11.9, 0.4,
         '说明：CIV 是“诊断隐喻”，不是真实病毒；它描述的是“攻击先拆防护再放载荷”的结构，而不是可被“剪掉”的基因。',
         size=10.5, color=DIM)
notes(s, '六种毒株对应六类“拆免疫”的手法，全部复用现有告警，不新增规则。')

# ================================================================ S8 先抚后剿
s = new_slide('07 / 处置原则', '先抚后剿：顺序由代码保证，不靠自觉',
              '抚 = 无损自愈，可自动跑；剿 = 破坏性动作，必须人工确认')
panel(s, 0.55, 1.68, 5.2, 3.35)
_rect(s, 0.55, 1.68, 5.2, 0.05, TEAL)
add_text(s, 0.85, 1.9, 4.65, 0.3, '抚（以抚为主）：三档，全部无损', size=14, bold=True, color=TEAL)
add_text(s, 0.85, 2.3, 4.65, 2.55,
         [('修：', {'size': 12, 'bold': True, 'color': TEXT}),
          ('修复失效的免疫资产（实时防护 / 探针 / 防火墙 / 日志…），关键资产先修。', {'size': 11, 'color': MUTED}),
          ('扰：', {'size': 12, 'bold': True, 'color': TEXT, 'space_before': 6}),
          ('诱饵、监控点、变更观察 —— “敌驻我扰”。', {'size': 11, 'color': MUTED}),
          ('证：', {'size': 12, 'bold': True, 'color': TEXT, 'space_before': 6}),
          ('取证固化，保证处置可复盘、可回执。', {'size': 11, 'color': MUTED})],
         line_spacing=1.35)
panel(s, 5.95, 1.68, 6.83, 3.35)
_rect(s, 5.95, 1.68, 6.83, 0.05, ORANGE)
add_text(s, 6.25, 1.9, 6.25, 0.3, '剿（以剿为柱）：四道门槛，缺一不剿', size=14, bold=True, color=ORANGE)
gates = [
    ('① 已抚 ≥ 1 轮', '先抚后剿，rounds=0 时剿动作恒为空（代码保证）'),
    ('② 同一镜像 ≥ 2 条证据', '证据不足则退回抚，继续观察'),
    ('③ 白名单健康', '缺失/损坏一律 fail-closed，拒绝剿'),
    ('④ 非禁区、非系统目录', '防“免疫系统攻击自身组织”'),
]
yy = 2.3
for head, desc in gates:
    add_text(s, 6.25, yy, 2.25, 0.28, head, size=10.5, bold=True, color=ORANGE_SOFT)
    add_text(s, 8.55, yy, 3.95, 0.4, desc, size=10.5, color=MUTED, line_spacing=1.2)
    yy += 0.68
panel(s, 0.55, 5.2, 12.23, 1.55, PANEL2, LINE)
add_text(s, 0.9, 5.4, 11.6, 1.2,
         [('十六字诀四拍：敌进我退 · 敌驻我扰 · 敌疲我打 · 敌退我追',
           {'size': 14, 'bold': True, 'color': TEXT}),
          ('未过门槛的目标不进「剿」，而是进「不剿」清单并写明原因，可审查；目标路径含引号/换行/管道等可疑字符时拒绝自动处置（防命令注入）。',
           {'size': 10.5, 'color': MUTED, 'space_before': 5})],
         line_spacing=1.4)
notes(s, '先抚后剿是代码约束：rounds=0 时 eradicate 列表恒为空；剿必须过四道门槛。')

# ================================================================ S9 受控根除
s = new_slide('08 / 受控根除', '受控根除：备份 → 处置 → 验证 → 可回滚',
              'Invoke-CIVResponse.ps1 的受控根除链路')
steps = [
    ('① 持久化切断', ['注册表：Run / RunOnce / IFEO / Winlogon',
                    '服务与计划任务：先备份 → 再删除 → 删除后验证',
                    '白名单提取只允许上述位置；系统关键键拒绝'], ORANGE),
    ('② 内存靶向', ['挂起进程 → Dump 取证 → SHA256',
                   '强杀 → 本地哈希黑名单（防复发）',
                   '取证包用于事后复盘与回执'], ORANGE_SOFT),
    ('③ 回滚与闸门', ['-RollbackEradication 一键回滚',
                    '-AutoEradicate 仍需 -Apply -Confirm 剿',
                    '系统目录 / 禁区 / 白名单不可信 → 不剿'], TEAL),
]
for i, (head, body, accent) in enumerate(steps):
    x = 0.55 + i * 4.16
    panel(s, x, 1.7, 3.9, 3.3)
    _rect(s, x, 1.7, 3.9, 0.05, accent)
    add_text(s, x + 0.28, 1.95, 3.34, 0.35, head, size=15, bold=True, color=accent)
    add_text(s, x + 0.28, 2.42, 3.34, 2.35,
             [('· ' + item, {'size': 10.5, 'color': TEXT}) for item in body],
             line_spacing=1.5, space_after=6)
panel(s, 0.55, 5.2, 12.23, 1.55, PANEL2, LINE)
add_text(s, 0.9, 5.4, 11.6, 1.2,
         [('安全闸（与“先抚后剿”一致）', {'size': 13, 'bold': True, 'color': ORANGE}),
          ('系统目录 / 禁区 / 白名单不可信 → 一律不剿；剿动作只能由人工在 PowerShell 显式确认；根除≠免疫：只清已知持久化与载荷，不承诺对抗内核级/白加黑。',
           {'size': 10.5, 'color': MUTED, 'space_before': 5}),
          ('配套指南：微PE 离线根除（内核级 .sys 的备份 / 删除 / 回滚 / 验证） · BIOS VT-x 开启指南。',
           {'size': 10, 'color': DIM, 'space_before': 4})],
         line_spacing=1.4)
notes(s, '受控根除三个动作：持久化备份后删除并验证、内存取证后强杀、随时可回滚。AutoEradicate 也要人工确认。')

# ================================================================ S10 控制台 /api/civ
s = new_slide('09 / 控制台', '控制台 /api/civ：只读诊断 + 手动「抚」',
              '控制台是观察窗，不是处置通道')
panel(s, 0.55, 1.68, 6.0, 4.6)
add_text(s, 0.85, 1.88, 5.4, 0.3, '接口行为', size=14, bold=True, color=ORANGE)
add_text(s, 0.85, 2.28, 5.4, 3.8,
         [('GET /api/civ：只读诊断', {'size': 12, 'bold': True, 'color': TEXT}),
          ('返回免疫指数 / 分期 / 8 项资产 / 计划动作；不执行任何修复。', {'size': 10.5, 'color': MUTED}),
          ('POST /api/civ/pacify：手动「抚」', {'size': 12, 'bold': True, 'color': ORANGE_SOFT, 'space_before': 8}),
          ('需回环地址 + 二次确认（confirm: pacify）；只执行计划里的 pacify 动作。', {'size': 10.5, 'color': MUTED}),
          ('命令里出现剿或 PS 脚本入口 → 一律拒绝。', {'size': 10.5, 'color': MUTED}),
          ('剿：控制台不提供按钮', {'size': 12, 'bold': True, 'color': TEAL, 'space_before': 8}),
          ('只能人工在 PowerShell 执行；每次「抚」写入 CIV-console-receipts.jsonl 回执。', {'size': 10.5, 'color': MUTED})],
         line_spacing=1.35)
panel(s, 6.78, 1.66, 6.05, 3.72, PANEL2, LINE)
shot = pic(s, 'console-guide.png', 6.85, 1.72, w=5.9)
if shot is not None:
    add_text(s, 6.85, 5.42, 5.9, 0.3, '控制台总览（真实界面截图）', size=9.5,
             color=DIM, align=PP_ALIGN.CENTER)
else:
    panel(s, 6.85, 1.72, 5.9, 3.6, PANEL2, LINE)
    add_text(s, 7.1, 2.0, 5.4, 3.0, '（控制台截图素材缺失）', size=12, color=MUTED)
panel(s, 0.55, 6.4, 12.23, 0.5, PANEL2, LINE)
add_text(s, 0.9, 6.49, 11.6, 0.3,
         '「只抚不剿」是控制台的硬边界：浏览器能触发的只有无损修复，破坏性动作永远回到人工。',
         size=10.5, color=MUTED)
notes(s, '控制台 /api/civ 只读诊断，手动“抚”需回环 + 二次确认；剿永远只能人工在 PowerShell 执行。')

# ================================================================ S11 蜜罐月报与演练
s = new_slide('10 / 真实数据', '真实数据：蜜罐月报与处置演练',
              '数据来自云端 server 沙箱与本机演练记录')
stat(s, 0.55, 1.7, 6.0, 3.1, '220,222', '蜜罐月报事件',
     ['覆盖 13/30 天（11-01 ~ 11-13）',
      '按 Top IP / 端口 / 日志类型聚合',
      '数据源：server 沙箱 OpenCanary 蜜罐',
      '用途：Top10 恶意 IP → 本机防火墙阻断（默认 dry-run）'], ORANGE)
stat(s, 6.85, 1.7, 5.93, 3.1, '6 次', '本机处置演练',
     ['覆盖：查杀 / 隔离 / 回滚 / 取证链路',
      '样本：自建（非真实木马）',
      '目的：验证流程可用性，不评估查杀率'], TEAL)
panel(s, 0.55, 5.1, 12.23, 1.55, PANEL2, LINE)
add_text(s, 0.9, 5.3, 11.6, 1.2,
         [('口径说明（不夸大）', {'size': 12, 'bold': True, 'color': ORANGE}),
          ('220,222 是 11 月月报覆盖 13 天的事件总量，不是“全年”或“30 天全月”；6 次演练使用自建样本，不代表对真实木马的处置成功率。',
           {'size': 10.5, 'color': MUTED, 'space_before': 4})],
         line_spacing=1.4)
notes(s, '真实数据两条：蜜罐月报 220,222 事件（13/30 天覆盖）；本机 6 次演练用自建样本，非真实木马。')

# ================================================================ S12 证据
s = new_slide('11 / 证据', '可核验证据：每一格都能在仓库里点开',
              '测试、CI、回归与真机验证，全部可复现')
evidence = [
    ('自动化测试', '853 项（Pester 249 + Python 604）', TEAL),
    ('本地 CI', '6/6：语法 / 自测 / Pester / Python / SBOM / 版本一致性', TEAL),
    ('R2 回归', '13 项白名单盲区用例；编码命令实测告警', ORANGE),
    ('Linux 真机', '24 小时压测 2,862,111 事件 / lost=0 / auditd CPU 0.51%（v1.4.6 已验证）', TEAL),
    ('蜜罐月报', '220,222 事件（覆盖 13/30 天）', ORANGE),
    ('处置演练', '本机 6 次（自建样本，非真实木马）', ORANGE),
]
y = 1.72
for head, body, color in evidence:
    panel(s, 0.55, y, 12.23, 0.7, PANEL, LINE)
    _rect(s, 0.55, y, 0.05, 0.7, color)
    add_text(s, 0.85, y + 0.17, 2.6, 0.34, head, size=12.5, bold=True, color=color)
    add_text(s, 3.55, y + 0.17, 9.0, 0.36, body, size=11, color=TEXT)
    y += 0.76
add_text(s, 0.75, 6.45, 11.9, 0.4,
         '未列“100% 拦截率”“0 误报”之类的指标：本项目不宣称这些结果。',
         size=10.5, color=DIM)
notes(s, '证据链：1025 测试、CI 6/6、R2 回归、Linux 24h 压测、蜜罐月报、处置演练；不写做不到的指标。')

# ================================================================ S13 诚实边界
s = new_slide('12 / 边界', '诚实边界：先说清做不到什么',
              '宁可漏报，不可误杀；未验证就标注未验证')
panel(s, 0.55, 1.68, 5.95, 4.35)
_rect(s, 0.55, 1.68, 5.95, 0.05, RED)
add_text(s, 0.85, 1.88, 5.35, 0.3, '未验证 / 未做', size=14, bold=True, color=RED)
add_text(s, 0.85, 2.3, 5.35, 3.55,
         [('macOS / Android / FreeBSD', {'size': 11.5, 'bold': True, 'color': TEXT}),
          ('适配器就绪、单测通过，但没有真机验证，不写“已验证”。', {'size': 10.5, 'color': MUTED}),
          ('处置演练样本', {'size': 11.5, 'bold': True, 'color': TEXT, 'space_before': 7}),
          ('6 次演练全部使用自建样本，不是真实木马；只证明流程可用。', {'size': 10.5, 'color': MUTED}),
          ('不宣称 100% 拦截 / “剪掉 CIV 基因”', {'size': 11.5, 'bold': True, 'color': TEXT, 'space_before': 7}),
          ('CIV 是诊断隐喻，不是真实病毒；能力边界见右栏。', {'size': 10.5, 'color': MUTED}),
          ('白加黑 / 合法签名', {'size': 11.5, 'bold': True, 'color': TEXT, 'space_before': 7}),
          ('不是独立杀毒引擎；v2.0.1 调用系统 Defender 扫描，默认只检测、不删文件。', {'size': 10.5, 'color': MUTED})],
         line_spacing=1.3)
panel(s, 6.85, 1.68, 5.93, 4.35)
_rect(s, 6.85, 1.68, 5.93, 0.05, ORANGE)
add_text(s, 7.15, 1.88, 5.3, 0.3, '结构限制与已知代价', size=14, bold=True, color=ORANGE)
add_text(s, 7.15, 2.3, 5.3, 3.55,
         [('默认不自动处置：', {'size': 11.5, 'bold': True, 'color': TEXT}),
          ('查杀 / 根除必须人工确认，避免误杀。', {'size': 10.5, 'color': MUTED}),
          ('不抗 root：', {'size': 11.5, 'bold': True, 'color': TEXT, 'space_before': 7}),
          ('Sysmon / auditd 可被管理员停用；只保证可审计、可回滚。', {'size': 10.5, 'color': MUTED}),
          ('留存有限：', {'size': 11.5, 'bold': True, 'color': TEXT, 'space_before': 7}),
          ('Linux 单机 7 天日志需外发；ADB 旁路只在连接时可见。', {'size': 10.5, 'color': MUTED}),
          ('误报代价：', {'size': 11.5, 'bold': True, 'color': TEXT, 'space_before': 7}),
          ('默认只告警不阻断；处置先干跑、可回滚。', {'size': 10.5, 'color': MUTED})],
         line_spacing=1.3)
panel(s, 0.55, 6.2, 12.23, 0.55, PANEL2, LINE)
add_text(s, 0.9, 6.32, 11.6, 0.32,
         '内核级路线（L4）：驱动工程骨架 M2 已就绪；M3 编译/签名/加载未做（需 WDK + EV 证书 ≈ ¥3000/年），短期不推进。',
         size=10.5, color=MUTED)
notes(s, '边界页是可信度的核心：未验证平台、自建演练样本、不宣称 100% 拦截、内核 M3 未落地。')

# ================================================================ S14 路线图
s = new_slide('13 / 路线图', '路线图：先补验证，再谈内核',
              '当前 %s（tag %s）· %s · CI 6/6' % (VERSION, TAG, TESTS))
pill(s, 0.75, 1.62, 3.6, 0.36, '当前：v2.0.1 已发布', fill=TEAL, color=BG, size=10)
phases = [
    ('近期', '补验证 + 稳体验', [
        'macOS / Android / FreeBSD 真机补全（保持“未验证就标注”）',
        'R2 / 白名单回归持续，防退化',
        '安装体验：签名 / 离线包 / 升级先预览',
        '验证结果回写文档：版本 / 机型 / digest',
    ], ORANGE),
    ('中期', '可观测 + 可运营', [
        '控制台显示“待确认 / 已处置”',
        '策略库与一键体检',
        'Gitee CI 自动跑测试；发布流程脚本化已落地',
        '误报反馈流程与 Issue 模板',
    ], ORANGE_SOFT),
    ('长期', '内核级 M2 → M3 → M4', [
        'M2 驱动工程骨架：已就绪',
        'M3 编译 / 签名 / 加载：需 WDK + EV 证书',
        'M4 策略下发用户态侧：依赖 M3',
        '团队版：策略分发 / 规则热更新 / Dashboard',
    ], TEAL),
]
for i, (head, sub, items, accent) in enumerate(phases):
    x = 0.55 + i * 4.16
    panel(s, x, 2.15, 3.9, 3.55)
    _rect(s, x, 2.15, 3.9, 0.05, accent)
    add_text(s, x + 0.28, 2.38, 3.3, 0.35, head, size=16, bold=True, color=accent)
    add_text(s, x + 0.28, 2.78, 3.3, 0.3, sub, size=11, color=MUTED)
    add_text(s, x + 0.28, 3.18, 3.34, 2.3,
             [('· ' + item, {'size': 10.5, 'color': TEXT}) for item in items],
             line_spacing=1.4, space_after=6)
panel(s, 0.55, 5.95, 12.23, 0.8, PANEL2, LINE)
add_text(s, 0.9, 6.08, 11.6, 0.55,
         '短期不推进 M3：EV 证书成本（约 ¥3000/年）与个人项目定位不匹配，留作长期选项；先保证“每个平台都被验证”。',
         size=10.5, color=MUTED, line_spacing=1.35)
notes(s, '路线图：近期补真机验证，中期可观测与策略库，长期内核 M3/M4；M3 因证书成本短期不推进。')

# ================================================================ S15 结尾
s = prs.slides.add_slide(BLANK)
PAGE['n'] += 1
bg(s, BG)
_rect(s, 0, 0, 0.18, 7.5, ORANGE)
add_text(s, 0.9, 1.35, 11.5, 0.35, '结语', size=12, bold=True, color=ORANGE)
add_text(s, 0.88, 1.85, 11.6, 1.5,
         [('安全不是“永不被攻破”，', {'size': 38, 'bold': True, 'color': TEXT}),
          ('而是“永远能从攻破中恢复”。', {'size': 38, 'bold': True, 'color': ORANGE})],
         line_spacing=1.25)
add_text(s, 0.9, 3.7, 11.5, 1.0,
         ['Aegis-Immune · 双沙箱免疫安全中枢',
          '看得见 · 拦得住 · 能恢复 · 不动你的东西'],
         size=17, color=MUTED, line_spacing=1.6)
_rect(s, 0.9, 5.05, 11.6, 0.02, LINE)
add_text(s, 0.9, 5.3, 11.6, 1.4,
         [('仓库：gitee.com/zhangborui_2026/immune-security-hub',
           {'size': 13, 'color': TEXT}),
          ('许可证：Apache-2.0　·　版本：%s（tag %s）' % (VERSION, TAG),
           {'size': 13, 'color': TEXT}),
          ('文档：使用指南 / 设计蓝图 / CIV 诊断与根除 / 微PE 根除 / BIOS VT-x / AI-CAP 回执链',
           {'size': 11.5, 'color': MUTED})],
         line_spacing=1.7)
TITLES.append('结尾：安全不是永不被攻破')
footer(s)
notes(s, '结尾：一句话收束——不是绝对防御，而是可恢复、可审计、可回滚的安全观。')

# ================================================================ S16 鸣谢
s = new_slide('14 / 鸣谢', '鸣谢：感谢每一位让项目更好的人',
              '排名不分先后；感谢贡献者、复现反馈者与基础设施支持')
add_text(s, 0.55, 1.66, 4.85, 0.3, '项目贡献者', size=13, bold=True, color=ORANGE)
contributor_rows = [
    ['贡献者', '贡献'],
    ['邓何子彦（子渊）', 'CIV 模块 PR #1'],
    ['雪豹（陈卓）', '项目贡献者'],
    ['蒋平', '项目贡献者'],
    ['第三方复现反馈者', '独立复现与反馈'],
]
add_table(s, 0.55, 2.02, 4.85, [2.0, 2.85], contributor_rows,
          row_heights=[0.38, 0.8, 0.8, 0.8, 0.8], body_size=10,
          header_size=10.5)

add_text(s, 5.6, 1.66, 7.18, 0.3, '特别鸣谢', size=13, bold=True, color=ORANGE)
thanks_rows = [
    ['单位', '支持'],
    ['杭州深度求索人工智能基础技术研究有限公司（DeepSeek）', '大模型与开发支持'],
    ['阿里巴巴集团控股有限公司（阿里云 ECS）', '云端沙箱 / 蜜罐运行环境'],
    ['北京奥思研工智能科技有限公司（开源中国 OSCHINA / Gitee 码云）', '开源社区与代码托管'],
    ['中国电信', '特别致谢'],
    ['Python 软件基金会（PSF）/ Python 语言社区', 'Python 语言与标准库'],
    ['Microsoft（微软）', 'Windows / Sysmon / PowerShell / Defender / .NET 支持'],
    ['北京奇虎科技有限公司（360）', '安全行业实践与对抗样本对照'],
]
add_table(s, 5.6, 2.02, 7.18, [4.2, 2.98], thanks_rows,
          row_heights=[0.38, 0.46, 0.46, 0.55, 0.44, 0.46, 0.62, 0.48],
          body_size=9, header_size=10)

panel(s, 0.55, 5.95, 12.23, 0.85, PANEL2, LINE)
add_text(s, 0.9, 6.05, 11.6, 0.68,
         [('注：对 360 的致谢仅为安全行业实践与对抗样本对照；本项目仍禁止安装 360。',
           {'size': 9.5, 'color': ORANGE_SOFT}),
          ('排名不分先后；如有遗漏请联系项目维护者补正。本页仅表感谢，不代表任何单位对项目结论或安全效果的背书。',
           {'size': 9.5, 'color': DIM, 'space_before': 3})],
         line_spacing=1.3)
TITLES.append('鸣谢：感谢每一位让项目更好的人')
notes(s, '鸣谢页：项目贡献者与 7 个特别鸣谢单位，排名不分先后；对 360 的致谢仅为安全行业实践与对抗样本对照，本项目仍禁止安装 360；中国电信的具体支持事项未在素材中细化，按“特别致谢”列出。')

# ---------------------------------------------------------------- 保存与自检
prs.save(OUT)
size_kb = os.path.getsize(OUT) / 1024.0
print('SAVED:', OUT)
print('SLIDES:', len(prs.slides))
print('SIZE_KB: %.1f' % size_kb)
for i, slide in enumerate(prs.slides, 1):
    title_text = TITLES[i - 1] if i - 1 < len(TITLES) else ''
    print('%02d\t%s\t%d shapes' % (i, title_text, len(slide.shapes)))
