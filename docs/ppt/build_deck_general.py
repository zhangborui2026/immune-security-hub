# -*- coding: utf-8 -*-
"""生成 Aegis-Immune 项目介绍 PPT（通用版，16:9，品牌配色，含讲稿备注）。

不含赛事/介绍信息，用于日常展示与对外介绍。
"""
import os
from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE

BONE = RGBColor(0xF3, 0xED, 0xE4)
INK = RGBColor(0x1F, 0x29, 0x33)
COPPER = RGBColor(0xC1, 0x7A, 0x45)
MUTED = RGBColor(0x6B, 0x77, 0x85)
CARD = RGBColor(0xFF, 0xFD, 0xF9)
LINE = RGBColor(0xD8, 0xCB, 0xB8)
TEAL = RGBColor(0x2F, 0x70, 0x68)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

IMGDIR = r'C:\Ops\docs\images'
OUT = r'C:\Ops\Aegis-Immune-项目介绍.pptx'
FONT = 'Microsoft YaHei'

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
SW, SH = prs.slide_width, prs.slide_height
BLANK = prs.slide_layouts[6]


def bg(slide, color=BONE):
    shp = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, SW, SH)
    shp.fill.solid()
    shp.fill.fore_color.rgb = color
    shp.line.fill.background()
    shp.shadow.inherit = False
    return shp


def text(slide, x, y, w, h, content, size=18, bold=False, color=INK,
         align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, line_spacing=1.25, space_after=0):
    tb = slide.shapes.add_textbox(x, y, w, h)
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = 0
    tf.margin_right = 0
    tf.margin_top = 0
    tf.margin_bottom = 0
    parts = content if isinstance(content, list) else [content]
    for i, item in enumerate(parts):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = line_spacing
        p.space_after = Pt(space_after)
        if isinstance(item, tuple):
            txt, opts = item
        else:
            txt, opts = item, {}
        r = p.add_run()
        r.text = txt
        r.font.name = FONT
        r.font.size = Pt(opts.get('size', size))
        r.font.bold = opts.get('bold', bold)
        r.font.color.rgb = opts.get('color', color)
    return tb


def card(slide, x, y, w, h, fill=CARD, border=LINE, radius=0.03):
    shp = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h)
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill
    shp.line.color.rgb = border
    shp.line.width = Pt(1)
    shp.shadow.inherit = False
    try:
        shp.adjustments[0] = radius
    except Exception:
        pass
    return shp


def title(slide, main, sub=None, accent=COPPER):
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.62), Inches(0.52), Inches(0.07), Inches(0.42))
    bar.fill.solid()
    bar.fill.fore_color.rgb = accent
    bar.line.fill.background()
    bar.shadow.inherit = False
    text(slide, Inches(0.82), Inches(0.46), Inches(11.6), Inches(0.55), main, size=28, bold=True, color=INK)
    if sub:
        text(slide, Inches(0.84), Inches(1.02), Inches(11.6), Inches(0.4), sub, size=14, color=MUTED)


def pic(slide, name, x, y, w=None, h=None):
    path = os.path.join(IMGDIR, name)
    kw = {}
    if w:
        kw['width'] = w
    if h:
        kw['height'] = h
    return slide.shapes.add_picture(path, x, y, **kw)


def notes(slide, txt):
    slide.notes_slide.notes_text_frame.text = txt


# ---------------- S1 封面 ----------------
s = prs.slides.add_slide(BLANK)
bg(s, INK)
band = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, Inches(4.62), SW, Inches(0.05))
band.fill.solid(); band.fill.fore_color.rgb = COPPER; band.line.fill.background(); band.shadow.inherit = False
pic(s, 'logo-white.png', Inches(0.9), Inches(0.55), h=Inches(0.52))
text(s, Inches(0.92), Inches(1.28), Inches(8), Inches(0.35),
     '开源 · Apache-2.0 · 2026 · 通用版', 13, color=RGBColor(0xC9, 0xB9, 0xA6))
text(s, Inches(0.9), Inches(1.82), Inches(11), Inches(1.0), 'Aegis-Immune', 54, bold=True, color=BONE)
text(s, Inches(0.92), Inches(3.05), Inches(11), Inches(0.6), '双沙箱免疫安全中枢', 30, color=COPPER)
text(s, Inches(0.92), Inches(3.72), Inches(11), Inches(0.5),
     '把人体免疫系统，装进你的电脑', 18, color=RGBColor(0xC9, 0xB9, 0xA6))
text(s, Inches(0.92), Inches(5.05), Inches(11.4), Inches(0.9),
     ['开源许可：Apache-2.0　｜　可自托管 · 可审计 · 可回滚',
      '汇报人：张博睿　｜　2026 年 10 月'], 15, color=RGBColor(0xB5, 0xA6, 0x93), line_spacing=1.5)
notes(s, '开场：大家好，我是张博睿。今天我汇报的是一套个人与小团队真正用得起的免疫型安全中台——Aegis-Immune。')

# ---------------- S2 一句话 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '一句话讲清它是什么', '零授权费 · 可审计 · 可回滚的个人级安全中枢')
text(s, Inches(0.84), Inches(1.72), Inches(11.6), Inches(1.8),
     ['让一台普通电脑与一台普通云主机，具备「分层防御、特异识别、自愈与记忆」的免疫能力。',
      '不需要硬件盒子，不需要年度授权，一条命令部署，随时可回滚。'], 26, color=INK, line_spacing=1.5)
facts = [('9', '个脚本文件'), ('8', '项计划任务'), ('1', '个 Windows 服务'), ('86', '条免疫耐受'), ('0', '元授权费')]
x = Inches(0.84)
for num, label in facts:
    card(s, x, Inches(4.35), Inches(2.2), Inches(1.55))
    text(s, x + Inches(0.22), Inches(4.55), Inches(1.9), Inches(0.7), num, 40, bold=True, color=COPPER)
    text(s, x + Inches(0.22), Inches(5.32), Inches(1.9), Inches(0.4), label, 14, color=MUTED)
    x += Inches(2.42)
text(s, Inches(0.84), Inches(6.25), Inches(11.6), Inches(0.5),
     '以上数字均来自本机真实运行状态（截图见「落地验证」页）', 12, color=MUTED)
notes(s, '重点是：这不是一个概念，是我自己每天在用的系统。数字都能现场打开控制台核对。')

# ---------------- S3 痛点 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '为什么现有安全产品覆盖不到这类用户', '产业空白：个人开发者与小团队，长期处在"裸奔"和"装个免费杀软"之间')
pains = [
    ('功能过重', '完整 EDR 动辄数百 MB，常驻多个驱动与服务，个人电脑难以承受'),
    ('误杀无解', '白名单不透明，用户回答不了"为什么这个进程被杀"'),
    ('不可回滚', '一次误判可能直接毁掉开发环境或用户数据'),
    ('广告捆绑', '部分"安全软件"本身就是最大的骚扰源'),
]
x = Inches(0.84)
for t, d in pains:
    card(s, x, Inches(1.95), Inches(2.85), Inches(2.0))
    text(s, x + Inches(0.24), Inches(2.15), Inches(2.35), Inches(0.4), t, 19, bold=True, color=COPPER)
    text(s, x + Inches(0.24), Inches(2.62), Inches(2.38), Inches(1.2), d, 13, color=RGBColor(0x3A, 0x46, 0x52), line_spacing=1.45)
    x += Inches(3.05)
card(s, Inches(0.84), Inches(4.35), Inches(11.6), Inches(1.5), fill=RGBColor(0xFB, 0xEF, 0xE6), border=RGBColor(0xEB, 0xCB, 0xAE))
text(s, Inches(1.12), Inches(4.62), Inches(11.0), Inches(1.0),
     [('结论：', {'bold': True, 'size': 17, 'color': COPPER}),
      ('不是"没有安全需求"，而是"现有产品对个人与小微团队成本结构不成立"——要么太重、要么太贵、要么不可控。', {'size': 16})],
     color=INK, line_spacing=1.5)
notes(s, '产业价值就在这个空白里：不是和巨头抢企业市场，而是服务被忽略的长尾用户。')

# ---------------- S4 方案 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '方案：双沙箱免疫安全中枢', '物理隔离、各司其职、单点失败不扩散')
card(s, Inches(0.84), Inches(1.95), Inches(5.3), Inches(3.1), fill=RGBColor(0xF8, 0xF2, 0xEA), border=COPPER)
text(s, Inches(1.1), Inches(2.18), Inches(4.8), Inches(0.45), 'computer 沙箱（本地 PC）', 19, bold=True, color=RGBColor(0x8A, 0x4B, 0x22))
text(s, Inches(1.1), Inches(2.72), Inches(4.8), Inches(2.2),
     'Guardian 实时拦截\nPopupBlocker 边界过滤\nMonitor 健康监控\nCleaner 安全清理\nWatchdogSvc 服务级自愈\n免疫耐受统一白名单',
     14, color=RGBColor(0x3A, 0x46, 0x52), line_spacing=1.65)
card(s, Inches(7.2), Inches(1.95), Inches(5.3), Inches(3.1), fill=RGBColor(0xE4, 0xF1, 0xEE), border=TEAL)
text(s, Inches(7.46), Inches(2.18), Inches(4.8), Inches(0.45), 'server 沙箱（阿里云 ECS）', 19, bold=True, color=RGBColor(0x1F, 0x5A, 0x54))
text(s, Inches(7.46), Inches(2.72), Inches(4.8), Inches(2.2),
     'OpenCanary 蜜罐诱捕\n攻击日报与溯源\n服务器脚本审计\n威胁情报沉淀',
     14, color=RGBColor(0x3A, 0x46, 0x52), line_spacing=1.65)
arrow = s.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(6.34), Inches(3.35), Inches(0.72), Inches(0.34))
arrow.fill.solid(); arrow.fill.fore_color.rgb = COPPER; arrow.line.fill.background(); arrow.shadow.inherit = False
text(s, Inches(6.05), Inches(3.75), Inches(1.3), Inches(0.4), 'WireGuard\n单向日志', 10, color=MUTED, align=PP_ALIGN.CENTER, line_spacing=1.2)
text(s, Inches(0.84), Inches(5.35), Inches(11.6), Inches(1.2),
     [('设计取舍：', {'bold': True, 'size': 15, 'color': COPPER}),
      ('本地机器被攻破，云端照常收集证据；云端被攻破，本地防御不受影响。两套系统不共享凭证、不共享进程。', {'size': 14})],
     color=INK, line_spacing=1.5)
notes(s, '这里不要讲代码，讲结构：两边互不依赖。听众记住"物理隔离"四个字就够了。')

# ---------------- S5 创新性 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '创新性：五处别人没这么做的设计', '每一条都对应一个真实痛点，而不是功能堆砌')
rows = [
    ('① 免疫耐受作为一等公民', '白名单收敛为唯一 JSON 清单 + 生命周期工具，加白一条命令、可预览、可回滚', '解决误杀'),
    ('② Git 即免疫记忆', '以 Git HEAD 为"已知良好态"，白名单被篡改即告警并从版本库自动还原', '解决"改坏回不去"'),
    ('③ 游击战响应', '挂起而非硬杀、断网、认知欺骗诱饵、独占锁隔离、内存取证——不打阵地战', '应对勒索与 APT'),
    ('④ 服务级自愈', 'Watchdog 以 Windows 服务运行，且反向守护 Guardian，杀一个另一个顶上', '解决"软件被关"'),
    ('⑤ 双沙箱物理隔离', '本地与云端互不依赖，仅单向回传日志，单点失败不扩散', '降低系统性风险'),
]
y = Inches(1.9)
for i, (t, d, v) in enumerate(rows):
    card(s, Inches(0.84), y, Inches(11.6), Inches(0.88))
    text(s, Inches(1.08), y + Inches(0.16), Inches(3.5), Inches(0.4), t, 16, bold=True, color=COPPER)
    text(s, Inches(4.55), y + Inches(0.16), Inches(6.2), Inches(0.6), d, 12.5, color=RGBColor(0x3A, 0x46, 0x52), line_spacing=1.3)
    text(s, Inches(10.95), y + Inches(0.24), Inches(1.35), Inches(0.4), v, 12, bold=True, color=TEAL, align=PP_ALIGN.RIGHT)
    y += Inches(1.0)
notes(s, '这一页是展示重点：五条创新，每条后面都跟一个"解决了什么"。听众问创新点就背这五句。')

# ---------------- S6 免疫网络图 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '架构灵感：照抄生物免疫的三层调节', '不是比喻修辞，而是真实的结构同构')
pic(s, 'immune-network.png', Inches(2.17), Inches(1.40), w=Inches(9.0))
text(s, Inches(0.84), Inches(6.58), Inches(11.6), Inches(0.45),
     '神经系统 = WatchdogSvc ｜ 内分泌系统 = 免疫耐受 JSON + Git ｜ 免疫系统 = Guardian / 诱饵 / FIM ｜ 信息分子 = PowerShell API 与事件日志',
     12, color=MUTED, align=PP_ALIGN.CENTER)
notes(s, '这一页是视觉锤。可以引用："我退回了高中生物课本——生物系统经过亿万年选择，是最高效、最稳定的防御机制。"')

# ---------------- S7 落地验证 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '落地验证：已经在真实环境跑了', 'Windows 11 本机 + 阿里云 ECS，均为真实部署而非演示环境')
card(s, Inches(0.84), Inches(1.9), Inches(5.0), Inches(4.45), fill=WHITE)
pic(s, 'console-crop.png', Inches(1.02), Inches(2.10), w=Inches(4.64))
text(s, Inches(0.84), Inches(6.45), Inches(5.0), Inches(0.4), '控制与调度中心（本机实时界面）', 11, color=MUTED, align=PP_ALIGN.CENTER)
facts = [
    ('真实注册', '8 项计划任务与 WatchdogSvc 服务均已实际注册并通过实测'),
    ('真实自愈', '事件流可见"Monitor 进程未运行，已重新拉起"等自愈记录'),
    ('真实白名单', '86 条免疫耐受条目（进程名 45 / 路径 15 / 前缀 4 / 命令行 22）'),
    ('可审计', '全部脚本 Git 化，每次白名单变更自动提交、可追溯'),
]
y = Inches(1.9)
for t, d in facts:
    card(s, Inches(6.15), y, Inches(6.3), Inches(1.0))
    text(s, Inches(6.4), y + Inches(0.12), Inches(5.8), Inches(0.35), t, 14, bold=True, color=COPPER)
    text(s, Inches(6.4), y + Inches(0.48), Inches(5.85), Inches(0.5), d, 11.5, color=RGBColor(0x3A, 0x46, 0x52))
    y += Inches(1.12)
notes(s, '展示最看重"产业价值落地"。这一页就是证据链：真任务、真服务、真事件、真提交。')

# ---------------- S8 生产就绪度自评 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '生产就绪度自评：TRL 4–5（技术验证阶段）', '不是产品，是一个边界清晰、路径可验收的原型')
card(s, Inches(0.84), Inches(1.72), Inches(5.75), Inches(3.55), fill=RGBColor(0xFB, 0xEF, 0xE6), border=RGBColor(0xEB, 0xCB, 0xAE))
text(s, Inches(1.08), Inches(1.92), Inches(5.3), Inches(0.4), '三条结构性上限（不可通过优化消除）', 14, bold=True, color=COPPER)
limits = [
    ('无内核态代码', '无 minifilter / 内核回调 / ELAM → 只能事后处置，无法事前阻断'),
    ('轮询采集（秒级）', '恶意进程在窗口内完成加载与加密；无法感知 Rootkit、BYOVD'),
    ('无云端管控与遥测', '单机黑名单，无群体智能；无租户与集中管理能力'),
]
y = Inches(2.42)
for t, d in limits:
    shp = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(1.08), y + Inches(0.08), Inches(0.05), Inches(0.55))
    shp.fill.solid(); shp.fill.fore_color.rgb = COPPER; shp.line.fill.background(); shp.shadow.inherit = False
    text(s, Inches(1.26), y, Inches(5.1), Inches(0.3), t, 13, bold=True, color=RGBColor(0x8A, 0x4B, 0x22))
    text(s, Inches(1.26), y + Inches(0.3), Inches(5.1), Inches(0.5), d, 11, color=RGBColor(0x3A, 0x46, 0x52))
    y += Inches(0.92)

card(s, Inches(6.95), Inches(1.72), Inches(5.55), Inches(3.55))
text(s, Inches(7.18), Inches(1.92), Inches(5.1), Inches(0.4), '四阶段演进路线（每阶段可验收）', 14, bold=True, color=COPPER)
stages = [
    ('① 当前', '用户态轻量 PoC', '已达成 · 真机 7×24 运行'),
    ('② 3–6 月', 'Sysmon + YARA 内存扫描', 'ATT&CK ≥ 15 项 / 误报 < 5%'),
    ('③ 6–12 月', 'C++ minifilter 驱动 + PPL', '事前阻断 / 72h 无蓝屏 / CPU < 2%'),
    ('④ 12–24 月', 'C2 + Kafka/ELK + 多租户', '≥ 1000 终端 / 延迟 < 30s'),
]
y = Inches(2.42)
for st, name, dod in stages:
    text(s, Inches(7.18), y, Inches(1.15), Inches(0.3), st, 12, bold=True, color=TEAL)
    text(s, Inches(8.35), y, Inches(3.9), Inches(0.3), name, 12, bold=True, color=INK)
    text(s, Inches(8.35), y + Inches(0.28), Inches(3.95), Inches(0.35), dod, 10.5, color=MUTED)
    y += Inches(0.75)

card(s, Inches(0.84), Inches(5.5), Inches(11.66), Inches(1.35), fill=INK, border=INK)
text(s, Inches(1.1), Inches(5.68), Inches(11.1), Inches(1.05),
     [('"它不是企业级 EDR——没有内核驱动、没有云端管控、没有遥测管道。', {'size': 14, 'color': BONE}),
      ('这三项是它走向生产环境的必经之路，我已经给出分阶段验收标准。"', {'size': 14, 'color': BONE}),
      ('详见《生产环境可用性评估报告 PRR》（13 项能力差距）· 12 项自测 + 23 项 Pester 测试全部通过', {'size': 11, 'color': RGBColor(0xC1, 0x7A, 0x45)})],
     line_spacing=1.35)
notes(s, '这一页是防守页：听众还没来得及质疑，我先量化承认边界。重点讲"我知道差什么、差多少、怎么补"，而不是解释为什么现在不完整。TRL 4–5 是诚实的自我评级。')

# ---------------- S9 红队推演 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '红队推演：我可以被打穿的地方', '以定向 APT 视角攻击自己——知道自己会在哪里漏，才是安全能力')
pic(s, 'redteam-paths.png', Inches(1.97), Inches(1.40), w=Inches(9.4))
notes(s, '这一页是"杀手页"：听众问"你的系统有什么漏洞"时直接翻到这里。要点：脚本小子会绕道，定向 APT 会攻击检测链的上游；我推演了 5 条路径，4 条已加固，4 项没做的我明确写进路线图，不假装不存在。')

# ---------------- S10 工程化：测试抓 Bug ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '工程化：测试抓出一个「永远匹配不上」的规则', '有人问“单元测试呢” —— 补 33 个用例，红了 1 条，牵出 1 个真实盲区')

card(s, Inches(0.9), Inches(1.78), Inches(6.0), Inches(1.72), fill=CARD, border=COPPER)
text(s, Inches(1.15), Inches(1.92), Inches(5.5), Inches(0.4), '① Bug 本身', 18, bold=True, color=COPPER)
text(s, Inches(1.15), Inches(2.3), Inches(5.5), Inches(1.1),
     'R16 的 IFEO 劫持正则多了一个转义括号：\\(Image File Execution Options\\)\n'
     '应为  \\Image File Execution Options\\\n'
     '→ IFEO\\<程序>\\Debugger 劫持检测，一直是瞎的', 12, color=INK, line_spacing=1.4)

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
for n, l in [('143', '测试全绿\n53 → 143'), ('3', '生产代码\n改动行数'), ('1', '真实规则 Bug\n被抓出'), ('2%', '主动放弃的\n覆盖率')]:
    card(s, Inches(x), Inches(3.62), Inches(1.22), Inches(1.62), fill=INK, border=INK)
    text(s, Inches(x), Inches(3.8), Inches(1.22), Inches(0.5), n, 28, bold=True, color=COPPER, align=PP_ALIGN.CENTER)
    text(s, Inches(x + 0.04), Inches(4.38), Inches(1.14), Inches(0.8), l, 10, color=BONE, align=PP_ALIGN.CENTER, line_spacing=1.15)
    x += 1.37

text(s, Inches(0.9), Inches(5.5), Inches(11.6), Inches(0.5),
     '测试的价值不在于数字，而在于它会红 —— 红的那一条，往往是你最不愿承认的盲区。', 13, color=MUTED)
text(s, Inches(0.9), Inches(5.95), Inches(11.6), Inches(0.4), '同一个同学，三次追问，三次返工：单元测试 → 白皮书资格 → 「最多算愿景」。技术缺陷可自测，名不副实只能被点破。', 11, color=COPPER)
notes(s, '这一页讲“翻车现场”。听众最愿意听的不是“我的系统多完美”，而是“我踩了什么坑、怎么用工程手段填上”。① 单测抓出 R16 IFEO 正则永不匹配（真实检测盲区，覆盖 T1547.001 的 IFEO 劫持）；② 补测用“源码提取法”：从源码文本截取函数定义、在测试作用域跑，生产代码零改动，因此行为等价是构造性保证；③ 主动放弃 Wallpaper-Guard 的覆盖率——它每 2 分钟运行、依赖系统状态，为 +2% 去动已交卷的常驻脚本不值得。')

# ---------------- S11 实测：我自己打了自己一拳 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '实测：我自己执行了一次 IFEO 劫持', '时间是 2026-11-01 12:06——不是演示数据，是日志原文')

pic(s, 'console-r16-alert.png', Inches(0.95), Inches(1.62), w=Inches(7.55))

card(s, Inches(8.72), Inches(1.62), Inches(3.72), Inches(1.32), fill=CARD, border=COPPER)
text(s, Inches(8.92), Inches(1.74), Inches(3.35), Inches(0.35), '① 攻击动作', 15, bold=True, color=COPPER)
text(s, Inches(8.92), Inches(2.06), Inches(3.35), Inches(0.8),
     'reg add ...\\Image File Execution Options\\sethc.exe /v Debugger /d cmd.exe', 10, color=INK, line_spacing=1.25)

card(s, Inches(8.72), Inches(3.06), Inches(3.72), Inches(1.32), fill=CARD, border=LINE)
text(s, Inches(8.92), Inches(3.18), Inches(3.35), Inches(0.35), '② Defender 先报', 15, bold=True, color=INK)
text(s, Inches(8.92), Inches(3.5), Inches(3.35), Inches(0.8),
     'Windows 安全中心弹出「发现威胁」——第一层防御生效', 10, color=MUTED, line_spacing=1.25)

card(s, Inches(8.72), Inches(4.5), Inches(3.72), Inches(1.56), fill=RGBColor(0xE9, 0xF3, 0xF0), border=TEAL)
text(s, Inches(8.92), Inches(4.62), Inches(3.35), Inches(0.35), '③ Aegis 独立捕获', 15, bold=True, color=TEAL)
text(s, Inches(8.92), Inches(4.94), Inches(3.35), Inches(0.95),
     'Sysmon EventID 13 采集到写入 → R16 命中 → HIGH 告警落日志（左图 12:06:04 / 12:06:17 两条）', 10, color=INK, line_spacing=1.25)

text(s, Inches(0.95), Inches(6.28), Inches(11.5), Inches(0.7),
     '顺手还抓出一个真 bug：Sysmon 只采 Run 键、没采 IFEO → R16 的 IFEO 分支等于死代码。已补采集并实测通过。', 12, color=MUTED)
notes(s, '这一页是“自己打自己”的实测证据：读者最认这种东西——不是 PPT 画的架构图，而是“我真的执行了一次 IFEO 劫持，我的系统把它记下来了”。注意三点：① Defender 先报（说明是真实攻击手法）；② Aegis 独立捕获（不依赖 Defender）；③ 顺手发现 Sysmon 漏采 IFEO，补上后才真正生效——这就是“检测链要闭环”的意义。左侧上四条 R2 是修复白名单加载前的自我噪声，正好说明降噪的价值。')

# ---------------- S10 产业价值 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '产业价值：谁会用、为什么用', '零授权费 + 复用现有硬件 + 一条命令部署')
users = [
    ('个人开发者 / 独立创客', '代码、密钥、财务资料都在一台机器上，买不起也不敢装重型 EDR'),
    ('1–20 人小微团队', '没有专职安全岗，需要一个"装上就管用、出事能回滚"的底座'),
    ('教育与科研场景', '机房与实验室终端多、预算有限，且需要可审计、可教学的开源方案'),
]
x = Inches(0.84)
for t, d in users:
    card(s, x, Inches(1.92), Inches(3.75), Inches(2.3))
    text(s, x + Inches(0.26), Inches(2.12), Inches(3.2), Inches(0.8), t, 16, bold=True, color=COPPER, line_spacing=1.3)
    text(s, x + Inches(0.26), Inches(2.95), Inches(3.25), Inches(1.1), d, 12.5, color=RGBColor(0x3A, 0x46, 0x52), line_spacing=1.45)
    x += Inches(3.95)
card(s, Inches(0.84), Inches(4.45), Inches(11.6), Inches(1.85), fill=RGBColor(0xF8, 0xF2, 0xEA), border=COPPER)
text(s, Inches(1.12), Inches(4.65), Inches(11.0), Inches(1.5),
     [('成本结构对比', {'bold': True, 'size': 15, 'color': COPPER}),
      ('商业 EDR：按端点年费 + 专用管理端，个人与小微通常直接放弃　　→　　Aegis-Immune：0 元授权，复用现有 PC 与一台最低配云主机（约 60 元/月）', {'size': 13.5}),
      ('交付方式：一条 Deploy-All 命令完成部署；出错可整体回滚；不锁定任何商业服务。', {'size': 13.5})],
     color=INK, line_spacing=1.55)
notes(s, '听众看产业价值：讲清楚"买不起"和"装不上"这两个门槛怎么被拆掉。')

# ---------------- S9 开源治理 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '开源治理：可持续，而不是一次性交付', 'Apache-2.0 · 语义化版本 · 完整治理文件 · 文档齐全')
items = [
    ('许可证', 'Apache-2.0，含 LICENSE / NOTICE，商业使用与二次开发均无障碍'),
    ('治理', 'CONTRIBUTING / GOVERNANCE / SECURITY / CODE_OF_CONDUCT + Issue 与 PR 模板'),
    ('版本', '语义化版本，当前 v1.4.4；CHANGELOG 逐版本记录变更'),
    ('文档', '使用指南 + 设计蓝图 + 项目介绍 PDF + 演示视频 + 控制台手册'),
    ('工程', '纯 PowerShell + 标准库 Python，零第三方运行时依赖，可离线部署与审计'),
]
y = Inches(1.9)
for t, d in items:
    card(s, Inches(0.84), y, Inches(11.6), Inches(0.86))
    text(s, Inches(1.1), y + Inches(0.22), Inches(1.5), Inches(0.4), t, 15, bold=True, color=COPPER)
    text(s, Inches(2.7), y + Inches(0.22), Inches(9.5), Inches(0.45), d, 12.5, color=RGBColor(0x3A, 0x46, 0x52))
    y += Inches(0.98)
notes(s, '开源治理是展示项：主动讲清楚许可、治理结构、版本与文档，而不是等听众问。')
text(s, Inches(0.95), Inches(6.75), Inches(11.4), Inches(0.35), '源与成品分离：视频场景 HTML / 旁白稿 / 构建手册与项目介绍源全部入库，成品不入库——判断标准「删了能不能再生」', 10, color=MUTED)

# ---------------- S10 演进 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '演进路线：从"我自己用"到"大家一起用"', '三步走，每步都可验证')
stages = [
    ('已发布 v1.4.3', ['19 条规则 / 23 项 ATT&CK 技术', 'Web 控制台与事件驱动检测', '红队推演 + 23 项 Pester 测试']),
    ('3–6 个月', ['策略库与体检报告标准化', '一键体检 + 月度健康周报', '控制台增加多机纳管原型']),
    ('6–12 个月', ['跨平台适配（Linux 服务器侧）', '团队版：多终端统一策略下发', '威胁情报在社区内共享']),
]
x = Inches(0.84)
for t, lst in stages:
    card(s, x, Inches(1.95), Inches(3.75), Inches(3.6))
    text(s, x + Inches(0.26), Inches(2.15), Inches(3.2), Inches(0.45), t, 16, bold=True, color=COPPER)
    text(s, x + Inches(0.26), Inches(2.72), Inches(3.25), Inches(2.6),
         [('· ' + i) for i in lst], 12.5, color=RGBColor(0x3A, 0x46, 0x52), line_spacing=1.9)
    x += Inches(3.95)
text(s, Inches(0.84), Inches(5.85), Inches(11.6), Inches(0.6),
     '原则：每一项路线都以"能被别人复现"为前提，不做无法验证的承诺。', 13, color=MUTED)
notes(s, '长期发展也是展示项：给可验证的路线，不要画大饼。')

# ---------------- S11 演示 ----------------
s = prs.slides.add_slide(BLANK); bg(s, INK)
text(s, Inches(0.92), Inches(1.15), Inches(11.4), Inches(0.7), '演示与材料', 34, bold=True, color=BONE)
demo = [
    ('代码仓库', 'gitee.com/zhangborui_2026/immune-security-hub'),
    ('演示视频', '7 分 06 秒：部署 → 自愈 → 检测 → 降噪 → 红队推演 → 可验证性 → 工程化翻车 → 实弹实测 → 自我校准 → 实名鸣谢（含源与成品分离）'),
    ('控制台', '本地 127.0.0.1:8808（双击 web\\启动控制台.bat，可离线演示）'),
    ('发行版', 'v1.4.6，含使用指南 / 项目介绍 / 蓝图 / 演示视频与完整源码包'),
]
y = Inches(2.35)
for t, d in demo:
    text(s, Inches(0.95), y, Inches(2.0), Inches(0.4), t, 15, bold=True, color=COPPER)
    text(s, Inches(3.0), y, Inches(9.3), Inches(0.5), d, 15, color=BONE)
    y += Inches(1.05)
text(s, Inches(0.95), Inches(6.45), Inches(11.4), Inches(0.5),
     '如果现场网络受限，全部功能均可在本机离线演示。', 13, color=RGBColor(0xB5, 0xA6, 0x93))
notes(s, '这一页留一句关键：可离线演示。现场断网也不影响。')

# ---------------- S12 自我校准：领先在哪 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '自我校准：我领先在哪，不领先在哪', '有朋友说"你做的的是领先的"——拆开看，只在交叉点上成立')

card(s, Inches(0.9), Inches(1.72), Inches(3.85), Inches(3.05), fill=RGBColor(0xE9, 0xF3, 0xF0), border=TEAL)
text(s, Inches(1.1), Inches(1.84), Inches(3.5), Inches(0.35), '✓ 真正领先的', 16, bold=True, color=TEAL)
text(s, Inches(1.1), Inches(2.2), Inches(3.5), Inches(2.4),
     '· 免疫耐受一等公民：统一清单 + 生命周期工具\n· Git 即免疫记忆：可追溯、可回滚\n· 实弹取证而非架构图：IFEO → EventID 13 → R16 → 回滚验证\n· 可核验台账：143 测试 / CI 6-6 / SBOM 130+ / AI-CAP 哈希链', 11, color=INK, line_spacing=1.5)

card(s, Inches(4.92), Inches(1.72), Inches(3.85), Inches(3.05), fill=RGBColor(0xFB, 0xEF, 0xE6), border=COPPER)
text(s, Inches(5.12), Inches(1.84), Inches(3.5), Inches(0.35), '✗ 明确不领先的', 16, bold=True, color=COPPER)
text(s, Inches(5.12), Inches(2.2), Inches(3.5), Inches(2.4),
     '· 内核深度：无 EDR 驱动，minifilter 仅到骨架（未编译）\n· 学术规范：无预印本 / 无第三方时间戳 / 无大样本\n· 生产就绪：TRL 4–5，三条结构性上限\n· 生态：无模板市场、无云端管控', 11, color=INK, line_spacing=1.5)

card(s, Inches(8.94), Inches(1.72), Inches(3.5), Inches(3.05), fill=CARD, border=LINE)
text(s, Inches(9.14), Inches(1.84), Inches(3.1), Inches(0.35), '◆ "意识"证据', 16, bold=True, color=INK)
text(s, Inches(9.14), Inches(2.2), Inches(3.1), Inches(2.4),
     '· 红队推演 5 条攻击路径\n· PRR 三条结构性上限\n· 143 测试抓出"永不匹配"真 Bug\n· 三次追问三次返工：单测 → 白皮书 → 愿景', 11, color=INK, line_spacing=1.5)

text(s, Inches(0.9), Inches(5.0), Inches(11.5), Inches(0.5),
     '结论：赢不了"最强"，但很难输给一个"知道自己弱在哪"的人。', 14, bold=True, color=COPPER)
notes(s, '这一页回答"你凭什么说领先"。策略是主动拆解：先讲真领先的四条（都在"个人可部署 + 可核验"这个交叉点），再讲四类不领先（内核/学术/生产/生态），最后给"意识证据"。听众听完会觉得这个人没有自我膨胀——而"知道自己弱在哪"本身就是稀缺能力。')

# ---------------- S12 结语 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
text(s, Inches(0.92), Inches(1.5), Inches(11.4), Inches(2.4),
     [('"生物系统经过亿万年的自然选择，', {'size': 30, 'color': INK}),
      ('是最高效、最稳定的防御机制。"', {'size': 30, 'color': INK}),
      ('Aegis-Immune 把这套机制，做成了可审计、可回滚的工程。', {'size': 22, 'color': COPPER})],
     bold=False, line_spacing=1.6)
line = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.95), Inches(4.75), Inches(2.4), Inches(0.06))
line.fill.solid(); line.fill.fore_color.rgb = COPPER; line.line.fill.background(); line.shadow.inherit = False
text(s, Inches(0.95), Inches(5.05), Inches(11.4), Inches(1.4),
     ['分层 · 特异 · 自愈 · 有记忆', '感谢阅读，欢迎提问。'], 18, color=MUTED, line_spacing=1.7)
text(s, Inches(1.6), Inches(6.55), Inches(10.2), Inches(0.4), '致谢「雪豹（陈卓）」三件事：一句「单元测试呢」（当时 62 项、现 143 项测试，并抓出 IFEO 盲区）· 两次追问「设计蓝图」（命名越界 + "最多算愿景"→ 已正名设计蓝图）· 点 Star。亦感谢「蒋平」（1993·吉大机械）——TrueFellow/IAAP 作者：他管方向，本项目管动作。', 9, color=COPPER)
notes(s, '结尾回到免疫学比喻，一句话收束，然后留时间答问。')

# ---------------- 切换动画（OOXML p:transition，PowerPoint / WPS 均支持） ----------------
from lxml import etree
from pptx.oxml.ns import qn

P_NS = 'http://schemas.openxmlformats.org/presentationml/2006/main'


def add_transition(slide, kind='fade', speed='med', direction=None):
    sld = slide._element
    for old in sld.findall(qn('p:transition')):
        sld.remove(old)
    tr = etree.SubElement(sld, qn('p:transition'))
    tr.set('spd', speed)
    if kind == 'fade':
        etree.SubElement(tr, qn('p:fade'))
    elif kind == 'push':
        el = etree.SubElement(tr, qn('p:push'))
        if direction:
            el.set('dir', direction)
    elif kind == 'wipe':
        el = etree.SubElement(tr, qn('p:wipe'))
        if direction:
            el.set('dir', direction)


for idx, sl in enumerate(prs.slides, 1):
    if idx == 1:
        add_transition(sl, 'fade', 'slow')
    elif idx in (4, 6, 9):
        add_transition(sl, 'push', 'med', 'u')
    elif idx == 12:
        add_transition(sl, 'fade', 'slow')
    else:
        add_transition(sl, 'fade', 'med')

prs.save(OUT)

# 校验
chk = Presentation(OUT)
print('slides:', len(chk.slides))
print('size:', chk.slide_width.inches, 'x', chk.slide_height.inches)
for i, sl in enumerate(chk.slides, 1):
    txt = ' | '.join(sh.text_frame.text.replace('\n', ' / ')[:28]
                     for sh in sl.shapes if sh.has_text_frame and sh.text_frame.text.strip())[:110]
    has_notes = bool(sl.notes_slide.notes_text_frame.text.strip())
    print('%2d) notes=%s  %s' % (i, 'Y' if has_notes else 'N', txt))
print('saved:', OUT, os.path.getsize(OUT), 'B')
