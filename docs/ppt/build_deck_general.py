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
text(s, Inches(0.92), Inches(1.28), Inches(9), Inches(0.35),
     '开源 · Apache-2.0 · v1.4.6 · 2026-11-08', 13, color=RGBColor(0xC9, 0xB9, 0xA6))
text(s, Inches(0.9), Inches(1.82), Inches(11), Inches(1.0), 'Aegis-Immune', 54, bold=True, color=BONE)
text(s, Inches(0.92), Inches(3.05), Inches(11), Inches(0.6), '双沙箱免疫安全中枢', 30, color=COPPER)
text(s, Inches(0.92), Inches(3.72), Inches(11), Inches(0.5),
     '看得见 · 拦得住 · 能恢复 · 不动你的东西', 20, color=RGBColor(0xC9, 0xB9, 0xA6))
text(s, Inches(0.92), Inches(5.05), Inches(11), Inches(1.2),
     ['619 项测试全绿 · CI 6/6 · Linux 24 小时压测实测（2,862,111 事件 / lost=0）',
      'gitee.com/zhangborui_2026/immune-security-hub'],
     13, color=RGBColor(0x9A, 0x8B, 0x78), line_spacing=1.5)
notes(s, '开场：一句话——给电脑装一套免疫系统：分层、特异、自愈、有记忆、可审计。')

# ---------------- S2 一句话 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '一句话讲清它是什么', '个人与小团队可自托管、可审计、可回滚的终端安全体系')
card(s, Inches(0.7), Inches(1.75), Inches(3.85), Inches(2.25))
text(s, Inches(1.0), Inches(1.98), Inches(3.3), Inches(1.9),
     [('它是什么', {'size': 16, 'bold': True, 'color': COPPER}),
      ('把人体免疫系统的分层防御、特异性识别、自愈与记忆，工程化为一组可审计、可回滚的组件。', {'size': 13})],
     line_spacing=1.5)
card(s, Inches(4.75), Inches(1.75), Inches(3.85), Inches(2.25))
text(s, Inches(5.05), Inches(1.98), Inches(3.3), Inches(1.9),
     [('它保护什么', {'size': 16, 'bold': True, 'color': COPPER}),
      ('你的电脑与文件：默认只告警、动作先干跑，查杀必须人工确认。', {'size': 13})],
     line_spacing=1.5)
card(s, Inches(8.8), Inches(1.75), Inches(3.85), Inches(2.25))
text(s, Inches(9.1), Inches(1.98), Inches(3.3), Inches(1.9),
     [('你要做什么', {'size': 16, 'bold': True, 'color': COPPER}),
      ('装一次 → 把开发目录加白 → 每周花 3 分钟看一眼告警。', {'size': 13})],
     line_spacing=1.5)
text(s, Inches(0.72), Inches(4.5), Inches(11.9), Inches(1.9),
     [('设计哲学', {'size': 16, 'bold': True, 'color': INK}),
      ('不追求"绝对防御"，追求"可检测、可自愈、可回滚、可审计"；宁可漏报，不可误杀。', {'size': 14})],
     line_spacing=1.6)
notes(s, '强调边界：不是杀毒引擎、不承诺对抗 root 级对手、默认不自动处置。')

# ---------------- S3 痛点 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '它解决什么问题：三个真实痛点', '个人开发者与小团队，长期在"裸奔"和"装个免费杀软"之间')
rows = [
    ('太吵：误报淹没真信号', '开发目录天天"可疑"，告警等于噪音', '免疫耐受白名单 + 上下文降噪：实测 2,000 事件 → 0 告警（压制 1,505 条）'),
    ('黑盒：看不见、不可审计', '商业 EDR 报告不透明，个人买不起', '本地控制台 + 结构化日志 + 测试/CI/SBOM/回执链，全部可复现'),
    ('不可逆：删了回不来', '一键清理/查杀常常"宁可错杀"', '默认只告警；文件隔离保留 SHA256；白名单走 Git；卸载先预览'),
]
y = 1.75
for a, b, c in rows:
    card(s, Inches(0.7), Inches(y), Inches(11.95), Inches(1.55))
    text(s, Inches(0.95), Inches(y + 0.12), Inches(3.1), Inches(1.3), a, 15, bold=True, color=COPPER)
    text(s, Inches(4.1), Inches(y + 0.12), Inches(3.4), Inches(1.3), b, 12, color=MUTED)
    text(s, Inches(7.55), Inches(y + 0.12), Inches(4.85), Inches(1.3), c, 12, color=INK)
    y += 1.72
notes(s, '三个痛点对应三个能力：白名单/降噪、可审计、可回滚。')

# ---------------- S4 设计灵感 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '设计灵感：照抄生物免疫的调节结构', '不是修辞比喻，而是结构同构')
pic(s, 'immune-network.png', Inches(0.7), Inches(1.72), w=Inches(7.5))
text(s, Inches(8.45), Inches(1.85), Inches(4.2), Inches(3.6),
     [('神经—内分泌—免疫', {'size': 16, 'bold': True, 'color': COPPER}),
      ('神经系统 = 毫秒级感知与心跳巡检（事件采集 / WatchdogSvc）', {'size': 12}),
      ('免疫系统 = 特异性识别与一线清除（规则引擎 / 动作层）', {'size': 12}),
      ('内分泌系统 = 长效策略与全局下发（白名单标准 / Git 记忆）', {'size': 12}),
      ('三者相互约束，形成"可自我调节、可自我恢复"的稳态。', {'size': 12, 'bold': True})],
     line_spacing=1.6)
notes(s, '映射关系要讲清：不是比喻，是结构同构。')

# ---------------- S5 架构 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '架构：1 个内核 + N 个适配器', '统一事件与告警格式，检测逻辑与平台差异解耦')
boxes = [
    ('控制面', 'Web 控制台 127.0.0.1:8808\nCLI core/cli.py（仅标准库）'),
    ('内核 core/', 'models / policy / rules\nreceipts（AI-CAP 哈希链）/ store'),
    ('适配器 adapters/', 'Windows Sysmon · Linux auditd\nmacOS OpenBSM · Android ADB · FreeBSD audit(4)'),
    ('动作层', '全部干跑：返回命令清单，不执行\n真实处置需人工确认'),
]
x = 0.7
for h, b in boxes:
    card(s, Inches(x), Inches(1.8), Inches(2.85), Inches(2.35))
    text(s, Inches(x + 0.2), Inches(2.0), Inches(2.45), Inches(0.4), h, 15, bold=True, color=COPPER)
    text(s, Inches(x + 0.2), Inches(2.45), Inches(2.45), Inches(1.5), b, 11)
    x += 3.02
text(s, Inches(0.72), Inches(4.45), Inches(11.9), Inches(1.8),
     [('标准', {'size': 14, 'bold': True, 'color': INK}),
      ('aegis-event/v1、aegis-alert/v1 JSON Schema；Windows 与 Linux 各用一套采集，但规则命中与回执链完全一致。', {'size': 13}),
      ('Windows 侧双跑对比：3,000 条真实 Sysmon 事件，PowerShell 规则 vs Python core，R1/R2/R3/R6/R16 命中差异 0。', {'size': 13})],
     line_spacing=1.6)
notes(s, '讲清"1 内核 + N 适配器"的复用价值。')

# ---------------- S6 核心能力 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '核心能力', '每一项都有对应的测试与证据')
caps = [
    ('行为检测', '19 条规则 / 23 项 ATT&CK'), ('免疫耐受', '统一白名单 + 生命周期'),
    ('降噪', '路径白名单 + 速率限制'), ('守护自愈', '4 守护进程 + 1 服务'),
    ('蓝队加固', 'SRP / 软禁 / FIM'), ('控制台', '状态/告警/白名单/日志'),
    ('自动查杀', '先控制 → 询问 → 查杀'), ('跨平台', '1 内核 + 5 适配器'),
]
x, y = 0.7, 1.75
for i, (a, b) in enumerate(caps):
    card(s, Inches(x), Inches(y), Inches(2.85), Inches(1.15))
    text(s, Inches(x + 0.18), Inches(y + 0.12), Inches(2.5), Inches(0.35), a, 14, bold=True, color=INK)
    text(s, Inches(x + 0.18), Inches(y + 0.55), Inches(2.5), Inches(0.5), b, 11, color=MUTED)
    x += 3.02
    if (i + 1) % 4 == 0:
        x, y = 0.7, 3.05
notes(s, '八项能力，逐项有测试与证据；重点突出自动查杀与跨平台。')

# ---------------- S7 控制台 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '真实界面：控制台总览', '状态卡 / 趋势 / 最近事件 / 进程 / 守护进程 / 计划任务')
pic(s, 'console.png', Inches(0.7), Inches(1.7), h=Inches(4.9))
text(s, Inches(8.6), Inches(1.9), Inches(4.1), Inches(4.2),
     [('一眼判断它还活着吗', {'size': 15, 'bold': True, 'color': COPPER}),
      ('守护进程 4/4 · 计划任务 8/8 · Sysmon64 Running · 白名单 40+', {'size': 12}),
      ('/api/status 优化后 4.4 s / 5.5 KB（缓存 0.01 s）', {'size': 12}),
      ('告警在 C:\\Logs\\Sysmon-Alerts.jsonl，控制台实时展示', {'size': 12}),
      ('动作按钮全部先干跑，需人工确认', {'size': 12, 'bold': True})],
     line_spacing=1.6)
notes(s, '控制台是唯一界面：状态、告警、进程、白名单、日志、一键体检。')

# ---------------- S8 检测与降噪 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '检测与降噪：报得准，才有人看', '同一台机器、同一条命令：2,000 事件 → 0 告警')
pic(s, 'console-noise-zero.png', Inches(0.7), Inches(1.75), w=Inches(7.2))
text(s, Inches(8.2), Inches(1.9), Inches(4.5), Inches(4.0),
     [('两级降噪', {'size': 15, 'bold': True, 'color': COPPER}),
      ('① 路径白名单：临时/下载/缓存目录落盘直接放行（Startup/Tasks 零容忍）', {'size': 12}),
      ('② 速率限制：同一父进程 5 分钟超 10 次 → 静默并汇总', {'size': 12}),
      ('实测：20 分钟窗口 2,000 条事件 → 0 条告警，白名单压制 1,505 条', {'size': 12, 'bold': True}),
      ('检测：R16 命中真实 IFEO 劫持（sethc.exe Debugger），ATT&CK T1547.001', {'size': 12})],
     line_spacing=1.6)
notes(s, '降噪是"能不能用"的关键：开发机上没有降噪，安全工具会被卸载。')

# ---------------- S9 自动查杀 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '自动查杀：先控制 → 询问 → 同意后查杀', '病毒/木马要处置，但不能"发现即蛮力 taskkill"')
steps = [
    ('① 先控制', '展开整棵进程树 → 全部挂起\n（现场冻结，防互拉/继续破坏）\n导出进程与网络取证快照'),
    ('② 报告并询问', '弹窗：发现可疑程序（已冻结）\n是否立即查杀？\n是 / 否（保持冻结）/ 稍后'),
    ('③ 同意后查杀', '隔离文件（SHA256 可恢复）\n→ taskkill /T /F 整棵树\n→ 写响应日志，可复盘'),
]
x = 0.7
for h, b in steps:
    card(s, Inches(x), Inches(1.8), Inches(3.85), Inches(2.5))
    text(s, Inches(x + 0.22), Inches(2.0), Inches(3.4), Inches(0.4), h, 16, bold=True, color=COPPER)
    text(s, Inches(x + 0.22), Inches(2.5), Inches(3.4), Inches(1.6), b, 12, line_spacing=1.6)
    x += 4.05
text(s, Inches(0.72), Inches(4.55), Inches(11.9), Inches(1.9),
     [('安全护栏', {'size': 14, 'bold': True, 'color': INK}),
      ('只处理 high 级；系统关键进程 / 本项目组件 / 白名单 / C:\\Windows 永不处理；每小时最多 3 个；默认关闭（本机 local 配置启用）。', {'size': 12}),
      ('R16/R19 可查杀，R2/R3 只冻结不杀 —— 高误报规则只"包围"不歼灭。', {'size': 12})],
     line_spacing=1.6)
notes(s, '这是用户明确要求的流程：先控制、再问人、同意后查杀；默认关闭。')

# ---------------- S10 自身加固 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '自身加固：安全工具先管好自己', '一次授权只读渗透测试 → 10 项自检 → 本机 9/10 通过')
checks = [
    ('C:\\Ops ACL', 'Everyone:F → 仅管理员/SYSTEM 可写'), ('UAC', 'EnableLUA=1（重启生效）'),
    ('SMB 签名', '服务端+客户端强制'), ('NTLM', '拒绝 LM/NTLMv1'),
    ('Defender 排除', '移除整盘排除，保留最小例外'), ('服务二进制 ACL', 'AweSun/Redis/Baidu/Tomcat…'),
    ('账户锁定', '10 次 / 15 分钟'), ('BitLocker', '待定（需 TPM/恢复密钥）'),
]
x, y = 0.7, 1.75
for i, (a, b) in enumerate(checks):
    card(s, Inches(x), Inches(y), Inches(2.85), Inches(1.15))
    text(s, Inches(x + 0.18), Inches(y + 0.12), Inches(2.5), Inches(0.32), a, 13, bold=True, color=INK)
    text(s, Inches(x + 0.18), Inches(y + 0.52), Inches(2.5), Inches(0.55), b, 10.5, color=MUTED)
    x += 3.02
    if (i + 1) % 4 == 0:
        x, y = 0.7, 3.05
text(s, Inches(0.72), Inches(4.5), Inches(11.9), Inches(1.5),
     [('两个工具', {'size': 14, 'bold': True, 'color': COPPER}),
      ('Test-SelfHardening.ps1（只读审计 10 项） · Harden-Self.ps1（默认干跑，-Apply 才修，先备份/改完自检/失败回滚）', {'size': 12}),
      ('渗透报告不公开（含具体路径与凭据位置），只公开"检查项与修复状态"。', {'size': 12})],
     line_spacing=1.6)
notes(s, '自身加固是"安全工具自身必须安全"的落地；报告不公开，只公开脱敏检查项。')

# ---------------- S11 证据 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '可核验证据', '每一格都能在仓库里点开验证')
rows = [
    ('自动化测试', '619 项全绿（Pester 170 + Python 449）+ 自测 16 项'),
    ('本地 CI', '6/6：语法 / 自测 / Pester / Python / SBOM / 版本一致性'),
    ('Windows 双跑', '3,000 条真实事件，PS vs Python：R1/R2/R3/R6/R16 差异 0'),
    ('Windows / Linux E2E', '真实事件 → R3 → 干跑 → AI-CAP 回执 → 篡改检出'),
    ('Linux 24 小时压测', '2,862,111 事件 / 33.13 事件/s；lost=0；auditd CPU 0.51%；无中断'),
    ('性能', '/api/status 26.35 s → 4.4 s；回执链 3,000 条 14.37 s → 0.09 s'),
]
y = 1.72
for a, b in rows:
    card(s, Inches(0.7), Inches(y), Inches(11.95), Inches(0.78))
    text(s, Inches(0.92), Inches(y + 0.14), Inches(3.0), Inches(0.5), a, 13, bold=True, color=COPPER)
    text(s, Inches(4.0), Inches(y + 0.14), Inches(8.5), Inches(0.5), b, 12, color=INK)
    y += 0.86
notes(s, '证据是可信度的核心：619 测试、CI、双跑、E2E、24h 压测、性能。')

# ---------------- S12 平台 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '平台支持（如实标注）', '未真机验证的平台不写"已验证"')
rows = [
    ('Windows 11', 'Tier 1', 'Sysmon', '✅ 真机验证（双跑差异 0 + E2E）'),
    ('Linux（Ubuntu 22.04）', 'Tier 1', 'auditd + systemd 自愈', '✅ 真机验证（采集/规则/自愈/24h 压测/E2E）'),
    ('macOS', 'Tier 2', 'OpenBSM', '🟡 适配器就绪，未真机验证'),
    ('Android', 'Tier 3', 'ADB 旁路', '🟡 适配器就绪，未真机验证'),
    ('FreeBSD', 'Tier 2', 'audit(4)', '🟡 适配器就绪，未真机验证'),
]
y = 1.75
for a, b, c, d in rows:
    card(s, Inches(0.7), Inches(y), Inches(11.95), Inches(0.82))
    text(s, Inches(0.92), Inches(y + 0.16), Inches(3.0), Inches(0.45), a, 13, bold=True, color=INK)
    text(s, Inches(3.95), Inches(y + 0.16), Inches(1.1), Inches(0.45), b, 12, color=MUTED)
    text(s, Inches(5.1), Inches(y + 0.16), Inches(2.9), Inches(0.45), c, 12, color=MUTED)
    text(s, Inches(8.1), Inches(y + 0.16), Inches(4.4), Inches(0.45), d, 12, color=INK)
    y += 0.9
notes(s, 'macOS/Android/FreeBSD 明确标注未真机验证；不伪造"已验证"。')

# ---------------- S13 快速开始 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '快速开始：3 步跑起来', '装完检查 4 个数字；日常只用 3 个动作')
cmds = [
    ('① 拿到程序', 'git clone https://gitee.com/zhangborui_2026/immune-security-hub.git C:\\Ops'),
    ('② 一键安装', 'powershell -ExecutionPolicy Bypass -File C:\\Ops\\Install-Aegis.ps1'),
    ('③ 打开控制台', 'C:\\Ops\\web\\启动控制台.bat  →  http://127.0.0.1:8808'),
]
y = 1.75
for a, b in cmds:
    card(s, Inches(0.7), Inches(y), Inches(11.95), Inches(0.9))
    text(s, Inches(0.92), Inches(y + 0.18), Inches(2.6), Inches(0.5), a, 14, bold=True, color=COPPER)
    text(s, Inches(3.5), Inches(y + 0.2), Inches(8.9), Inches(0.5), b, 11.5, color=INK)
    y += 0.98
text(s, Inches(0.72), Inches(4.85), Inches(11.9), Inches(1.6),
     [('装完检查 4 个数字', {'size': 14, 'bold': True, 'color': INK}),
      ('守护进程 4/4 · 计划任务 8/8 · Sysmon64 Running · 免疫耐受 40 条以上', {'size': 13}),
      ('日常 3 个动作：看告警（每周）· 加白（先预览）· 跑一次自检（Test-SelfHardening.ps1）', {'size': 13})],
     line_spacing=1.6)
notes(s, '强调 3 步安装与 4 个检查数字；日常只需 3 个动作。')

# ---------------- S14 边界与路线 ----------------
s = prs.slides.add_slide(BLANK); bg(s)
title(s, '边界与下一步（先说清做不到什么）', '诚实标注边界，比夸大能力更可信')
left = [
    ('不是杀毒引擎', '没有病毒库，只看行为；对白加黑/合法签名可能放过（也因此减少误杀）'),
    ('不承诺对抗 root', 'Sysmon/auditd 可被管理员停用；只保证可审计、可回滚'),
    ('默认不自动处置', '查杀必须人工确认；文件隔离保留 SHA256 可恢复'),
]
right = [
    ('日志留存', '24h 压测显示 40 MiB 仅可回看约 15 分钟 → 下一步可配置留存/外送'),
    ('策略库与一键体检', '把常见加固项做成可勾选的体检'),
    ('跨平台真机验证', 'macOS / FreeBSD 由朋友代跑，结果如实标注'),
]
card(s, Inches(0.7), Inches(1.75), Inches(5.9), Inches(3.3))
text(s, Inches(0.95), Inches(1.95), Inches(5.4), Inches(3.0),
     [('做不到什么', {'size': 16, 'bold': True, 'color': COPPER})] +
     [(a, {'size': 12, 'bold': True}) for a, b in left] +
     [(b, {'size': 11.5}) for a, b in left],
     line_spacing=1.5)
card(s, Inches(6.85), Inches(1.75), Inches(5.8), Inches(3.3))
text(s, Inches(7.1), Inches(1.95), Inches(5.3), Inches(3.0),
     [('下一步', {'size': 16, 'bold': True, 'color': COPPER})] +
     [(a, {'size': 12, 'bold': True}) for a, b in right] +
     [(b, {'size': 11.5}) for a, b in right],
     line_spacing=1.5)
notes(s, '边界与下一步：日志留存是 24h 压测暴露的第一限制项。')

# ---------------- S15 结尾 ----------------
s = prs.slides.add_slide(BLANK); bg(s, INK)
text(s, Inches(0.9), Inches(1.5), Inches(11.5), Inches(0.6), 'Aegis-Immune', 40, bold=True, color=BONE)
text(s, Inches(0.92), Inches(2.45), Inches(11.5), Inches(0.6),
     '给电脑装一套"免疫系统"——看得见、拦得住、能恢复、不动你的东西。', 22, color=COPPER)
text(s, Inches(0.92), Inches(3.55), Inches(11.5), Inches(2.2),
     [('仓库：gitee.com/zhangborui_2026/immune-security-hub', {'size': 15}),
      ('许可证：Apache-2.0　·　v1.4.6（2026-11-08）', {'size': 15}),
      ('文档：使用指南 / 设计蓝图 / 红队推演 / AI-CAP 标准', {'size': 13, 'color': RGBColor(0xC9, 0xB9, 0xA6)})],
     line_spacing=1.9)
notes(s, '结尾：仓库地址 + Apache-2.0 + 一句话定位。')

prs.save(OUT)
print('OK ->', OUT, len(prs.slides), 'slides')
