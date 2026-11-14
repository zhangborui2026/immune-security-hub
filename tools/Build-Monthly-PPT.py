# -*- coding: utf-8 -*-
"""生成《Aegis-Immune 月度安全态势感知报告（PPT 版）》。

数据来源（全部真实、可复现）：
  - C:\\Logs\\reports\\monthly\\服务器攻击月报-YYYY-MM.json
  - C:\\Logs\\reports\\monthly\\电脑攻击月报-YYYY-MM.json
  - C:\\Ops\\server\\攻击日报\\<日期>\\<日期>.json（逐日趋势）
  - C:\\Logs\\Sysmon-Alerts.jsonl（R-360 按天）
  - C:\\Logs\\AutoRespond.jsonl（处置记录；样本为自建测试文件）

诚实口径（PPT 中明确标注）：
  - 6/7 次处置记录来自演练样本（C:\\Temp\\aegis_test_evil.exe / aegis_popup_demo.exe），
    不是真实木马；证明的是"挂起→询问→隔离→SHA256→回执"的处置链路可用；
  - R-360 的 225 条告警经取证为误报（ASUS IOMap64 + 360 残留 ScanCache），已修复；
  - 月报服务器数据覆盖 13/30 天，按有效天数统计，不按整月外推。
"""
from __future__ import annotations

import json
import os
from collections import Counter
from datetime import date

from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION, XL_LABEL_POSITION
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.util import Inches, Pt, Emu

ROOT = r"C:\Ops"
MONTH = os.environ.get("AEGIS_MONTH", "2026-11")
MONTHLY = r"C:\Logs\reports\monthly"
OUT = os.path.join(ROOT, "docs", "ppt", "Aegis-月度安全态势感知报告-%s.pptx" % MONTH)

DARK = RGBColor(0x1F, 0x29, 0x33)
ORANGE = RGBColor(0xC1, 0x7A, 0x45)
CREAM = RGBColor(0xF8, 0xF2, 0xEA)
GRAY = RGBColor(0x71, 0x80, 0x96)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
RED = RGBColor(0xB0, 0x3A, 0x2E)
GREEN = RGBColor(0x2F, 0x6B, 0x4F)


def load_json(path):
    with open(path, "r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def server_month():
    return load_json(os.path.join(MONTHLY, "服务器攻击月报-%s.json" % MONTH))


def local_month():
    return load_json(os.path.join(MONTHLY, "电脑攻击月报-%s.json" % MONTH))


def daily_events():
    base = os.path.join(ROOT, "server", "攻击日报")
    rows = []
    for name in sorted(os.listdir(base)):
        path = os.path.join(base, name, name + ".json")
        if os.path.exists(path):
            j = load_json(path)
            rows.append((name[5:], int(j.get("total_events") or 0)))
    return rows


def r360_by_day():
    counts = Counter()
    with open(r"C:\Logs\Sysmon-Alerts.jsonl", "r", encoding="utf-8-sig", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get("rule") == "R-360":
                counts[str(r.get("ts", ""))[:10]] += 1
    return sorted(counts.items())


def auto_records():
    rows = []
    path = r"C:\Logs\AutoRespond.jsonl"
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return rows


# ---------------------------------------------------------------- 画布工具
def add_slide(prs):
    return prs.slides.add_slide(prs.slide_layouts[6])


def bg(slide, color=WHITE):
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = color


def bar(slide, left, top, width, height, color=ORANGE):
    shape = slide.shapes.add_shape(1, left, top, width, height)
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background()
    return shape


def text(slide, left, top, width, height, content, size=16, bold=False, color=DARK, align=PP_ALIGN.LEFT, font="Microsoft YaHei", spacing=1.1):
    box = slide.shapes.add_textbox(left, top, width, height)
    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = 0
    tf.margin_right = 0
    p = tf.paragraphs[0]
    p.alignment = align
    p.line_spacing = spacing
    run = p.add_run()
    run.text = content
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    run.font.name = font
    return box


def bullets(slide, left, top, width, height, items, size=15, color=DARK, spacing=1.25, bullet_color=ORANGE):
    box = slide.shapes.add_textbox(left, top, width, height)
    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = 0
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.line_spacing = spacing
        p.space_after = Pt(8)
        r = p.add_run()
        r.text = "• "
        r.font.size = Pt(size)
        r.font.color.rgb = bullet_color
        r.font.bold = True
        r2 = p.add_run()
        r2.text = item
        r2.font.size = Pt(size)
        r2.font.color.rgb = color
        r2.font.name = "Microsoft YaHei"
    return box


def header(slide, kicker, title, page_no):
    bg(slide, CREAM)
    bar(slide, 0, 0, Inches(13.333), Inches(0.16), ORANGE)
    text(slide, Inches(0.7), Inches(0.45), Inches(10), Inches(0.4), kicker, 12, True, ORANGE)
    text(slide, Inches(0.7), Inches(0.85), Inches(11.5), Inches(0.8), title, 30, True, DARK)
    text(slide, Inches(11.9), Inches(7.05), Inches(0.9), Inches(0.3), str(page_no), 10, False, GRAY, PP_ALIGN.RIGHT)
    text(slide, Inches(0.7), Inches(7.05), Inches(10.5), Inches(0.3),
         "Aegis-Immune · 2026-11 月度安全态势感知 · 数据来自真实日志，口径见备注", 9, False, GRAY)


# ---------------------------------------------------------------- 图表
def column_chart(slide, left, top, width, height, categories, values, color=ORANGE, number_format='#,##0'):
    data = CategoryChartData()
    data.categories = categories
    data.add_series("事件数", values)
    chart = slide.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, left, top, width, height, data).chart
    chart.has_legend = False
    chart.font.size = Pt(9)
    chart.font.name = "Microsoft YaHei"
    plot = chart.plots[0]
    plot.has_data_labels = True
    plot.data_labels.font.size = Pt(8)
    plot.data_labels.number_format = number_format
    plot.data_labels.number_format_is_linked = False
    plot.data_labels.position = XL_LABEL_POSITION.OUTSIDE_END
    series = plot.series[0]
    series.format.fill.solid()
    series.format.fill.fore_color.rgb = color
    chart.category_axis.tick_labels.font.size = Pt(8)
    chart.value_axis.has_major_gridlines = True
    chart.value_axis.major_gridlines.format.line.color.rgb = RGBColor(0xE2, 0xE8, 0xF0)
    chart.value_axis.tick_labels.number_format = number_format
    chart.value_axis.tick_labels.number_format_is_linked = False
    return chart


def hbar_chart(slide, left, top, width, height, categories, values, color=ORANGE):
    data = CategoryChartData()
    data.categories = categories
    data.add_series("月攻击次数", values)
    chart = slide.shapes.add_chart(XL_CHART_TYPE.BAR_CLUSTERED, left, top, width, height, data).chart
    chart.has_legend = False
    chart.font.size = Pt(9)
    chart.font.name = "Microsoft YaHei"
    plot = chart.plots[0]
    plot.has_data_labels = True
    plot.data_labels.font.size = Pt(8)
    plot.data_labels.number_format = '#,##0'
    plot.data_labels.number_format_is_linked = False
    plot.data_labels.position = XL_LABEL_POSITION.OUTSIDE_END
    series = plot.series[0]
    series.format.fill.solid()
    series.format.fill.fore_color.rgb = color
    chart.category_axis.tick_labels.font.size = Pt(8)
    chart.value_axis.tick_labels.number_format = '#,##0'
    chart.value_axis.tick_labels.number_format_is_linked = False
    return chart


def note(slide, txt, top=Inches(6.35)):
    bar(slide, Inches(0.7), top, Inches(0.06), Inches(0.55), RED)
    text(slide, Inches(0.9), top, Inches(11.6), Inches(0.6), txt, 9, False, GRAY)


# ---------------------------------------------------------------- 主流程
def main():
    server = server_month()
    local = local_month()
    daily = daily_events()
    r360 = r360_by_day()
    actions = auto_records()

    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    page = 1

    # 1 封面
    s = add_slide(prs)
    bg(s, DARK)
    bar(s, 0, Inches(5.2), Inches(13.333), Inches(0.12), ORANGE)
    text(s, Inches(0.9), Inches(1.5), Inches(11), Inches(0.5), "AEGIS · IMMUNE　月度安全态势感知报告", 14, True, ORANGE)
    text(s, Inches(0.9), Inches(2.1), Inches(11.5), Inches(1.6), "用真实数据回答：\n这套免疫系统到底拦住了什么", 34, True, WHITE, spacing=1.2)
    text(s, Inches(0.9), Inches(4.3), Inches(11.5), Inches(0.6), "数据周期：2026-11（报告生成 %s）" % date.today().isoformat(), 14, False, RGBColor(0xC9, 0xD3, 0xDF))
    text(s, Inches(0.9), Inches(5.55), Inches(11.5), Inches(0.5), "Aegis-Immune · 双沙箱免疫安全中枢 · Apache-2.0", 11, False, RGBColor(0xC9, 0xD3, 0xDF))

    # 2 执行摘要
    page += 1
    s = add_slide(prs)
    header(s, "EXECUTIVE SUMMARY", "执行摘要：数字与口径", page)
    cards = [
        ("220,222", "服务器蜜罐单月诱捕攻击事件", "13/30 天有数据（11-01~11-13）"),
        ("99.6%", "来自 SSH 伪装端口 2222", "自动化爆破 / 扫描"),
        ("6 次", "本机高危处置（演练样本）", "挂起 → 隔离 → SHA256 → 回执"),
        ("10 个", "Top 攻击源已同步防火墙", "云端挨打，本地拉黑"),
    ]
    x = Inches(0.7)
    for value, label, sub in cards:
        bar(s, x, Inches(2.15), Inches(2.95), Inches(2.25), WHITE)
        bar(s, x, Inches(2.15), Inches(2.95), Inches(0.08), ORANGE)
        text(s, x + Inches(0.2), Inches(2.45), Inches(2.6), Inches(0.8), value, 34, True, ORANGE)
        text(s, x + Inches(0.2), Inches(3.25), Inches(2.6), Inches(0.6), label, 11, True, DARK)
        text(s, x + Inches(0.2), Inches(3.85), Inches(2.6), Inches(0.4), sub, 9, False, GRAY)
        x += Inches(3.1)
    note(s, "口径：6 次处置来自自建演练样本 aegis_test_evil.exe / aegis_popup_demo.exe，不是真实木马；"
            "R-360 的 225 条告警经取证为误报（ASUS IOMap64 + 360 残留），已修复。")

    # 3 服务器每日攻击量
    page += 1
    s = add_slide(prs)
    header(s, "SERVER / HONEYPOT", "服务器：单月 22 万次攻击，全部落在蜜罐里", page)
    cats = [d for d, _ in daily]
    vals = [v for _, v in daily]
    column_chart(s, Inches(0.6), Inches(1.9), Inches(12.1), Inches(4.15), cats, vals)
    note(s, "峰值为 11-08 的 38,389 次、谷值为 11-12 的 2,223 次——这是公网自动化扫描的日夜波动，不是针对本机的定向攻击。")

    # 4 Top10 攻击源
    page += 1
    s = add_slide(prs)
    header(s, "SERVER / ATTACK SOURCES", "攻击源 Top 10：一台占单日 67%、月累计 37,693 次", page)
    top = server["top_ips"][:10]
    hbar_chart(s, Inches(0.5), Inches(1.85), Inches(7.6), Inches(4.4),
               [t["ip"] for t in top][::-1], [t["count"] for t in top][::-1])
    bullets(s, Inches(8.35), Inches(1.95), Inches(4.3), Inches(4.2), [
        "139.162.171.111 单月 37,693 次，单日最高 12,572 次（占当日 67.4%）",
        "TOP4 攻击源合计占单日 >92%，典型的扫描器轮换",
        "全部流量打在 SSH 2222（伪装蜜罐），真实业务口未暴露",
        "结论：公网必须“蜜罐诱捕 + 零信任”，任何真实服务都不该裸奔",
    ], 13)

    # 5 案例
    page += 1
    s = add_slide(prs)
    header(s, "CASE STUDY", "案例：139.162.171.111 的 37,693 次攻击", page)
    bullets(s, Inches(0.8), Inches(1.95), Inches(6.0), Inches(4.3), [
        "单月 37,693 次（占 220,222 的 17.1%），11-13 单日 12,572 次（67.4%）",
        "行为：SSH 版本探测 → 新连接 → 登录尝试（root/user 为主）",
        "它从不“挑目标”——批量扫描器只找暴露的 22/2222 端口",
        "若 2222 是真 SSH，它会直接进入密码爆破；蜜罐把攻击变成情报",
        "零信任推论：默认不信任任何来源，只暴露必要端口，其余全拒",
    ], 14)
    bar(s, Inches(7.1), Inches(1.95), Inches(5.5), Inches(3.4), DARK)
    text(s, Inches(7.4), Inches(2.2), Inches(4.9), Inches(0.5), "为什么必须有蜜罐？", 18, True, ORANGE)
    text(s, Inches(7.4), Inches(2.8), Inches(4.9), Inches(2.3),
         "蜜罐让攻击者“看见一个可打的目标”，\n实际打进来的是假服务；\n本机因此获得：\n攻击源 IP、攻击手法、时间规律，\n而不是被真实爆破。", 13, False, WHITE, spacing=1.4)

    # 6 本机 R-360 史
    page += 1
    s = add_slide(prs)
    header(s, "LOCAL / R-360 HISTORY", "本机 R-360 告警史：225 条——先取证，再定性", page)
    if r360:
        column_chart(s, Inches(0.6), Inches(1.9), Inches(12.1), Inches(4.0), [d for d, _ in r360], [v for _, v in r360], RED)
    note(s, "取证结论：225 条中 217 条是同一静态组合（C:\\ProgramData\\360safe 残留 + 华硕签名 IOMap64.sys），"
            "11-13 无任何 360 安装行为。哨兵已改为“仅变化才告警”，并把驱动判定改为按签名者。")

    # 7 处置能力
    page += 1
    s = add_slide(prs)
    header(s, "LOCAL / RESPONSE", "本机处置链路：挂起 → 询问 → 隔离 → SHA256 → 回执", page)
    terminated = sum(1 for a in actions if a.get("result") == "terminated")
    pending = sum(1 for a in actions if a.get("result") == "contained-pending")
    steps = [
        ("① 先控制", "展开进程树并全部挂起；导出进程/网络取证快照"),
        ("② 询问", "弹窗：是=立即查杀 / 否=保持冻结 / 取消=稍后；无人应答则留在待确认"),
        ("③ 查杀", "隔离文件（SHA256）→ 结束进程 → 写 AI-CAP 回执链"),
    ]
    y = Inches(1.95)
    for title, desc in steps:
        bar(s, Inches(0.7), y, Inches(0.08), Inches(0.95), ORANGE)
        text(s, Inches(0.95), y, Inches(2.2), Inches(0.4), title, 15, True, ORANGE)
        text(s, Inches(3.1), y, Inches(9.2), Inches(0.9), desc, 13, False, DARK)
        y += Inches(1.05)
    text(s, Inches(0.95), Inches(5.35), Inches(11.4), Inches(0.9),
         "实测处置记录 %d 条：terminated %d / contained-pending %d；样本为自建测试文件（aegis_test_evil.exe / aegis_popup_demo.exe），"
         "用于验证链路，不是真实木马。" % (len(actions), terminated, pending), 10, False, GRAY)

    # 8 降噪与情报联动
    page += 1
    s = add_slide(prs)
    header(s, "NOISE REDUCTION / INTEL", "降噪与情报联动：让告警更少、更准", page)
    bullets(s, Inches(0.8), Inches(1.95), Inches(11.8), Inches(4.3), [
        "R14（WPS regsvr32）：已确认是 WPS 反注册自身壳扩展（金山签名），加入 immune-tolerance 的 trustedProxy；R14 规则同步排除",
        "R-360：哨兵改为 baseline + firstSeen + delta，只对“变化”告警；驱动按签名者判定（ASUS 同名的 IOMap64.sys 不再算 360）",
        "R-360 告警补充 attribution / evidence 字段，避免“无法归因”的糊涂账",
        "Update-ThreatIntel.ps1：读取服务器月报 Top10 攻击源 → Windows 防火墙入站+出站阻断（组 Aegis-ThreatIntel，可 -Remove 回滚）",
        "计划任务 AegisThreatIntel 每天 08:30 自动同步；本次已拉黑 10 个 IP（含 139.162.171.111）",
    ], 13)

    # 9 限制与下一步
    page += 1
    s = add_slide(prs)
    header(s, "LIMITS / NEXT", "诚实边界与下一步", page)
    bullets(s, Inches(0.8), Inches(1.95), Inches(5.9), Inches(4.4), [
        "服务器月报仅覆盖 13/30 天（11-14 报告次日 01:05 生成），按有效天数统计，不外推整月",
        "6 次处置是演练样本，不是真实木马；真实环境下链路相同，但“抓到真实样本”尚无证据",
        "R-360 的 225 条是误报，已修复；不把它包装成“抓到内鬼”",
        "BitLocker 未开启（TPM 就绪），检查项 WARNING；建议开启并离线保存恢复密钥",
    ], 12)
    bar(s, Inches(7.0), Inches(1.95), Inches(5.6), Inches(4.2), CREAM)
    text(s, Inches(7.3), Inches(2.15), Inches(5.0), Inches(0.5), "下一步（v1.4.8）", 17, True, ORANGE)
    bullets(s, Inches(7.3), Inches(2.75), Inches(5.0), Inches(3.0), [
        "R14 规则级修复（PS + Python 双跑对齐）",
        "月报补齐 11-14~30，覆盖率如实刷新",
        "macOS 真机验证（朋友回传后）",
        "威胁情报自动同步 + 白名单双向审计",
    ], 12)

    # 10 结论
    page += 1
    s = add_slide(prs)
    bg(s, DARK)
    text(s, Inches(0.9), Inches(1.4), Inches(11.5), Inches(0.5), "CONCLUSION", 13, True, ORANGE)
    text(s, Inches(0.9), Inches(2.0), Inches(11.5), Inches(2.2),
         "单月抵御 22 万次公网攻击，\n处置链路完成 6 次高危演练。", 30, True, WHITE, spacing=1.2)
    text(s, Inches(0.9), Inches(4.5), Inches(11.5), Inches(1.4),
         "更重要的是口径诚实：攻击是真实的，样本是自建的，误报已修复。\n"
         "下一阶段把“用户态持久化清除（L1/L2）”做成可验证能力，再谈内核级（L4）。", 13, False, RGBColor(0xC9, 0xD3, 0xDF), spacing=1.4)
    text(s, Inches(0.9), Inches(6.4), Inches(11.5), Inches(0.4), "Aegis-Immune · gitee.com/zhangborui_2026/immune-security-hub", 10, False, GRAY)

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    prs.save(OUT)
    print("已生成：%s（%d 页，%.1f MB）" % (OUT, len(prs.slides), os.path.getsize(OUT) / 1024 / 1024))


if __name__ == "__main__":
    main()
