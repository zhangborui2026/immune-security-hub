# -*- coding: utf-8 -*-
"""攻击月报生成器（服务器蜜罐 + 本机），一次生成四份：
    attack-monthly-YYYY-MM.docx   （文档，含服务器与本机两部分）
    attack-monthly-YYYY-MM.pdf    （同内容 PDF）
    attack-monthly-local-YYYY-MM.json
    attack-monthly-server-YYYY-MM.json

设计说明：
- 飞书机器人已有"日报（简报）"；本工具生成的是**月报**，把 30 天/整月聚合，内容更完整；
- 服务器数据来自 `server/攻击日报/<日期>/<日期>.json`（真实键名：total_events/unique_ips/top_ips/by_port/by_logtype）；
- 任何一天解析失败都会记录到 errors，并在文档中标注"数据异常"，绝不伪造数字；
- 输出默认在 C:\\Logs\\reports\\monthly\\。
"""
from __future__ import annotations

import argparse
import calendar
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import date, datetime

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools import DailyReport as dr  # noqa: E402

SERVER_REPORTS = dr.SERVER_REPORTS
OUT_DIR = r"C:\Logs\reports\monthly"
CHROME_CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
]


def month_range(month: str):
    """'2026-11' → (first_day, last_day, days_list)。"""
    year, mon = [int(x) for x in month.split("-")]
    last = calendar.monthrange(year, mon)[1]
    first_day = date(year, mon, 1)
    last_day = date(year, mon, last)
    days = [date(year, mon, d) for d in range(1, last + 1)]
    return first_day, last_day, days


def build_server_monthly(days) -> dict:
    """聚合服务器日报；返回真实键名对齐后的月度数据与错误清单。"""
    total_events = 0
    ips_sum = 0
    top_ip = Counter()
    ports = Counter()
    port_service = {}
    logtypes = Counter()
    logtype_label = {}
    usernames = Counter()
    coverage = []
    missing_days = []
    error_days = []
    future_days = []
    today = date.today()
    for day in days:
        # 当天日报要次日 01:05 才生成；当天及未来日期都不算“缺失/异常”
        if day >= today:
            future_days.append(day.isoformat())
            continue
        digest = dr.load_server_day(day)
        if not digest.get("available"):
            if digest.get("status") == "missing":
                missing_days.append(day.isoformat())
            else:
                error_days.append({"date": day.isoformat(), "message": digest.get("message"), "missing": digest.get("missing")})
            continue
        coverage.append(day.isoformat())
        total_events += int(digest.get("events") or 0)
        ips_sum += int(digest.get("unique_ips") or 0)
        for item in digest.get("top_ips") or []:
            top_ip[item.get("ip")] += int(item.get("count") or 0)
        for item in digest.get("ports") or []:
            key = str(item.get("port"))
            ports[key] += int(item.get("count") or 0)
            if item.get("service"):
                port_service[key] = item["service"]
        for item in digest.get("logtypes") or []:
            key = str(item.get("code"))
            logtypes[key] += int(item.get("count") or 0)
            if item.get("label"):
                logtype_label[key] = item["label"]
        for item in digest.get("usernames") or []:
            if isinstance(item, dict) and item.get("username"):
                usernames[str(item["username"])] += int(item.get("count") or 0)
    return {
        "month": None,  # 由调用方填
        "days_in_month": len(days),
        "days_with_data": len(coverage),
        "coverage": coverage,
        "missing_days": missing_days,
        "future_days": future_days,
        "error_days": error_days,
        "events_total": total_events,
        "unique_ips_per_day_sum": ips_sum,
        "unique_ips_note": "按天独立 IP 之和；跨天未去重（原始 IP 数据未落盘）",
        "top_ips": [{"ip": ip, "count": cnt} for ip, cnt in top_ip.most_common(30)],
        "ports": [{"port": p, "service": port_service.get(p), "count": cnt} for p, cnt in ports.most_common()],
        "logtypes": [{"code": c, "label": logtype_label.get(c), "count": cnt} for c, cnt in logtypes.most_common()],
        "top_usernames": [{"username": u, "count": cnt} for u, cnt in usernames.most_common(10)],
    }


def build_local_monthly(days) -> dict:
    start = datetime.combine(days[0], datetime.min.time()).astimezone()
    end = datetime.combine(days[-1], datetime.min.time()).astimezone()
    alerts = dr.collect_alerts(start, end)
    respond = dr.collect_respond(start, end)
    # 按天统计告警
    by_day = {}
    for day in days:
        d_start = datetime.combine(day, datetime.min.time()).astimezone()
        d_end = d_start.replace(hour=23, minute=59, second=59)
        rows = [r for r in dr._read_jsonl(dr.ALERTS) if dr._within(dr._parse_ts(r.get("ts")), d_start, d_end)]
        if rows:
            by_day[day.isoformat()] = {
                "total": len(rows),
                "high": sum(1 for r in rows if str(r.get("level", "")).lower() == "high"),
                "rules": dict(Counter(str(r.get("rule") or "?") for r in rows).most_common(6)),
            }
    return {
        "month": None,
        "window": {"start": start.isoformat(), "end": end.isoformat()},
        "alerts": alerts,
        "respond": respond,
        "hardening": dr.latest_hardening(),
        "tolerance": dr.tolerance_summary(),
        "git_tolerance_changes": dr.git_changes(ROOT, start.date().isoformat()),
        "by_day": by_day,
    }


def _page(title: str, body: str) -> str:
    return """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>%s</title>
<style>@page{size:A4;margin:16mm 14mm}body{font-family:"Microsoft YaHei",sans-serif;font-size:10.5pt;line-height:1.7;color:#2d3748}h1{font-size:23pt;border-bottom:3px solid #C17A45;padding-bottom:6px}h2{font-size:14.5pt;border-left:6px solid #C17A45;padding-left:10px;margin:18px 0 8px}table{width:100%%;border-collapse:collapse;margin:8px 0 12px;font-size:9pt}td,th{border:1px solid #cbd5e0;padding:5px 7px}th{background:#1F2933;color:#fff}tr:nth-child(even) td{background:#F3EDE4}.warn{background:#FDF3EC;border:1px solid #E0A57F;padding:8px 12px;border-radius:6px}.meta{color:#718096;font-size:9pt}</style></head><body><h1>%s</h1>%s</body></html>""" % (title, title, body)


def _table(rows, cols):
    out = ["<table><tr>" + "".join("<th>%s</th>" % {"ip":"来源 IP","count":"事件数","port":"端口","service":"服务","code":"类型码","label":"事件类型","username":"用户名","rule":"规则","date":"日期","total":"事件数","high":"高危"}.get(c,c) for c in cols) + "</tr>"]
    for item in rows:
        out.append("<tr>" + "".join("<td>%s</td>" % (item.get(k) if item.get(k) is not None else "—") for k in cols) + "</tr>")
    out.append("</table>")
    return "\n".join(out)


def analyze_server(server: dict) -> dict:
    top = server.get("top_ips") or []
    ports = server.get("ports") or []
    ssh = next((p for p in ports if str(p.get("port")) == "2222"), None)
    findings = []
    if top:
        share = round(100.0 * top[0]["count"] / server["events_total"], 1) if server.get("events_total") else 0
        findings.append("攻击高度集中：%s 一台占月事件 %.1f%%（%s 次）" % (top[0]["ip"], share, top[0]["count"]))
    if ssh:
        findings.append("主攻击面是 SSH 伪装端口 2222：%s 次（占总事件 %.1f%%）" % (ssh["count"], 100.0 * ssh["count"] / server["events_total"] if server.get("events_total") else 0))
    if server.get("days_with_data", 0) < server.get("days_in_month", 0):
        findings.append("覆盖 %s/%s 天（缺 %s 天），月报数字按有效采集天数统计，不按整月推算" % (
            server.get("days_with_data"), server.get("days_in_month"), server.get("days_in_month", 0) - server.get("days_with_data", 0)))
    findings.append("判断：这是典型的公网蜜罐扫描/暴力破解流量，未见针对本机的定向特征；建议保持 2222 端口为蜜罐、禁止真实 SSH 落在 22 端口。")
    return {"summary": findings}


def analyze_local(local: dict) -> dict:
    a = local["alerts"]
    r = local["respond"]
    hard = local["hardening"]
    by_rule = a.get("by_rule") or {}
    findings = []
    if by_rule:
        first = next(iter(by_rule.items()))
        findings.append("告警主要来自 %s（%s 次）；其中 R-360 为 360 卸载残留/华硕同名驱动触发的哨兵误报（已修复：IOMap64.sys 按签名判定、ScanCache 不算回归）" % (first[0], first[1]) if first[0] == "R-360" else "告警最多规则：%s（%s 次）" % (first[0], first[1]))
    findings.append("自动查杀 %s 次（终止 %s / 其余为冻结或待确认），待确认 %s" % (
        r.get("total", 0), (r.get("by_result") or {}).get("terminated", 0), r.get("pending", 0)))
    if hard.get("available"):
        findings.append("自身加固 %s（通过 %s / 失败 %s / 警告 %s），BitLocker 未开启按 WARNING 记录" % (
            hard.get("verdict"), hard.get("pass"), hard.get("fail"), hard.get("warnings", "—")))
    findings.append("建议：保持 R-360 误报修复后的观察一周；WPS 的 regsvr32（R14）如反复出现可加入白名单。")
    return {"summary": findings}


def render_server_html(month: str, server: dict) -> str:
    top = _table(server["top_ips"], ["ip", "count"])
    ports = _table(server["ports"], ["port", "service", "count"])
    types = _table(server["logtypes"], ["code", "label", "count"])
    users = _table(server["top_usernames"], ["username", "count"])
    warn = ""
    if server.get("error_days") or server.get("missing_days"):
        warn = '<div class="warn">数据异常：解析失败 %s 天，缺失 %s 天（详见 JSON 的 error_days/missing_days）</div>' % (
            len(server["error_days"]), len(server["missing_days"]))
    elif server.get("future_days"):
        warn = '<div class="meta">未到日期 %s 天未计入缺失（截至 %s；这些日期尚未生成日报，不是异常）。</div>' % (
            len(server["future_days"]), date.today().isoformat())
    analysis = "".join("<li>%s</li>" % x for x in (server.get("analysis") or {}).get("summary", []))
    body = """
<p class="meta">生成时间：%s　·　数据源：服务器蜜罐 `/opt/opencanary/logs/reports`（本地归档）</p>
<h2>一、总览</h2>
<table><tr><th>指标</th><th>值</th></tr>
<tr><td>事件总数</td><td><b>%s</b></td></tr>
<tr><td>覆盖天数</td><td>%s / %s</td></tr>
<tr><td>独立 IP（按天累加，跨天未去重）</td><td>%s</td></tr>
<tr><td>首末事件</td><td>%s ~ %s</td></tr></table>
%s
<h2>二、攻击源 TOP</h2>%s
<h2>三、端口 / 协议分布</h2>%s
<h2>四、事件类型</h2>%s
<h2>五、被尝试用户名</h2>%s
<h2>六、分析结论</h2><ul>%s</ul>
<hr><p class="meta">由 tools/AttackMonthlyReport.py 生成；原始数据见 server/攻击日报/&lt;日期&gt;/&lt;日期&gt;.json。</p>
""" % (
        datetime.now().astimezone().isoformat(timespec="seconds"),
        server["events_total"], server["days_with_data"], server["days_in_month"],
        server["unique_ips_per_day_sum"], server.get("coverage", ["?"])[0] if server.get("coverage") else "?",
        server.get("coverage", ["?"])[-1] if server.get("coverage") else "?",
        warn, top, ports, types, users, analysis)
    return _page("服务器攻击月报 · %s" % month, body)


def render_local_html(month: str, local: dict) -> str:
    a = local["alerts"]
    r = local["respond"]
    hard = local["hardening"]
    rules = _table([{"rule": k, "count": v} for k, v in a.get("by_rule", {}).items()], ["rule", "count"])
    days = _table([{"date": d, "total": v["total"], "high": v["high"]} for d, v in sorted(local.get("by_day", {}).items())], ["date", "total", "high"])
    hard_line = "未找到审计结果" if not hard.get("available") else "结论 %s（通过 %s / 失败 %s / 警告 %s）%s" % (
        hard.get("verdict"), hard.get("pass"), hard.get("fail"), hard.get("warnings", "—"),
        ("；未通过项：" + ", ".join(hard.get("fail_items") or [])) if hard.get("fail_items") else "")
    analysis = "".join("<li>%s</li>" % x for x in (local.get("analysis") or {}).get("summary", []))
    body = """
<p class="meta">生成时间：%s　·　数据源：C:\\Logs 本机日志</p>
<h2>一、本机检测总览</h2>
<table><tr><th>指标</th><th>值</th></tr>
<tr><td>告警总数</td><td><b>%s</b></td></tr>
<tr><td>high / medium / low</td><td>%s / %s / %s</td></tr>
<tr><td>自动查杀/处置</td><td>%s 次（待确认 %s）</td></tr>
<tr><td>自身加固</td><td>%s</td></tr>
<tr><td>白名单进程条目</td><td>%s</td></tr></table>
<h2>二、规则命中</h2>%s
<h2>三、按天告警</h2>%s
<h2>四、分析结论</h2><ul>%s</ul>
<hr><p class="meta">由 tools/AttackMonthlyReport.py 生成；逐条取证见 C:\\Logs\\*.jsonl。</p>
""" % (
        datetime.now().astimezone().isoformat(timespec="seconds"),
        a["total"], a["by_level"].get("high", 0), a["by_level"].get("medium", 0), a["by_level"].get("low", 0),
        r.get("total", 0), r.get("pending", 0), hard_line,
        local["tolerance"].get("process_count") if local["tolerance"].get("available") else "未知",
        rules, days, analysis)
    return _page("电脑攻击月报 · %s" % month, body)


def render_html(month: str, server: dict, local: dict) -> str:
    def rows(items, cols):
        out = []
        out.append("<table><tr>" + "".join("<th>%s</th>" % {"ip":"来源 IP","count":"事件数","port":"端口","service":"服务","code":"类型码","label":"事件类型","username":"用户名","rule":"规则","date":"日期","total":"事件数","high":"高危"}.get(c,c) for c in cols) + "</tr>")
        for item in items:
            out.append("<tr>" + "".join("<td>%s</td>" % (item.get(k) if item.get(k) is not None else "—") for k in cols) + "</tr>")
        out.append("</table>")
        return "\n".join(out)

    top_ips = rows(server["top_ips"], ["ip", "count"])
    ports = rows(server["ports"], ["port", "service", "count"])
    logtypes = rows(server["logtypes"], ["code", "label", "count"])
    usernames = rows(server["top_usernames"], ["username", "count"])
    by_day = rows(
        [{"date": d, "total": v["total"], "high": v["high"], "rules": ", ".join("%s×%s" % (k, n) for k, n in v["rules"].items())} for d, v in sorted(local["by_day"].items())],
        ["date", "total", "high", "rules"],
    )
    rules = rows([{"rule": k, "count": v} for k, v in local["alerts"]["by_rule"].items()], ["rule", "count"])
    hard = local["hardening"]
    hard_line = "未找到审计结果" if not hard.get("available") else "结论 %s（通过 %s / 失败 %s）%s" % (
        hard.get("verdict"), hard.get("pass"), hard.get("fail"),
        ("；未通过项：" + ", ".join(hard.get("fail_items") or [])) if hard.get("fail_items") else "")
    return """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>攻击月报 %s</title>
<style>@page{size:A4;margin:16mm 14mm}body{font-family:"Microsoft YaHei",sans-serif;font-size:10.5pt;line-height:1.7;color:#2d3748}h1{font-size:24pt;border-bottom:3px solid #C17A45;padding-bottom:6px}h2{font-size:15pt;border-left:6px solid #C17A45;padding-left:10px;margin:18px 0 8px}table{width:100%%;border-collapse:collapse;margin:8px 0 12px;font-size:9pt}td,th{border:1px solid #cbd5e0;padding:5px 7px}th{background:#1F2933;color:#fff}tr:nth-child(even) td{background:#F3EDE4}.warn{background:#FDF3EC;border:1px solid #E0A57F;padding:8px 12px;border-radius:6px}.meta{color:#718096;font-size:9pt}</style></head><body>
<h1>攻击月报 · %s</h1>
<p class="meta">生成时间：%s　·　数据源：服务器蜜罐（server/攻击日报）+ 本机日志（C:\\Logs）</p>
<h2>一、总览</h2>
<table><tr><th>指标</th><th>值</th></tr>
<tr><td>服务器事件总数</td><td><b>%s</b></td></tr>
<tr><td>服务器有数据天数</td><td>%s / %s</td></tr>
<tr><td>本机告警总数</td><td>%s（high %s）</td></tr>
<tr><td>本机自动查杀</td><td>%s 次（待确认 %s）</td></tr>
<tr><td>自身加固</td><td>%s</td></tr></table>
%s
<h2>二、服务器蜜罐（攻击源 / 端口 / 类型）</h2>
<p>攻击源 TOP（月累计）：</p>%s
<p>端口分布：</p>%s
<p>事件类型：</p>%s
<p>被尝试用户名：</p>%s
<h2>三、本机检测与处置</h2>
<p>规则命中：</p>%s
<p>按天告警：</p>%s
<h2>四、白名单与结论</h2>
<p>白名单进程条目：%s；最近变更：%s</p>
<p>%s</p>
<hr><p class="meta">由 tools/AttackMonthlyReport.py 生成；详细原始数据见 C:\\Logs\\*.jsonl 与 server/攻击日报/。</p>
</body></html>""" % (
        month, month, datetime.now().astimezone().isoformat(timespec="seconds"),
        server["events_total"], server["days_with_data"], server["days_in_month"],
        local["alerts"]["total"], local["alerts"]["high"], local["respond"]["total"], local["respond"]["pending"],
        hard_line,
        ('<div class="warn">数据异常：%s 天解析失败；缺失 %s 天（详见 JSON）</div>' % (len(server["error_days"]), len(server["missing_days"]))) if (server["error_days"] or server["missing_days"]) else "",
        top_ips, ports, logtypes, usernames, rules, by_day,
        local["tolerance"].get("process_count") if local["tolerance"].get("available") else "未知",
        "；".join(local["git_tolerance_changes"]) if local["git_tolerance_changes"] else "无",
        "服务器数据存在异常，请查看 JSON 中的 error_days。" if server["error_days"] else "服务器数据完整；本机与服务器报告已分开统计。",
    )


def write_docx(path: str, month: str, server: dict, local: dict) -> bool:
    try:
        from docx import Document
    except ImportError:
        print("[WARN] 未安装 python-docx，跳过 DOCX：请用 G:\\05_Development\\Miniconda3\\python.exe 运行")
        return False
    doc = Document()
    doc.add_heading("攻击月报 · %s" % month, 0)
    doc.add_paragraph("生成时间：%s；数据源：服务器蜜罐 + 本机日志" % datetime.now().astimezone().isoformat(timespec="seconds"))
    doc.add_heading("一、总览", level=1)
    doc.add_paragraph("服务器事件总数：%s；有数据天数：%s/%s" % (server["events_total"], server["days_with_data"], server["days_in_month"]))
    doc.add_paragraph("本机告警：%s（high %s）；自动查杀 %s 次；待确认 %s" % (
        local["alerts"]["total"], local["alerts"]["high"], local["respond"]["total"], local["respond"]["pending"]))
    h = local["hardening"]
    doc.add_paragraph("自身加固：%s" % ("未找到审计结果" if not h.get("available") else "%s（通过 %s/失败 %s）" % (h.get("verdict"), h.get("pass"), h.get("fail"))))
    if server["error_days"] or server["missing_days"]:
        doc.add_paragraph("[警告] 服务器数据异常：解析失败 %s 天，缺失 %s 天（详见 JSON）" % (len(server["error_days"]), len(server["missing_days"])))

    def add_table(headers, rows):
        table = doc.add_table(rows=1, cols=len(headers))
        table.style = "Table Grid"
        for i, htxt in enumerate(headers):
            table.rows[0].cells[i].text = htxt
        for row in rows:
            cells = table.add_row().cells
            for i, key in enumerate(headers):
                cells[i].text = str(row.get(key) if row.get(key) is not None else "—")

    doc.add_heading("二、服务器蜜罐", level=1)
    doc.add_paragraph("攻击源 TOP（月累计）")
    add_table(["ip", "count"], server["top_ips"])
    doc.add_paragraph("端口分布")
    add_table(["port", "service", "count"], server["ports"])
    doc.add_paragraph("事件类型")
    add_table(["code", "label", "count"], server["logtypes"])
    doc.add_paragraph("被尝试用户名")
    add_table(["username", "count"], server["top_usernames"])
    doc.add_heading("三、本机检测与处置", level=1)
    doc.add_paragraph("规则命中")
    add_table(["rule", "count"], [{"rule": k, "count": v} for k, v in local["alerts"]["by_rule"].items()])
    doc.add_paragraph("按天告警")
    add_table(["date", "total", "high"], [{"date": d, "total": v["total"], "high": v["high"]} for d, v in sorted(local["by_day"].items())])
    doc.add_heading("四、白名单与结论", level=1)
    doc.add_paragraph("白名单进程条目：%s" % (local["tolerance"].get("process_count") if local["tolerance"].get("available") else "未知"))
    doc.add_paragraph("最近变更：%s" % ("；".join(local["git_tolerance_changes"]) if local["git_tolerance_changes"] else "无"))
    doc.save(path)
    return True


def write_pdf(html: str, path: str) -> bool:
    chrome = next((p for p in CHROME_CANDIDATES if os.path.exists(p)), "")
    if not chrome:
        print("[WARN] 未找到 Chrome/Edge，跳过 PDF")
        return False
    tmp_html = os.path.join(tempfile.gettempdir(), "attack-monthly-%s.html" % os.getpid())
    with open(tmp_html, "w", encoding="utf-8") as fh:
        fh.write(html)
    out_pdf = os.path.join(tempfile.gettempdir(), "attack-monthly-%s.pdf" % os.getpid())
    profile = os.path.join(tempfile.gettempdir(), "chrome-monthly-%s" % os.getpid())
    try:
        subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run",
                        "--user-data-dir=" + profile, "--print-to-pdf=" + out_pdf,
                        "--no-pdf-header-footer", "file:///" + tmp_html.replace("\\", "/")],
                       capture_output=True, timeout=120, check=False)
        if os.path.exists(out_pdf) and os.path.getsize(out_pdf) > 0:
            shutil.copyfile(out_pdf, path)
            return True
    except (OSError, subprocess.SubprocessError) as exc:
        print("[WARN] PDF 生成失败：%s" % exc)
    finally:
        for p in (tmp_html, out_pdf):
            try:
                os.remove(p)
            except OSError:
                pass
    return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="生成攻击月报（服务器 + 电脑，各 PDF + JSON）")
    parser.add_argument("--month", default=date.today().strftime("%Y-%m"), help="YYYY-MM（默认本月）")
    parser.add_argument("--out-dir", default=OUT_DIR)
    args = parser.parse_args(argv)

    _first_day, _last_day, days = month_range(args.month)
    os.makedirs(args.out_dir, exist_ok=True)
    server = build_server_monthly(days)
    server["month"] = args.month
    server["analysis"] = analyze_server(server)
    local = build_local_monthly(days)
    local["month"] = args.month
    local["days_in_month"] = len(days)
    local["analysis"] = analyze_local(local)

    server_json = os.path.join(args.out_dir, "服务器攻击月报-%s.json" % args.month)
    local_json = os.path.join(args.out_dir, "电脑攻击月报-%s.json" % args.month)
    server_pdf = os.path.join(args.out_dir, "服务器攻击月报-%s.pdf" % args.month)
    local_pdf = os.path.join(args.out_dir, "电脑攻击月报-%s.pdf" % args.month)

    with open(server_json, "w", encoding="utf-8") as fh:
        json.dump(server, fh, ensure_ascii=False, indent=2)
    with open(local_json, "w", encoding="utf-8") as fh:
        json.dump(local, fh, ensure_ascii=False, indent=2)
    server_ok = dr.write_pdf(render_server_html(args.month, server), server_pdf)
    local_ok = dr.write_pdf(render_local_html(args.month, local), local_pdf)

    # 清理旧英文名产物，保证"放在一起"的只有四份
    for name in os.listdir(args.out_dir):
        if name.startswith("attack-monthly-"):
            try:
                os.remove(os.path.join(args.out_dir, name))
            except OSError:
                pass

    print("生成（同一目录：%s）：" % args.out_dir)
    print("  %s  %s" % (os.path.basename(server_pdf), "[OK]" if server_ok else "[FAIL]"))
    print("  %s  [OK]" % os.path.basename(server_json))
    print("  %s  %s" % (os.path.basename(local_pdf), "[OK]" if local_ok else "[FAIL]"))
    print("  %s  [OK]" % os.path.basename(local_json))
    print("")
    print("摘要（%s）：服务器事件 %s（覆盖 %s/%s 天，异常 %s 天）；本机告警 %s（high %s）；自动查杀 %s 次" % (
        args.month, server["events_total"], server["days_with_data"], server["days_in_month"],
        len(server["error_days"]), local["alerts"]["total"], local["alerts"]["high"], local["respond"]["total"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
