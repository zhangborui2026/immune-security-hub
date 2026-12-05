# -*- coding: utf-8 -*-
"""电脑（本机）攻击日报生成器（纯标准库）。

把本机 24 小时的安全事件汇总成一份「电脑攻击日报」：
  - 检测告警（C:\\Logs\\Sysmon-Alerts.jsonl）按级别/规则/小时统计
  - 自动查杀动作（C:\\Logs\\AutoRespond.jsonl）
  - 自身加固基线（C:\\Logs\\SelfHardening-*.json 最新一份）
  - 白名单变更（Git 最近一天的提交，可选）
  - 服务器蜜罐日报摘要（读取本地已拉取的 server/攻击日报/<date>.json，可选）

输出：C:\\Logs\\reports\\daily-YYYYMMDD.md 与 .json

用法：
    python tools/DailyReport.py
    python tools/DailyReport.py --date 2026-11-13
    python tools/DailyReport.py --days 7 --out-dir C:\\Logs\\reports
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import Counter
from datetime import date, datetime, timedelta

ALERTS = r"C:\Logs\Sysmon-Alerts.jsonl"
RESPOND = r"C:\Logs\AutoRespond.jsonl"
SELFTEST_DIR = r"C:\Logs"
TOLERANCE = r"C:\Ops\computer\immune-tolerance.json"
SERVER_REPORTS = r"C:\Ops\server\攻击日报"
OUT_DIR = r"C:\Logs\reports"
GIT = r"C:\Tools\Git\cmd\git.exe" if os.path.exists(r"C:\Tools\Git\cmd\git.exe") else "git"


def _parse_ts(value) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                return datetime.strptime(text[:19], fmt)
            except ValueError:
                continue
    return None


def _within(ts: datetime | None, start: datetime, end: datetime) -> bool:
    if ts is None:
        return False
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=datetime.now().astimezone().tzinfo)
    return start <= ts < end


def _read_jsonl(path: str):
    if not os.path.exists(path):
        return []
    rows = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def collect_alerts(start: datetime, end: datetime) -> dict:
    rows = [r for r in _read_jsonl(ALERTS) if _within(_parse_ts(r.get("ts")), start, end)]
    by_level = Counter((r.get("level") or "unknown").lower() for r in rows)
    by_rule = Counter((r.get("rule") or "?") for r in rows)
    by_image = Counter(os.path.basename(str(r.get("image") or "")) for r in rows if r.get("image"))
    by_hour = Counter()
    for r in rows:
        ts = _parse_ts(r.get("ts"))
        if ts is not None:
            by_hour[ts.strftime("%H")] += 1
    return {
        "total": len(rows),
        "by_level": dict(by_level),
        "by_rule": dict(by_rule.most_common(10)),
        "by_image": dict(by_image.most_common(10)),
        "by_hour": dict(sorted(by_hour.items())),
        "high": int(by_level.get("high", 0)),
    }


def collect_respond(start: datetime, end: datetime) -> dict:
    rows = [r for r in _read_jsonl(RESPOND) if _within(_parse_ts(r.get("ts")), start, end)]
    by_result = Counter(str(r.get("result") or "?") for r in rows)
    by_rule = Counter(str(r.get("rule") or "?") for r in rows)
    pending = 0
    pending_path = r"C:\Logs\AutoRespond-pending.json"
    if os.path.exists(pending_path):
        try:
            with open(pending_path, encoding="utf-8-sig") as fh:
                data = json.load(fh)
            pending = len(data) if isinstance(data, list) else 1
        except (OSError, json.JSONDecodeError):
            pending = 0
    return {
        "total": len(rows),
        "by_result": dict(by_result),
        "by_rule": dict(by_rule),
        "pending": pending,
        "recent": rows[-5:],
    }


def latest_hardening() -> dict:
    files = []
    for name in os.listdir(SELFTEST_DIR) if os.path.isdir(SELFTEST_DIR) else []:
        if name.startswith("SelfHardening-") and name.endswith(".json"):
            files.append(os.path.join(SELFTEST_DIR, name))
    if not files:
        return {"available": False}
    path = max(files, key=os.path.getmtime)
    try:
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {"available": False}
    checks = data.get("checks") or []
    fail = [c.get("id") for c in checks if not c.get("pass")]
    return {
        "available": True,
        "time": data.get("time"),
        "verdict": data.get("verdict"),
        "pass": data.get("pass"),
        "fail": data.get("fail"),
        "fail_items": fail,
    }


def tolerance_summary() -> dict:
    if not os.path.exists(TOLERANCE):
        return {"available": False}
    try:
        with open(TOLERANCE, encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {"available": False}
    count = 0
    for cat in (data.get("categories") or {}).values():
        count += len(cat.get("processNames") or [])
    return {"available": True, "process_count": count, "updated": data.get("updated")}


def git_changes(repo: str, since: str) -> list:
    try:
        out = subprocess.run(
            [GIT, "-C", repo, "log", "--since", since, "--pretty=format:%h %s", "--", "computer/immune-tolerance.json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
            check=False,
        )
        return [line for line in (out.stdout or "").splitlines() if line.strip()][:10]
    except (OSError, subprocess.SubprocessError):
        return []


def _server_file(day: date) -> str:
    """返回某个日期对应的服务器日报 JSON 路径（两种布局都兼容）。"""
    candidates = [
        os.path.join(SERVER_REPORTS, day.isoformat() + ".json"),
        os.path.join(SERVER_REPORTS, day.isoformat(), day.isoformat() + ".json"),
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return ""


REQUIRED_SERVER_KEYS = ("date", "total_events", "unique_ips", "top_ips", "by_port")


def _normalize_ports(raw) -> list:
    """by_port 真实结构：{port: {service, count}} → [{port, service, count}]。"""
    result = []
    if not isinstance(raw, dict):
        return result
    for port, info in raw.items():
        if isinstance(info, dict):
            result.append({"port": str(port), "service": info.get("service"), "count": int(info.get("count") or 0)})
        else:
            try:
                result.append({"port": str(port), "service": None, "count": int(info or 0)})
            except (TypeError, ValueError):
                continue
    return sorted(result, key=lambda item: item["count"], reverse=True)


def _normalize_logtypes(raw) -> list:
    """by_logtype 真实结构：{code: {label, count}}。"""
    result = []
    if not isinstance(raw, dict):
        return result
    for code, info in raw.items():
        if isinstance(info, dict):
            result.append({"code": str(code), "label": info.get("label"), "count": int(info.get("count") or 0)})
    return sorted(result, key=lambda item: item["count"], reverse=True)


def _normalize_top_ips(raw) -> list:
    result = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and item.get("ip"):
                result.append({"ip": str(item["ip"]), "count": int(item.get("count") or 0)})
    return result


def load_server_day(day: date) -> dict:
    """读取并解析一天服务器日报；失败时返回结构化错误（不再静默 None）。"""
    path = _server_file(day)
    if not path:
        return {
            "available": False, "status": "missing", "source": "",
            "date": day.isoformat(), "errors": [], "missing": [],
            "message": "当天服务器日报不存在（服务器端未生成或未拉取）",
        }
    _errors, missing = [], []
    try:
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        msg = "JSON 解析失败: %s" % exc
        print("[ERROR] 服务器蜜罐数据解析失败，文件=%s，原因=%s" % (path, msg))
        return {
            "available": False, "status": "error", "source": os.path.basename(path),
            "date": day.isoformat(), "errors": [msg], "missing": [],
            "message": "服务器数据异常（解析失败）",
        }
    if not isinstance(data, dict):
        msg = "顶层不是对象（实际 %s）" % type(data).__name__
        print("[ERROR] 服务器蜜罐数据解析失败，文件=%s，原因=%s" % (path, msg))
        return {
            "available": False, "status": "error", "source": os.path.basename(path),
            "date": day.isoformat(), "errors": [msg], "missing": [],
            "message": "服务器数据异常（结构错误）",
        }
    missing = [k for k in REQUIRED_SERVER_KEYS if k not in data]
    if missing:
        msg = "缺失字段: %s" % ", ".join(missing)
        print("[ERROR] 服务器蜜罐数据解析失败，文件=%s，%s" % (path, msg))
        return {
            "available": False, "status": "error", "source": os.path.basename(path),
            "date": day.isoformat(), "errors": [msg], "missing": missing,
            "message": "服务器数据异常（缺失字段）",
        }
    return {
        "available": True,
        "status": "ok",
        "source": os.path.basename(path),
        "file": path,
        "date": data.get("date") or day.isoformat(),
        "generated_at": data.get("generated_at_utc"),
        "events": int(data.get("total_events") or 0),
        "unique_ips": int(data.get("unique_ips") or 0),
        "top_ips": _normalize_top_ips(data.get("top_ips")),
        "ports": _normalize_ports(data.get("by_port")),
        "logtypes": _normalize_logtypes(data.get("by_logtype")),
        "usernames": data.get("top_usernames") or [],
        "first_event": data.get("first_event"),
        "last_event": data.get("last_event"),
        "errors": [],
        "missing": [],
    }


def server_digest(day: date) -> dict:
    """兼容旧调用：返回当天服务器日报（找不到就返回最新一份，并标注 date 不符）。"""
    digest = load_server_day(day)
    if digest.get("available") or digest.get("status") == "error":
        return digest
    # 当天没有 → 回退到最新一份，但要显式标注"非当天"
    found = []
    if os.path.isdir(SERVER_REPORTS):
        for root, _dirs, files in os.walk(SERVER_REPORTS):
            for name in files:
                if name.endswith(".json") and name != "攻击日报汇总.json":
                    found.append(os.path.join(root, name))
    if not found:
        return digest
    def _date_of(path):
        try:
            return datetime.strptime(os.path.basename(path)[:10], "%Y-%m-%d").date()
        except ValueError:
            return date.min
    latest = max(found, key=lambda p: (_date_of(p), os.path.getmtime(p)))
    latest_day = _date_of(latest) if _date_of(latest) != date.min else day
    fallback = load_server_day(latest_day)
    if fallback.get("available"):
        fallback["stale"] = True
        fallback["requested_date"] = day.isoformat()
        fallback["message"] = "当天服务器日报不存在，回退展示最新一份（%s）" % latest_day.isoformat()
    return fallback


def build_report(target: date, repo: str = r"C:\Ops") -> dict:
    start = datetime.combine(target, datetime.min.time()).astimezone()
    end = start + timedelta(days=1)
    alerts = collect_alerts(start, end)
    respond = collect_respond(start, end)
    hardening = latest_hardening()
    tol = tolerance_summary()
    git_rows = git_changes(repo, start.isoformat())
    server = server_digest(target)
    return {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "date": target.isoformat(),
        "window": {"start": start.isoformat(), "end": end.isoformat()},
        "alerts": alerts,
        "respond": respond,
        "hardening": hardening,
        "tolerance": tol,
        "git_tolerance_changes": git_rows,
        "server_honeypot": server,
    }


def render_html(report: dict) -> str:
    """把日报渲染成 HTML（用于生成 PDF）。"""
    a = report["alerts"]
    r = report["respond"]
    h = report["hardening"]
    t = report["tolerance"]
    s = report["server_honeypot"]
    def table(rows, cols):
        out = ["<table><tr>" + "".join("<th>%s</th>" % {"ip":"来源 IP","count":"事件数","port":"端口","service":"服务","level":"等级","code":"类型码","label":"事件类型","username":"用户名"}.get(c,c) for c in cols) + "</tr>"]
        for item in rows:
            out.append("<tr>" + "".join("<td>%s</td>" % item.get(c) for c in cols) + "</tr>")
        out.append("</table>")
        return "\n".join(out)
    server_html = ""
    if s.get("status") == "ok":
        server_html = table([{"ip": i.get("ip"), "count": i.get("count")} for i in (s.get("top_ips") or [])[:10]], ["ip", "count"])
        if s.get("ports"):
            server_html += table([{"port": p.get("port"), "service": p.get("service"), "count": p.get("count")} for p in s["ports"][:8]], ["port", "service", "count"])
    elif s.get("status") == "error":
        server_html = '<div class="warn">服务器数据异常：%s；缺失字段：%s</div>' % (s.get("message"), ", ".join(s.get("missing") or []))
    else:
        server_html = '<div class="warn">未获取：%s</div>' % (s.get("message") or "当天服务器日报不存在")
    hard_html = "未找到审计结果" if not h.get("available") else "结论 %s（通过 %s / 失败 %s）%s" % (
        h.get("verdict"), h.get("pass"), h.get("fail"),
        ("；未通过项：" + ", ".join(h.get("fail_items") or [])) if h.get("fail_items") else "")
    return """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>电脑攻击日报 %s</title>
<style>@page{size:A4;margin:16mm 14mm}body{font-family:"Microsoft YaHei",sans-serif;font-size:10.5pt;line-height:1.7;color:#2d3748}h1{font-size:24pt;border-bottom:3px solid #C17A45;padding-bottom:6px}h2{font-size:15pt;border-left:6px solid #C17A45;padding-left:10px;margin:18px 0 8px}table{width:100%%;border-collapse:collapse;margin:8px 0 12px;font-size:9pt}td,th{border:1px solid #cbd5e0;padding:5px 7px}th{background:#1F2933;color:#fff}tr:nth-child(even) td{background:#F3EDE4}.warn{background:#FDF3EC;border:1px solid #E0A57F;padding:8px 12px;border-radius:6px}.meta{color:#718096;font-size:9pt}</style></head><body>
<h1>电脑攻击日报 · %s</h1><p class="meta">生成时间：%s　·　窗口：%s ~ %s</p>
<h2>一、本机检测</h2><p>告警总数：<b>%s</b>（high <b>%s</b>）</p>%s
<h2>二、自动查杀</h2><p>处置 %s 次；待确认 %s</p>
<h2>三、自身加固</h2><p>%s</p>
<h2>四、白名单</h2><p>进程条目：%s；最近变更：%s</p>
<h2>五、服务器蜜罐</h2>%s
<h2>六、结论</h2><p>%s</p>
<hr><p class="meta">由 tools/DailyReport.py 生成；原始数据见 C:\\Logs\\*.jsonl。</p></body></html>""" % (
        report["date"], report["date"], report["generated_at"], report["window"]["start"], report["window"]["end"],
        a["total"], a["high"], table([{"level": k, "count": v} for k, v in a["by_level"].items()], ["level", "count"]),
        r["total"], r["pending"], hard_html,
        t.get("process_count") if t.get("available") else "未知",
        "；".join(report["git_tolerance_changes"]) if report["git_tolerance_changes"] else "无",
        server_html,
        "本机今日正常。" if (a["high"] == 0 and r["pending"] == 0) else "存在 high 告警或待确认项，请查看告警明细与 AutoRespond-pending.json。",
    )


def write_pdf(html: str, path: str) -> bool:
    """HTML → PDF（Chrome/Edge headless；轮询等待文件写入，避免 GUI 进程先返回）。"""
    import shutil
    import subprocess
    import tempfile
    import time
    chrome = ""
    for candidate in (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                      r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"):
        if os.path.exists(candidate):
            chrome = candidate
            break
    if not chrome:
        print("[WARN] 未找到 Chrome/Edge，跳过 PDF")
        return False
    tmp_html = os.path.join(tempfile.gettempdir(), "aegis-report-%s.html" % os.getpid())
    out_pdf = os.path.join(tempfile.gettempdir(), "aegis-report-%s.pdf" % os.getpid())
    profile = os.path.join(tempfile.gettempdir(), "chrome-report-%s" % os.getpid())
    with open(tmp_html, "w", encoding="utf-8") as fh:
        fh.write(html)
    try:
        subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run",
                        "--user-data-dir=" + profile, "--print-to-pdf=" + out_pdf,
                        "--no-pdf-header-footer", "file:///" + tmp_html.replace("\\", "/")],
                       capture_output=True, timeout=90, check=False)
        for _ in range(60):
            if os.path.exists(out_pdf) and os.path.getsize(out_pdf) > 0:
                shutil.copyfile(out_pdf, path)
                return True
            time.sleep(0.5)
    except (OSError, subprocess.SubprocessError) as exc:
        print("[WARN] PDF 生成失败：%s" % exc)
    finally:
        for p in (tmp_html, out_pdf):
            try:
                os.remove(p)
            except OSError:
                pass
    return False


def render_markdown(report: dict) -> str:
    a = report["alerts"]
    r = report["respond"]
    h = report["hardening"]
    t = report["tolerance"]
    s = report["server_honeypot"]
    lines = []
    lines.append("# 电脑攻击日报 · %s" % report["date"])
    lines.append("")
    lines.append("- 生成时间：%s" % report["generated_at"])
    lines.append("- 统计窗口：%s ~ %s" % (report["window"]["start"], report["window"]["end"]))
    lines.append("")
    lines.append("## 一、本机检测")
    lines.append("")
    lines.append("| 指标 | 值 |")
    lines.append("| --- | --- |")
    lines.append("| 告警总数 | %d |" % a["total"])
    lines.append("| 其中 high | **%d** |" % a["high"])
    for lvl, cnt in sorted(a["by_level"].items()):
        lines.append("| level=%s | %d |" % (lvl, cnt))
    lines.append("")
    if a["by_rule"]:
        lines.append("### 规则命中")
        lines.append("")
        lines.append("| 规则 | 次数 |")
        lines.append("| --- | --- |")
        for rule, cnt in a["by_rule"].items():
            lines.append("| %s | %d |" % (rule, cnt))
        lines.append("")
    if a["by_image"]:
        lines.append("### 涉及进程 TOP")
        lines.append("")
        lines.append("| 进程 | 次数 |")
        lines.append("| --- | --- |")
        for name, cnt in a["by_image"].items():
            lines.append("| %s | %d |" % (name, cnt))
        lines.append("")
    lines.append("## 二、自动查杀")
    lines.append("")
    lines.append("| 指标 | 值 |")
    lines.append("| --- | --- |")
    lines.append("| 处置事件数 | %d |" % r["total"])
    lines.append("| 待确认 | %d |" % r["pending"])
    for result, cnt in sorted(r["by_result"].items()):
        lines.append("| result=%s | %d |" % (result, cnt))
    lines.append("")
    lines.append("## 三、自身加固")
    lines.append("")
    if h.get("available"):
        lines.append("- 最近一次审计：%s" % h.get("time"))
        lines.append("- 结论：**%s**（通过 %s / 失败 %s）" % (h.get("verdict"), h.get("pass"), h.get("fail")))
        if h.get("fail_items"):
            lines.append("- 未通过项：%s" % ", ".join(h["fail_items"]))
    else:
        lines.append("- 暂未找到 SelfHardening 审计结果（可运行 `computer\\Test-SelfHardening.ps1`）")
    lines.append("")
    lines.append("## 四、白名单")
    lines.append("")
    lines.append("- 白名单进程条目：%s" % (t.get("process_count") if t.get("available") else "未读取"))
    if report["git_tolerance_changes"]:
        lines.append("- 最近变更：")
        for row in report["git_tolerance_changes"]:
            lines.append("  - %s" % row)
    else:
        lines.append("- 最近 1 天无白名单变更（Git 无记录或仓库不可用）")
    lines.append("")
    lines.append("## 五、服务器蜜罐日报（跨主机）")
    lines.append("")
    if s.get("status") == "ok":
        if s.get("stale"):
            lines.append("- 注意：%s" % s.get("message"))
        lines.append("- 数据源：%s（生成于 %s）" % (s.get("source"), s.get("generated_at") or "?"))
        lines.append("- 事件总数：**%s**；独立攻击 IP：**%s**" % (s.get("events"), s.get("unique_ips")))
        if s.get("top_ips"):
            lines.append("- 攻击源 TOP：")
            for item in s["top_ips"][:5]:
                lines.append("  - %s（%s 次）" % (item.get("ip"), item.get("count")))
        if s.get("ports"):
            lines.append("- 端口分布：")
            for item in s["ports"][:6]:
                lines.append("  - %s/%s：%s 次" % (item.get("port"), item.get("service") or "?", item.get("count")))
    elif s.get("status") == "error":
        lines.append("- **服务器数据异常**：%s" % (s.get("message") or "解析失败"))
        if s.get("missing"):
            lines.append("- 缺失字段：%s" % ", ".join(s["missing"]))
        if s.get("errors"):
            for err in s["errors"][:3]:
                lines.append("- 错误：%s" % err)
        lines.append("- 请检查 `server/攻击日报/` 下的 JSON 与 `tools/DailyReport.py` 解析逻辑；原始数据不可用时**不会**伪造数字。")
    else:
        lines.append("- **未获取（当天服务器日报不存在）**：%s" % (s.get("message") or ""))
        lines.append("- 可运行 `server\\scripts\\sync_daily.ps1` 或 scp 拉取后再生成。")
    lines.append("")
    lines.append("## 六、结论建议")
    lines.append("")
    if a["high"] == 0 and r["pending"] == 0:
        lines.append("- 未发现 high 告警、无待确认处置：**本机今日正常**。")
    else:
        lines.append("- 存在 high 告警或待确认项：**请查看 `C:\\Logs\\AutoRespond-pending.json` 与告警明细**。")
    if h.get("fail"):
        lines.append("- 自身加固仍有 %s 项未通过，建议运行 `computer\\Harden-Self.ps1 -Apply`（先看 -DryRun）。" % h["fail"])
    lines.append("")
    lines.append("---")
    lines.append("*由 `tools/DailyReport.py` 生成；原始数据在 `C:\\Logs\\*.jsonl`。*")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="生成电脑攻击日报（本地）")
    parser.add_argument("--date", default="", help="目标日期 YYYY-MM-DD（默认今天）")
    parser.add_argument("--days", type=int, default=1, help="连续天数（默认 1）")
    parser.add_argument("--out-dir", default=OUT_DIR)
    parser.add_argument("--repo", default=r"C:\Ops")
    parser.add_argument("--pdf", action="store_true", help="同时生成 PDF")
    args = parser.parse_args(argv)

    if args.date:
        target = datetime.strptime(args.date, "%Y-%m-%d").date()
    else:
        target = date.today()

    os.makedirs(args.out_dir, exist_ok=True)
    written = []
    for i in range(max(1, args.days)):
        day = target - timedelta(days=i)
        report = build_report(day, repo=args.repo)
        base = os.path.join(args.out_dir, "daily-%s" % day.strftime("%Y%m%d"))
        with open(base + ".json", "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)
        with open(base + ".md", "w", encoding="utf-8") as fh:
            fh.write(render_markdown(report))
        if args.pdf:
            ok = write_pdf(render_html(report), base + ".pdf")
            print("  PDF: %s %s" % (base + ".pdf", "✅" if ok else "❌ 跳过"))
        written.append(base)
        print("生成: %s.md / %s.json" % (base, base))

    print("")
    print("摘要（%s）：" % target.isoformat())
    report = build_report(target, repo=args.repo)
    a = report["alerts"]
    r = report["respond"]
    print("  告警 %d 条（high %d）；自动查杀 %d 次；待确认 %d；服务器日报 %s" % (
        a["total"], a["high"], r["total"], r["pending"],
        "已获取" if report["server_honeypot"].get("available") else "未获取"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
