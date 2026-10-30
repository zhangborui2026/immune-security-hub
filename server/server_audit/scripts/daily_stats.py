#!/usr/bin/env python3
"""蜜罐每日本地统计（P1 本地统计 + P2 飞书文本推送）。

直接读取哈希证据链 security_events.jsonl，按服务器本地日期聚合：
事件总数、独立攻击 IP、IP TOP10、端口/协议分布、事件类型分布、
攻击者高频尝试用户名。输出 JSON（供程序消费）+ Markdown（供阅读）
+ Word 文档（.docx，供人工归档/打印）。

用法：
  python daily_stats.py                 # 统计昨天（供 timer 每日凌晨调用）
  python daily_stats.py --date 2026-10-07
  python daily_stats.py --today --outdir /tmp/reports

注意：服务器本地报告保留完整攻击 IP（运维需要）；
对外发送（AI/报案材料）前必须先经 sanitize.py 脱敏。
"""
import argparse
import json
import os
import sys
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

CHAIN_DIR = os.environ.get("HONEYPOT_LOG_DIR", "/opt/opencanary/logs")
CHAIN_FILE = os.path.join(CHAIN_DIR, "security_events.jsonl")
REPORT_DIR = os.path.join(CHAIN_DIR, "reports")

# 本机部署的四个伪装端口（端口即协议，可靠映射）
PORT_SERVICE = {
    2222: "ssh",
    8021: "ftp",
    8081: "http",
    3306: "mysql",
}

# OpenCanary 事件类型编号（以 opencanary/logger.py 常量为准，未知回退编号）
LOGTYPE_LABELS = {
    1000: "服务启动",
    1001: "内部消息",
    1002: "调试信息",
    1003: "错误",
    2000: "FTP 登录尝试",
    2001: "FTP 认证过程",
    3000: "HTTP GET 请求",
    3001: "HTTP POST 登录尝试",
    3002: "HTTP 未实现方法",
    3003: "HTTP 重定向",
    4000: "SSH 新连接",
    4001: "SSH 版本探测",
    4002: "SSH 登录尝试",
    5000: "SMB 文件打开",
    5001: "SYN 端口扫描",
    5002: "nmap -sS 扫描",
    5003: "nmap NULL 扫描",
    5004: "nmap XMAS 扫描",
    5005: "nmap FIN 扫描",
    6001: "Telnet 登录尝试",
    6002: "Telnet 连接",
    7001: "HTTP 代理登录尝试",
    8001: "MySQL 登录尝试",
    9001: "MSSQL SQL 认证",
    9002: "MSSQL Windows 认证",
    9003: "MySQL 连接建立",
    10001: "TFTP 请求",
    11001: "NTP monlist",
    12001: "VNC 访问",
    13001: "SNMP 指令",
    14001: "RDP 访问",
    15001: "SIP 请求",
    16001: "Git clone 请求",
    17001: "Redis 命令",
    18001: "TCP Banner 连接",
    20001: "MongoDB 登录尝试",
}


def iter_chain(chain_path: str):
    if not os.path.exists(chain_path):
        return
    with open(chain_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except ValueError:
                continue


def _event_date(event: Dict[str, Any]) -> Optional[str]:
    # OpenCanary 的 local_time_adjusted 形如 "2026-10-07 12:45:38.115956"
    ts = event.get("local_time_adjusted") or event.get("local_time") or ""
    ts = str(ts)
    if len(ts) >= 10 and ts[4] == "-" and ts[7] == "-":
        return ts[:10]
    return None


def collect_stats(chain_path: str, target_date: str) -> Dict[str, Any]:
    total = 0
    ips: Counter = Counter()
    ports: Counter = Counter()
    logtypes: Counter = Counter()
    usernames: Counter = Counter()
    first_ts = ""
    last_ts = ""

    for record in iter_chain(chain_path):
        event = record.get("event") or {}
        if event.get("type") == "genesis":
            continue
        if _event_date(event) != target_date:
            continue

        total += 1
        src = event.get("src_host") or "unknown"
        ips[src] += 1

        port = event.get("dst_port")
        if isinstance(port, int):
            ports[port] += 1

        logtype = event.get("logtype")
        if logtype is not None:
            logtypes[int(logtype)] += 1

        logdata = event.get("logdata") or {}
        username = logdata.get("USERNAME")
        if username:
            usernames[str(username)] += 1

        ts = event.get("local_time_adjusted") or ""
        if ts:
            if not first_ts or ts < first_ts:
                first_ts = ts
            if ts > last_ts:
                last_ts = ts

    by_port: Dict[str, Any] = {}
    for port, count in sorted(ports.items(), key=lambda kv: (-kv[1], kv[0])):
        by_port[str(port)] = {
            "service": PORT_SERVICE.get(port, "unknown"),
            "count": count,
        }

    by_logtype: Dict[str, Any] = {}
    for ltype, count in sorted(logtypes.items(), key=lambda kv: (-kv[1], kv[0])):
        by_logtype[str(ltype)] = {
            "label": LOGTYPE_LABELS.get(ltype, f"logtype {ltype}"),
            "count": count,
        }

    return {
        "date": target_date,
        "generated_at_utc": datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        "total_events": total,
        "unique_ips": len(ips),
        "first_event": first_ts or None,
        "last_event": last_ts or None,
        "top_ips": [{"ip": ip, "count": count} for ip, count in ips.most_common(10)],
        "by_port": by_port,
        "by_logtype": by_logtype,
        "top_usernames": [
            {"username": name, "count": count}
            for name, count in usernames.most_common(10)
        ],
    }


def render_markdown(stats: Dict[str, Any]) -> str:
    d = stats["date"]
    lines: List[str] = []
    lines.append(f"# 蜜罐攻击日报 · {d}")
    lines.append("")
    lines.append(f"- 生成时间（UTC）：{stats['generated_at_utc']}")
    lines.append(f"- 事件总数：**{stats['total_events']}**")
    lines.append(f"- 独立攻击 IP：**{stats['unique_ips']}**")
    if stats["first_event"]:
        lines.append(
            f"- 首末事件：{stats['first_event']} ~ {stats['last_event']}"
        )
    lines.append("")

    if stats["total_events"] == 0:
        lines.append("> 当日无攻击事件。")
        return "\n".join(lines) + "\n"

    lines.append("## 攻击源 IP TOP 10")
    lines.append("")
    lines.append("| 排名 | IP | 次数 |")
    lines.append("| --- | --- | --- |")
    for idx, item in enumerate(stats["top_ips"], start=1):
        lines.append(f"| {idx} | {item['ip']} | {item['count']} |")
    lines.append("")

    lines.append("## 端口 / 协议分布")
    lines.append("")
    lines.append("| 端口 | 伪装服务 | 次数 |")
    lines.append("| --- | --- | --- |")
    for port, info in stats["by_port"].items():
        lines.append(f"| {port} | {info['service']} | {info['count']} |")
    lines.append("")

    lines.append("## 事件类型分布")
    lines.append("")
    lines.append("| 类型 | 说明 | 次数 |")
    lines.append("| --- | --- | --- |")
    for ltype, info in stats["by_logtype"].items():
        lines.append(f"| {ltype} | {info['label']} | {info['count']} |")
    lines.append("")

    if stats["top_usernames"]:
        lines.append("## 攻击者高频尝试用户名 TOP 10")
        lines.append("")
        lines.append("| 排名 | 用户名 | 次数 |")
        lines.append("| --- | --- | --- |")
        for idx, item in enumerate(stats["top_usernames"], start=1):
            lines.append(
                f"| {idx} | {item['username']} | {item['count']} |"
            )
        lines.append("")

    lines.append(
        "> 注：本报告为服务器本地版本，保留完整攻击 IP 用于运维研判；"
        "对外分享前须经脱敏处理。"
    )
    return "\n".join(lines) + "\n"


def render_docx(stats: Dict[str, Any], path: str) -> str:
    """生成与 Markdown 内容一致的 Word 日报。"""
    from docx import Document
    from docx.shared import Pt
    from docx.enum.text import WD_ALIGN_PARAGRAPH

    doc = Document()

    # 标题
    h = doc.add_heading(f"蜜罐攻击日报 · {stats['date']}", level=0)
    h.alignment = WD_ALIGN_PARAGRAPH.CENTER

    # 概要
    meta = doc.add_paragraph()
    meta.add_run(f"生成时间（UTC）：{stats['generated_at_utc']}\n")
    meta.add_run(f"事件总数：{stats['total_events']}\n")
    meta.add_run(f"独立攻击 IP：{stats['unique_ips']}\n")
    if stats["first_event"]:
        meta.add_run(f"首末事件：{stats['first_event']} ~ {stats['last_event']}")

    if stats["total_events"] == 0:
        doc.add_paragraph("当日无攻击事件。")
        doc.save(path)
        return path

    def add_table(title: str, headers: List[str], rows: List[List[str]]):
        doc.add_heading(title, level=1)
        table = doc.add_table(rows=1, cols=len(headers))
        table.style = "Light Grid Accent 1"
        for idx, head in enumerate(headers):
            cell = table.rows[0].cells[idx]
            cell.text = head
            for run in cell.paragraphs[0].runs:
                run.font.bold = True
        for row in rows:
            cells = table.add_row().cells
            for idx, value in enumerate(row):
                cells[idx].text = str(value)

    add_table(
        "攻击源 IP TOP 10",
        ["排名", "IP", "次数"],
        [[str(i), item["ip"], str(item["count"])]
         for i, item in enumerate(stats["top_ips"], start=1)],
    )
    add_table(
        "端口 / 协议分布",
        ["端口", "伪装服务", "次数"],
        [[port, info["service"], str(info["count"])]
         for port, info in stats["by_port"].items()],
    )
    add_table(
        "事件类型分布",
        ["类型", "说明", "次数"],
        [[ltype, info["label"], str(info["count"])]
         for ltype, info in stats["by_logtype"].items()],
    )
    if stats["top_usernames"]:
        add_table(
            "攻击者高频尝试用户名 TOP 10",
            ["排名", "用户名", "次数"],
            [[str(i), item["username"], str(item["count"])]
             for i, item in enumerate(stats["top_usernames"], start=1)],
        )

    note = doc.add_paragraph()
    note_run = note.add_run(
        "注：本报告为服务器本地版本，保留完整攻击 IP 用于运维研判；"
        "对外分享前须经脱敏处理。"
    )
    note_run.font.size = Pt(9)
    note_run.font.italic = True

    doc.save(path)
    return path


def render_push_text(stats: Dict[str, Any]) -> str:
    """构造适合飞书文本推送的精简摘要（移动端易读，不含表格）。"""
    d = stats["date"]
    lines = [f"【蜜罐日报】{d}"]
    lines.append(f"事件总数：{stats['total_events']}    独立 IP：{stats['unique_ips']}")
    if stats["first_event"]:
        lines.append(f"首末事件：{stats['first_event']} ~ {stats['last_event']}")
    if stats["total_events"] == 0:
        lines.append("当日无攻击事件。")
        return "\n".join(lines)
    lines.append("")
    lines.append("攻击源 TOP 5：")
    for i, item in enumerate(stats["top_ips"][:5], 1):
        lines.append(f"{i}. {item['ip']}（{item['count']} 次）")
    lines.append("")
    lines.append("端口分布：")
    for port, info in stats["by_port"].items():
        lines.append(f"· {info['service']}({port})：{info['count']}")
    lines.append("")
    lines.append("事件类型 TOP 5：")
    for ltype, info in list(stats["by_logtype"].items())[:5]:
        lines.append(f"· {info['label']}：{info['count']}")
    return "\n".join(lines)


def push_feishu(text: str) -> bool:
    """复用 weekly_audit 的 webhook 通知；先注入 .env 环境变量再导入。"""
    env_path = "/opt/opencanary/.env"
    with open(env_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip())
    sys.path.insert(0, "/opt/opencanary/scripts")
    import weekly_audit  # noqa: E402
    return weekly_audit._notify_text(text)


def write_reports(stats: Dict[str, Any], outdir: str) -> Tuple[str, str, str]:
    os.makedirs(outdir, mode=0o750, exist_ok=True)
    json_path = os.path.join(outdir, f"{stats['date']}.json")
    md_path = os.path.join(outdir, f"{stats['date']}.md")
    docx_path = os.path.join(outdir, f"{stats['date']}.docx")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(stats, fh, ensure_ascii=False, indent=2)
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(render_markdown(stats))
    render_docx(stats, docx_path)
    return json_path, md_path, docx_path


def main() -> int:
    parser = argparse.ArgumentParser(description="蜜罐每日攻击统计（本地，无 API）")
    parser.add_argument("--date", help="统计日期 YYYY-MM-DD，默认昨天")
    parser.add_argument("--today", action="store_true", help="统计今天")
    parser.add_argument("--chain", default=CHAIN_FILE, help="证据链文件路径")
    parser.add_argument("--outdir", default=REPORT_DIR, help="报告输出目录")
    args = parser.parse_args()

    if args.today:
        target = date.today().isoformat()
    elif args.date:
        target = args.date
    else:
        target = (date.today() - timedelta(days=1)).isoformat()

    stats = collect_stats(args.chain, target)
    json_path, md_path, docx_path = write_reports(stats, args.outdir)
    try:
        push_feishu(render_push_text(stats))
    except Exception as exc:  # noqa: BLE001
        print(f"[push] feishu push failed (ignored): {exc}", file=sys.stderr)
    print(
        f"report for {target}: {stats['total_events']} event(s), "
        f"{stats['unique_ips']} unique IP(s)"
    )
    print(json_path)
    print(md_path)
    print(docx_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
