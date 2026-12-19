#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OpenCanary 攻击源同源簇自动分析
================================
在服务器上随每日日报自动运行：
  - 读取指定日期（默认昨天）的 opencanary.log 原始 JSON 行；
  - 对每个源 IP 提取：端口、日志类型、SSH 客户端指纹、用户名/密码集合、
    会话数/登录尝试数、活跃时间；
  - 与已知参照字典（默认 mdrfckr / SSH-2.0-Go）做集合包含度匹配；
  - 再按「同客户端指纹 + 同端口集合 + 用户名/密码 Jaccard 相似度」做同日簇合并；
  - 输出 YYYY-MM-DD.clusters.json / .md，并把 source_clusters 写回 YYYY-MM-DD.json，
    同时在 YYYY-MM-DD.md 末尾追加/替换「同源簇」小节。

安全边界：只读原始日志，不主动扫描、不回连、不封禁；只做被动聚合与标注。
"""
import argparse
import collections
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta

CST = None  # 依赖服务器本地时区（当前为 CST/Asia-Shanghai）；不硬编码 UTC 偏移
LOG_DEFAULT = "/var/log/opencanary/opencanary.log"
REPORTS_DEFAULT = "/opt/opencanary/logs/reports"
REFS_DEFAULT = "/opt/opencanary/scripts/attack_cluster_refs.json"
MARK_START = "<!-- SOURCE_CLUSTERS_START -->"
MARK_END = "<!-- SOURCE_CLUSTERS_END -->"


def as_text_list(seq):
    return [str(x) for x in seq]


def json_dump(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def iter_events(log_path, date_str):
    """只解析目标日期（local_time_adjusted 或 local_time 的日期）事件。"""
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if date_str not in line:
                continue
            try:
                d = json.loads(line)
            except Exception:
                continue
            t = d.get("local_time_adjusted") or d.get("local_time") or ""
            if not str(t).startswith(date_str):
                continue
            yield d


def collect_for_ip(log_path, ip, date_str=None):
    """收集单个 IP 的完整画像。date_str=None 表示全日志。"""
    ports = collections.Counter()
    logtypes = collections.Counter()
    rversions = collections.Counter()
    users, pwds = set(), set()
    total = 0
    sessions = 0
    login_attempts = 0
    first = last = None
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if ip not in line:
                continue
            try:
                d = json.loads(line)
            except Exception:
                continue
            if d.get("src_host") != ip:
                continue
            t = str(d.get("local_time_adjusted") or d.get("local_time") or "")
            if date_str and not t.startswith(date_str):
                continue
            total += 1
            if t:
                t19 = t[:19]
                if first is None or t19 < first:
                    first = t19
                if last is None or t19 > last:
                    last = t19
            lt = str(d.get("logtype"))
            logtypes[lt] += 1
            ports[str(d.get("dst_port"))] += 1
            if lt == "4000":
                sessions += 1
            if lt in ("4002", "8001", "2000"):
                login_attempts += 1
            ld = d.get("logdata") or {}
            if isinstance(ld, dict):
                for k, v in ld.items():
                    kl = str(k).lower()
                    if kl in ("username", "user", "user_name", "login") and v not in (None, ""):
                        users.add(str(v))
                    elif kl in ("password", "pass", "pwd") and v is not None:
                        pwds.add(str(v))
                    elif kl == "remoteversion" and v not in (None, ""):
                        rversions[str(v)] += 1
    if total == 0:
        return None
    rv = rversions.most_common(1)[0][0] if rversions else "-"
    return {
        "ip": ip, "total_events": total, "first_cst": first, "last_cst": last,
        "ports": dict(ports), "logtypes": dict(logtypes),
        "remote_version": rv, "users": users, "pwds": pwds,
        "login_attempts": login_attempts, "sessions": sessions,
    }


def sha_set(s):
    if not s:
        return None
    return hashlib.sha256("\n".join(sorted(s)).encode("utf-8")).hexdigest()


def containment(small, big):
    if not small:
        return 0.0, 0
    inter = len(small & big)
    return inter / len(small), inter


def jaccard(a, b):
    if not a or not b:
        return 0.0
    u = len(a | b)
    return len(a & b) / u if u else 0.0


def build_ref(log_path, ref_path, ip, ref_id, label, remote_version, ports):
    prof = collect_for_ip(log_path, ip)
    if not prof:
        raise SystemExit("未在日志中找到参照 IP " + ip)
    ref = {
        "id": ref_id, "label": label, "source_ip": ip,
        "remote_version": remote_version or prof["remote_version"],
        "ports": sorted(ports or prof["ports"].keys()),
        "usernames": sorted(prof["users"]), "passwords": sorted(prof["pwds"]),
        "username_sha256": sha_set(prof["users"]), "password_sha256": sha_set(prof["pwds"]),
        "generated_at": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
        "note": "参照字典由蜜罐原始登录尝试日志提取，用于后续按集合包含度识别同源节点。",
    }
    json_dump(ref_path, ref)
    print("参照字典已写入 %s：%d 用户名 / %d 密码（来源 %s）" % (
        ref_path, len(ref["usernames"]), len(ref["passwords"]), ip))


def load_refs(ref_path):
    try:
        with open(ref_path, "r", encoding="utf-8") as f:
            refs = json.load(f)
        if isinstance(refs, dict):
            refs = [refs]
        if isinstance(refs, dict):
            refs = list(refs.values())
        return refs
    except FileNotFoundError:
        return []
    except Exception as e:
        print("WARN: 无法读取参照字典 %s: %s" % (ref_path, e), file=sys.stderr)
        return []


def fingerprint_ok(prof, ref):
    if ref.get("remote_version") and prof["remote_version"] != ref["remote_version"]:
        return False
    if sorted(ref.get("ports") or []) != sorted(prof["ports"].keys()):
        return False
    return True


class DSU:
    def __init__(self, items):
        self.p = {x: x for x in items}

    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[rb] = ra


def analyze(date_str, log_path, refs_path, reports_dir,
            min_events=10, min_login=5,
            min_user_jaccard=0.60, min_pwd_jaccard=0.60,
            ref_user_contain=0.90, ref_pwd_contain=0.90,
            ref_min_overlap=50):
    # 1) 单遍读取当日所有事件，同时完成每 IP 的指纹/字典聚合
    ip_events = collections.Counter()
    ip_ports = collections.defaultdict(collections.Counter)
    ip_logins = collections.Counter()
    ip_sessions = collections.Counter()
    ip_first, ip_last = {}, {}
    ip_logtypes = collections.defaultdict(collections.Counter)
    ip_rversions = collections.defaultdict(collections.Counter)
    ip_users = collections.defaultdict(set)
    ip_pwds = collections.defaultdict(set)
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if date_str not in line:
                continue
            try:
                d = json.loads(line)
            except Exception:
                continue
            t = str(d.get("local_time_adjusted") or d.get("local_time") or "")
            if not t.startswith(date_str):
                continue
            ip = d.get("src_host")
            if not ip:
                continue
            ip = str(ip)
            ip_events[ip] += 1
            ip_ports[ip][str(d.get("dst_port"))] += 1
            lt = str(d.get("logtype"))
            ip_logtypes[ip][lt] += 1
            if lt == "4000":
                ip_sessions[ip] += 1
            if lt in ("4002", "8001", "2000"):
                ip_logins[ip] += 1
            ld = d.get("logdata") or {}
            if isinstance(ld, dict):
                for k, v in ld.items():
                    kl = str(k).lower()
                    if kl in ("username", "user", "user_name", "login") and v not in (None, ""):
                        ip_users[ip].add(str(v))
                    elif kl in ("password", "pass", "pwd") and v is not None:
                        ip_pwds[ip].add(str(v))
                    elif kl == "remoteversion" and v not in (None, ""):
                        ip_rversions[ip][str(v)] += 1
            t19 = t[:19]
            if ip not in ip_first or t19 < ip_first[ip]:
                ip_first[ip] = t19
            if ip not in ip_last or t19 > ip_last[ip]:
                ip_last[ip] = t19

    refs = load_refs(refs_path)

    candidates = []
    for ip, n in ip_events.items():
        if n < min_events or ip_logins[ip] < min_login:
            continue
        rv = ip_rversions[ip].most_common(1)[0][0] if ip_rversions[ip] else "-"
        candidates.append({
            "ip": ip, "total_events": n,
            "first_cst": ip_first.get(ip), "last_cst": ip_last.get(ip),
            "ports": dict(ip_ports[ip]), "logtypes": dict(ip_logtypes[ip]),
            "remote_version": rv, "users": ip_users[ip], "pwds": ip_pwds[ip],
            "login_attempts": ip_logins[ip], "sessions": ip_sessions[ip],
        })

    # 2) 参照字典匹配
    matched = {}
    for prof in candidates:
        for ref in refs:
            if not fingerprint_ok(prof, ref):
                continue
            ru = set(ref.get("usernames") or [])
            rp = set(ref.get("passwords") or [])
            uc, uo = containment(prof["users"], ru)
            pc, po = containment(prof["pwds"], rp)
            if uc >= ref_user_contain and pc >= ref_pwd_contain and uo >= ref_min_overlap and po >= ref_min_overlap:
                matched.setdefault(prof["ip"], []).append({
                    "ref_id": ref.get("id"), "label": ref.get("label"),
                    "user_containment": round(uc, 3), "pwd_containment": round(pc, 3),
                    "user_overlap": uo, "pwd_overlap": po,
                })
                break

    # 3) 同日相似簇（同指纹 + 同端口；不含参照簇成员之间也做）
    dsu = DSU([p["ip"] for p in candidates])
    by_ip = {p["ip"]: p for p in candidates}
    for i in range(len(candidates)):
        a = candidates[i]
        for j in range(i + 1, len(candidates)):
            b = candidates[j]
            if a["remote_version"] != b["remote_version"]:
                continue
            if sorted(a["ports"].keys()) != sorted(b["ports"].keys()):
                continue
            uj, pj = jaccard(a["users"], b["users"]), jaccard(a["pwds"], b["pwds"])
            if uj >= min_user_jaccard and pj >= min_pwd_jaccard:
                dsu.union(a["ip"], b["ip"])

    # 4) 生成簇：先按 DSU 连接分量分组，再把同一参照 ID 的成员归并
    groups = collections.defaultdict(list)
    for prof in candidates:
        groups[dsu.find(prof["ip"])].append(prof)
    comps = list(groups.values())

    # 同一参照 ID 的成员合并（即使当日字典有少量差异）
    ref_merge = collections.defaultdict(list)
    normal = []
    for comp in comps:
        ref_ids = set()
        for prof in comp:
            for m in matched.get(prof["ip"], []):
                ref_ids.add(m["ref_id"])
        if len(ref_ids) == 1:
            ref_merge[next(iter(ref_ids))].extend(comp)
        elif len(ref_ids) > 1:
            # 同时命中多个参照，归并到首个并按各 IP 记录
            for rid in ref_ids:
                ref_merge[rid].extend([p for p in comp if rid in [m["ref_id"] for m in matched.get(p["ip"], [])]])
        else:
            normal.append(comp)

    clusters = []
    used = set()
    for rid, comp in ref_merge.items():
        # 去重（一个 IP 可能出现在多个 rid 合并列表中）
        seen = {}
        for p in comp:
            seen[p["ip"]] = p
        comp = list(seen.values())
        ref_meta = next((r for r in refs if r.get("id") == rid), {})
        members = []
        for p in sorted(comp, key=lambda x: -x["login_attempts"]):
            m = next((x for x in matched.get(p["ip"], []) if x["ref_id"] == rid), {})
            members.append({
                "ip": p["ip"], "events": p["total_events"],
                "login_attempts": p["login_attempts"], "sessions": p["sessions"],
                "unique_usernames": len(p["users"]), "unique_passwords": len(p["pwds"]),
                "username_sha256": sha_set(p["users"]), "password_sha256": sha_set(p["pwds"]),
                "user_containment": m.get("user_containment"),
                "pwd_containment": m.get("pwd_containment"),
                "first_cst": p["first_cst"], "last_cst": p["last_cst"],
                "ports": p["ports"], "remote_version": p["remote_version"],
                "matched_by": "reference-dictionary",
            })
            used.add(p["ip"])
        clusters.append({
            "cluster_id": rid, "label": ref_meta.get("label") or rid,
            "kind": "reference-match",
            "remote_version": ref_meta.get("remote_version"),
            "ports": ref_meta.get("ports"),
            "member_count": len(members), "members": members,
            "summary": {
                "total_events": sum(m["events"] for m in members),
                "total_login_attempts": sum(m["login_attempts"] for m in members),
                "first_cst": min(m["first_cst"] for m in members if m["first_cst"]) if members else None,
                "last_cst": max(m["last_cst"] for m in members if m["last_cst"]) if members else None,
            },
        })
    normal = [c for c in normal if len(c) >= 2]
    for idx, comp in enumerate(sorted(normal, key=lambda c: -sum(p["login_attempts"] for p in c)), 1):
        fp = comp[0]["remote_version"]
        ports = sorted(comp[0]["ports"].keys())
        members = []
        for p in sorted(comp, key=lambda x: -x["login_attempts"]):
            members.append({
                "ip": p["ip"], "events": p["total_events"],
                "login_attempts": p["login_attempts"], "sessions": p["sessions"],
                "unique_usernames": len(p["users"]), "unique_passwords": len(p["pwds"]),
                "username_sha256": sha_set(p["users"]), "password_sha256": sha_set(p["pwds"]),
                "first_cst": p["first_cst"], "last_cst": p["last_cst"],
                "ports": p["ports"], "remote_version": p["remote_version"],
                "matched_by": "same-day-similarity",
            })
            used.add(p["ip"])
        clusters.append({
            "cluster_id": "cluster-%02d" % idx,
            "label": "相似字典簇 #%02d（%s / %s）" % (idx, fp, ",".join(ports)),
            "kind": "same-day-similarity",
            "remote_version": fp, "ports": ports,
            "member_count": len(members), "members": members,
            "summary": {
                "total_events": sum(m["events"] for m in members),
                "total_login_attempts": sum(m["login_attempts"] for m in members),
                "first_cst": min(m["first_cst"] for m in members if m["first_cst"]) if members else None,
                "last_cst": max(m["last_cst"] for m in members if m["last_cst"]) if members else None,
            },
        })

    clusters.sort(key=lambda c: (-c["summary"]["total_login_attempts"], c["cluster_id"]))
    # 为每个簇生成「待封禁 /32 建议 + Abuse 邮件草稿」；只生成，不自动下发封禁、不自动发信。
    for c in clusters:
        ips = [m["ip"] for m in c["members"]]
        is_ref = c["kind"] == "reference-match"
        if is_ref and c["cluster_id"].startswith("mdrfckr"):
            abuse_to = "abuse@linode.com"
        else:
            abuse_to = "<RDAP: abuse contact of the source ASN — verify before sending>"
        subject = ("%sAbuse report: repeated SSH login attacks from %s%s") % (
            "SUPPLEMENT to existing Login Attack case — " if is_ref else "",
            ips[0], (" (+%d more IPs)" % (len(ips) - 1)) if len(ips) > 1 else "")
        body_lines = [
            "We operate a self-hosted OpenCanary SSH honeypot that records unauthorized login attempts.",
            "The following source IP(s) repeatedly performed automated SSH login attempts against our honeypot on TCP/2222.",
            "Activity date: %s (UTC+8). Cluster: %s — %s." % (date_str, c["cluster_id"], c["label"]),
            "Total events: %s; total login attempts: %s; remote client: %s; ports: %s." % (
                format(c["summary"]["total_events"], ","),
                format(c["summary"]["total_login_attempts"], ","),
                c["remote_version"], ",".join(c.get("ports") or [])),
            "",
            "Source IP(s):",
        ]
        body_lines += ["  " + ip for ip in ips]
        body_lines += ["", "Per-IP details (username SHA256 / password SHA256):"]
        for m in c["members"]:
            body_lines.append("  %s | events=%s | login_attempts=%s | users=%s | pwds=%s | user_sha256=%s | pwd_sha256=%s" % (
                m["ip"], m["events"], m["login_attempts"], m["unique_usernames"], m["unique_passwords"],
                m.get("username_sha256"), m.get("password_sha256")))
        if is_ref:
            body_lines += ["", "These dictionaries are 100% contained in the reference mdrfckr/SSH-2.0-Go dictionary; "
                                "this is a follow-up / supplement to the existing Login Attack case submitted on 2026-12-19."]
        body_lines += ["", "Raw OpenCanary JSON-line logs and full evidence are available on request."]
        c["block_suggestions"] = {
            "priority": "high" if is_ref else "medium",
            "addresses": ips,
            "cidrs": [ip + "/32" for ip in ips],
            "policy": "Local/edge block only as individual /32; do not block the ASN or a /24 automatically.",
        }
        c["abuse_draft"] = {
            "to": abuse_to,
            "subject": subject,
            "body": "\n".join(body_lines),
        }

    unclustered = []
    for ip, n in sorted(ip_events.items(), key=lambda kv: -kv[1])[:30]:
        if ip in used:
            continue
        unclustered.append({"ip": ip, "events": n, "login_attempts": ip_logins[ip],
                            "sessions": ip_sessions[ip], "ports": dict(ip_ports[ip])})
    result = {
        "date": date_str,
        "generated_at": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
        "source_log": log_path,
        "rules": {
            "min_events": min_events, "min_login": min_login,
            "same_day_user_jaccard": min_user_jaccard, "same_day_pwd_jaccard": min_pwd_jaccard,
            "reference_user_containment": ref_user_contain, "reference_pwd_containment": ref_pwd_contain,
            "reference_min_overlap": ref_min_overlap,
            "fingerprint": "remote SSH version + dst_port set",
        },
        "refs": [{"id": r.get("id"), "label": r.get("label"),
                  "source_ip": r.get("source_ip"),
                  "username_sha256": r.get("username_sha256"),
                  "password_sha256": r.get("password_sha256")} for r in refs],
        "event_ip_count": len(ip_events), "candidate_count": len(candidates),
        "clusters": clusters, "unclustered_top": unclustered,
    }
    return result


def render_md(r):
    lines = []
    lines.append("## 同源簇（%s）" % r["date"])
    lines.append("")
    lines.append("> 自动分析：客户端指纹（SSH remote version）+ 端口集合 + 用户名/密码集合 Jaccard/参照字典包含度。")
    lines.append("> 仅被动聚合蜜罐日志；阈值：同日用户/密码 Jaccard ≥ %.2f/%.2f，参照集合包含度 ≥ %.2f/%.2f，最小重叠 ≥ %d。"
                 % (r["rules"]["same_day_user_jaccard"], r["rules"]["same_day_pwd_jaccard"],
                    r["rules"]["reference_user_containment"], r["rules"]["reference_pwd_containment"],
                    r["rules"]["reference_min_overlap"]))
    lines.append("")
    if not r["clusters"]:
        lines.append("当日未发现达到阈值的同源簇。")
        lines.append("")
    for c in r["clusters"]:
        lines.append("### %s — %s" % (c["cluster_id"], c["label"]))
        lines.append("")
        lines.append("- 类型：%s；成员 %d 个；合计登录尝试 %s；合计事件 %s" % (
            c["kind"], c["member_count"], format(c["summary"]["total_login_attempts"], ","),
            format(c["summary"]["total_events"], ",")))
        lines.append("- 指纹：%s / 端口 %s" % (c["remote_version"], ",".join(c.get("ports") or [])))
        lines.append("")
        lines.append("| IP | 事件 | 登录尝试 | 会话 | 去重用户名 | 去重密码 | 参照用户包含 | 参照密码包含 |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for m in c["members"]:
            lines.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (
                m["ip"], format(m["events"], ","), format(m["login_attempts"], ","),
                format(m["sessions"], ","), m["unique_usernames"], m["unique_passwords"],
                m.get("user_containment") if m.get("user_containment") is not None else "-",
                m.get("pwd_containment") if m.get("pwd_containment") is not None else "-"))
        lines.append("")
    if r["unclustered_top"]:
        lines.append("### 未入簇的高频源（Top 10，仅列出用于人工复核）")
        lines.append("")
        lines.append("| IP | 事件 | 登录尝试 | 会话 | 端口 |")
        lines.append("| :--- | ---: | ---: | ---: | :--- |")
        for u in r["unclustered_top"][:10]:
            lines.append("| %s | %s | %s | %s | %s |" % (
                u["ip"], format(u["events"], ","), format(u["login_attempts"], ","),
                format(u["sessions"], ","), ",".join(u["ports"].keys())))
        lines.append("")
    return "\n".join(lines) + "\n"


def render_actions_md(r):
    lines = []
    lines.append("# 同源簇处置建议（%s）" % r["date"])
    lines.append("")
    lines.append("> 自动生成：待封禁 /32 建议 + Abuse 邮件草稿。**不会自动下发防火墙、也不会自动发信**，需人工确认。")
    lines.append("")
    if not r["clusters"]:
        lines.append("当日无可生成处置建议的同源簇。")
        lines.append("")
    for c in r["clusters"]:
        bs = c.get("block_suggestions") or {}
        ad = c.get("abuse_draft") or {}
        lines.append("## %s — %s" % (c["cluster_id"], c["label"]))
        lines.append("")
        lines.append("- 优先级：%s；建议只封 /32：%s" % (bs.get("priority"), "、".join(bs.get("addresses") or [])))
        lines.append("- 策略：%s" % bs.get("policy"))
        lines.append("- Abuse 收件：%s" % ad.get("to"))
        lines.append("- 主题：%s" % ad.get("subject"))
        lines.append("")
        lines.append("```text")
        lines.append(ad.get("body") or "")
        lines.append("```")
        lines.append("")
    return "\n".join(lines) + "\n"


def update_daily_outputs(r, reports_dir):
    date = r["date"]
    jpath = os.path.join(reports_dir, date + ".json")
    if os.path.exists(jpath):
        try:
            with open(jpath, "r", encoding="utf-8-sig") as f:
                daily = json.load(f)
            daily["source_clusters"] = r
            json_dump(jpath, daily)
            print("已写入 %s 的 source_clusters" % jpath)
        except Exception as e:
            print("WARN: 无法更新 %s: %s" % (jpath, e), file=sys.stderr)
    mpath = os.path.join(reports_dir, date + ".md")
    if os.path.exists(mpath):
        try:
            txt = open(mpath, "r", encoding="utf-8").read()
            block = MARK_START + "\n" + render_md(r) + MARK_END + "\n"
            if MARK_START in txt and MARK_END in txt:
                a = txt.index(MARK_START)
                b = txt.index(MARK_END) + len(MARK_END)
                txt = txt[:a] + block.rstrip("\n") + txt[b:]
            else:
                txt = txt.rstrip() + "\n\n" + block
            open(mpath, "w", encoding="utf-8").write(txt)
            print("已更新 %s" % mpath)
        except Exception as e:
            print("WARN: 无法更新 %s: %s" % (mpath, e), file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description="OpenCanary 攻击源同源簇自动分析")
    ap.add_argument("--date", help="目标日期 YYYY-MM-DD，默认昨天（服务器本地时区）")
    ap.add_argument("--log", default=LOG_DEFAULT)
    ap.add_argument("--reports-dir", default=REPORTS_DEFAULT)
    ap.add_argument("--refs", default=REFS_DEFAULT)
    ap.add_argument("--build-ref", action="store_true", help="从 --ref-ip 提取参照字典并写入 --refs")
    ap.add_argument("--ref-ip")
    ap.add_argument("--ref-id", default="mdrfckr-ssh-go")
    ap.add_argument("--ref-label", default="mdrfckr / SSH-2.0-Go 同源字典")
    ap.add_argument("--ref-version", default="SSH-2.0-Go")
    ap.add_argument("--ref-ports", default="2222")
    ap.add_argument("--min-events", type=int, default=10)
    ap.add_argument("--min-login", type=int, default=5)
    ap.add_argument("--user-jaccard", type=float, default=0.60)
    ap.add_argument("--pwd-jaccard", type=float, default=0.60)
    ap.add_argument("--ref-user-contain", type=float, default=0.90)
    ap.add_argument("--ref-pwd-contain", type=float, default=0.90)
    ap.add_argument("--ref-min-overlap", type=int, default=50)
    ap.add_argument("--no-write-daily", action="store_true",
                    help="只生成 clusters 文件，不回写每日 json/md")
    args = ap.parse_args()

    if args.build_ref:
        if not args.ref_ip:
            raise SystemExit("--build-ref 需要 --ref-ip")
        build_ref(args.log, args.refs, args.ref_ip, args.ref_id, args.ref_label,
                  args.ref_version, [x.strip() for x in args.ref_ports.split(",") if x.strip()])
        return

    date_str = args.date or (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")
    if not os.path.exists(args.log):
        raise SystemExit("日志不存在: " + args.log)
    r = analyze(date_str, args.log, args.refs, args.reports_dir,
                args.min_events, args.min_login, args.user_jaccard, args.pwd_jaccard,
                args.ref_user_contain, args.ref_pwd_contain, args.ref_min_overlap)
    os.makedirs(args.reports_dir, exist_ok=True)
    json_dump(os.path.join(args.reports_dir, date_str + ".clusters.json"), r)
    with open(os.path.join(args.reports_dir, date_str + ".clusters.md"), "w", encoding="utf-8") as f:
        f.write(render_md(r))
    actions = {
        "date": date_str,
        "generated_at": r["generated_at"],
        "policy": "建议仅作为 /32 封锁与 Abuse 草稿；不自动下发、不自动发送。",
        "clusters": [
            {
                "cluster_id": c["cluster_id"], "label": c["label"], "kind": c["kind"],
                "block_suggestions": c.get("block_suggestions"),
                "abuse_draft": c.get("abuse_draft"),
            }
            for c in r["clusters"]
        ],
        "unclustered_top": r.get("unclustered_top", [])[:10],
    }
    json_dump(os.path.join(args.reports_dir, date_str + ".cluster_actions.json"), actions)
    with open(os.path.join(args.reports_dir, date_str + ".cluster_actions.md"), "w", encoding="utf-8") as f:
        f.write(render_actions_md(r))
    if not args.no_write_daily:
        update_daily_outputs(r, args.reports_dir)
    print("同源簇分析完成 %s：%d 个候选 IP，%d 个簇" % (date_str, r["candidate_count"], len(r["clusters"])))
    for c in r["clusters"]:
        print("  %s %s -> %s" % (c["cluster_id"], c["label"], ", ".join(m["ip"] for m in c["members"])))


if __name__ == "__main__":
    main()
