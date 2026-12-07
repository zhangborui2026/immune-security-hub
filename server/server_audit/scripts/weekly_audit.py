#!/usr/bin/env python3
"""蜜罐每周安全审计（P3）。

每周一 02:00 由 systemd timer 触发：
1. 读取最近 7 天的 daily_stats.json 汇总 + 证据链攻击事件样本；
2. 脱敏后调用 DeepSeek JSON 模式，输出结构化审计报告；
3. 分析建议写入 pending_approval.json（只追加，绝不执行任何变更）；
4. 通过飞书/企业微信 Webhook 发送通知简讯（支持签名校验）。

绝不做：修改 Nginx 配置、iptables/UFW 规则、重启服务、轮换密钥。
"""
import base64
import hashlib
import hmac
import json
import os
import random
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:  # fcntl 仅 Unix 可用；非 Unix（如本地 Windows 跑测试）退化为不加锁
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

# 延迟导入（非标准库，测试时可 mock）
_requests = None

# ── 路径 ──
LOG_DIR = os.environ.get("HONEYPOT_LOG_DIR", "/opt/opencanary/logs")
CHAIN_FILE = os.path.join(LOG_DIR, "security_events.jsonl")
PENDING_FILE = os.environ.get(
    "PENDING_APPROVAL_FILE", "/opt/opencanary/pending_approval.json"
)
PENDING_LOCK = os.path.join(LOG_DIR, ".pending.lock")
AUDIT_HISTORY = os.environ.get(
    "AUDIT_HISTORY_FILE", os.path.join(LOG_DIR, "audit_history.jsonl")
)
REPORTS_DIR = os.path.join(LOG_DIR, "reports")

# ── API ──
API_KEY = os.environ.get("DEEPSEEK_API_KEY", "")
API_URL = (
    os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com").rstrip("/")
    + "/chat/completions"
)
MODEL = os.environ.get("DEEPSEEK_MODEL", "deepseek-chat")
MAX_CALLS_PER_DAY = int(os.environ.get("MAX_API_CALLS_PER_DAY", "50"))
CALL_COUNT_FILE = "/opt/opencanary/.call_count"

# ── Webhook ──
WEBHOOK_URL = os.environ.get("WEBHOOK_URL", "")
WEBHOOK_TYPE = os.environ.get("WEBHOOK_TYPE", "")  # feishu / wecom
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "")  # 飞书签名校验密钥

# ── 审计参数 ──
LOOKBACK_DAYS = int(os.environ.get("AUDIT_LOOKBACK_DAYS", "7"))
SAMPLE_MAX = 150  # 发往 DeepSeek 的事件样本上限

# ── 风险评级合法值 ──
RISK_LEVELS = {"低", "中", "高", "严重"}


def _get_requests():
    """延迟导入 requests，允许模块级 import 不依赖 requests。"""
    global _requests  # noqa: PLW0603 - 延迟导入缓存，避免模块级硬依赖 requests
    if _requests is None:
        import requests as _r

        _requests = _r
    return _requests


# ── 脱敏（复用 P1 sanitize 模块） ──
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
try:
    from sanitize import sanitize_obj
except ImportError:  # pragma: no cover
    # 若 scripts/ 不在 sys.path，尝试绝对路径
    sys.path.insert(0, "/opt/opencanary/scripts")
    from sanitize import sanitize_obj


# ═══════════════════════════════════════════════════════════════
# 数据收集
# ═══════════════════════════════════════════════════════════════


def _parse_ts(ts_str: str) -> Optional[datetime]:
    """解析 local_time_adjusted，容忍微秒、时区后缀。"""
    ts = str(ts_str or "")[:19]  # "YYYY-MM-DD HH:MM:SS"
    if not ts:
        return None
    try:
        return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _brief_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """裁剪事件为字段子集（减少 token），保留攻击画像关键字段。"""
    logdata = event.get("logdata") or {}
    return {
        "ts": event.get("local_time_adjusted"),
        "src": event.get("src_host"),
        "dst_port": event.get("dst_port"),
        "protocol": event.get("protocol"),
        "logtype": event.get("logtype"),
        "username": logdata.get("USERNAME"),
        "password": None,  # 密码暗文：只记有无，不传内容
        "has_password": bool(logdata.get("PASSWORD")),
    }


def _read_daily_stats(reports_dir: str, days: int) -> List[Dict[str, Any]]:
    """读取最近 N 天的 daily_stats.json。"""
    stats_list: List[Dict[str, Any]] = []
    today = datetime.now().date()
    for offset in range(days):
        date_str = (today - timedelta(days=offset)).isoformat()
        path = os.path.join(reports_dir, f"{date_str}.json")
        if not os.path.exists(path):
            continue
        try:
            stats_list.append(json.loads(Path(path).read_text()))
        except (ValueError, OSError):
            continue
    stats_list.sort(key=lambda s: s.get("date", ""))
    return stats_list


def _read_chain_samples(
    chain_path: str, days: int, max_samples: int
) -> Tuple[List[Dict[str, Any]], int, int]:
    """读取证据链中最近 N 天的事件，按天分层抽样。

    返回 (脱敏样本列表, 窗口内原始事件总数, 真实独立源 IP 数)。

    旧实现只取窗口数据集最后 N 条，样本完全落在窗口末尾几小时，
    建议因此总围着最后一两个 IP 打转。这里改为按天分层：
    先对每天做蓄水池抽样（固定种子，可复现），再按天配额取样，
    天与天之间的样本量更均衡，覆盖整周。
    """
    cutoff = datetime.now() - timedelta(days=days)
    if not os.path.exists(chain_path):
        return [], 0, 0

    rng = random.Random(20261207)  # noqa: S311 - 审计抽样需要可复现，非加密用途
    per_day_cap = max(20, max_samples)
    by_day: Dict[str, List[Dict[str, Any]]] = {}
    day_seen: Counter = Counter()
    ips = set()
    total = 0

    with open(chain_path, encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            event = record.get("event") or {}
            if event.get("type") == "genesis":
                continue
            ts = _parse_ts(event.get("local_time_adjusted") or "")
            if ts is None or ts < cutoff:
                continue
            total += 1
            src = event.get("src_host")
            if src:
                ips.add(src)

            day = ts.date().isoformat()
            bucket = by_day.setdefault(day, [])
            day_seen[day] += 1
            brief = _brief_event(event)
            if len(bucket) < per_day_cap:
                bucket.append(brief)
            else:  # 蓄水池抽样：当天已满，等概率替换
                idx = rng.randrange(day_seen[day])
                if idx < per_day_cap:
                    bucket[idx] = brief

    if not by_day:
        return [], 0, len(ips)

    # 按天配额分配：先每天平分，剩余额度给样本更多的天
    ordered_days = sorted(by_day)
    quota = max(1, max_samples // len(ordered_days))
    picked: List[Dict[str, Any]] = []
    spare: List[Dict[str, Any]] = []
    for day in ordered_days:
        bucket = by_day[day]
        take = bucket[:quota]
        picked.extend(take)
        spare.extend(bucket[quota:])

    # 补足到 max_samples（某些天事件太少时会产生余额）
    if len(picked) < max_samples and spare:
        rng.shuffle(spare)
        picked.extend(spare[: max_samples - len(picked)])

    picked.sort(key=lambda e: str(e.get("ts") or ""))

    # 脱敏后才返回（原始数据不出服务器）
    return sanitize_obj(picked), total, len(ips)


def _build_week_summary(
    stats_list: List[Dict[str, Any]],
    total_samples: int,
    unique_ips_all: Optional[int] = None,
) -> dict:
    """汇总每日统计。

    unique_ips_all 由证据链真实去重统计得出。旧实现用 len(all_ips)，
    而 all_ips 只累加了每日 top_ips（每天 10 条），会把独立 IP 数
    低估到几十个（实测真实值为 300 量级），导致趋势判断失真。
    """
    if not stats_list:
        return {
            "days": 0, "total_events": 0,
            "unique_ips_all": unique_ips_all or 0,
            "top_ips": [], "by_port": {}, "by_logtype": {}, "top_usernames": [],
            "event_samples": 0,
        }
    total_events = sum(s.get("total_events", 0) for s in stats_list)
    all_ips: Counter = Counter()
    all_ports: Counter = Counter()
    all_logtypes: Counter = Counter()
    all_users: Counter = Counter()
    for s in stats_list:
        for item in s.get("top_ips", []):
            all_ips[item["ip"]] += item["count"]
        for port, info in (s.get("by_port") or {}).items():
            all_ports[port] += info.get("count", 0)
        for lt, info in (s.get("by_logtype") or {}).items():
            all_logtypes[lt] += info.get("count", 0)
        for item in s.get("top_usernames", []):
            all_users[item["username"]] += item["count"]
    return {
        "days": len(stats_list),
        "total_events": total_events,
        "unique_ips_all": (
            unique_ips_all if unique_ips_all is not None else len(all_ips)
        ),
        "top_ips": [{"ip": ip, "count": c} for ip, c in all_ips.most_common(5)],
        "by_port": dict(all_ports.most_common(6)),
        "by_logtype": dict(all_logtypes.most_common(6)),
        "top_usernames": [{"name": n, "count": c} for n, c in all_users.most_common(5)],
        "event_samples": total_samples,
    }


def gather_week_data() -> Dict[str, Any]:
    """收集最近7天审计数据（脱敏后）。"""
    stats_list = _read_daily_stats(REPORTS_DIR, LOOKBACK_DAYS)
    samples, raw_total, real_ips = _read_chain_samples(
        CHAIN_FILE, LOOKBACK_DAYS, SAMPLE_MAX
    )
    summary = _build_week_summary(stats_list, len(samples), real_ips)
    # 对汇总中的 IP 也做脱敏（仅外发用，不写回）
    summary["top_ips"] = sanitize_obj(summary["top_ips"])
    return {"summary": summary, "samples": samples, "raw_event_count": raw_total}


# ═══════════════════════════════════════════════════════════════
# DeepSeek 调用
# ═══════════════════════════════════════════════════════════════


def can_call() -> bool:
    today = time.strftime("%Y-%m-%d")
    if os.path.exists(CALL_COUNT_FILE):
        data = json.loads(Path(CALL_COUNT_FILE).read_text())
        if data.get("date") == today and data.get("count", 0) >= MAX_CALLS_PER_DAY:
            return False
    return True


def inc_call() -> None:
    today = time.strftime("%Y-%m-%d")
    data = {"date": today, "count": 0}
    if os.path.exists(CALL_COUNT_FILE):
        data = json.loads(Path(CALL_COUNT_FILE).read_text())
        if data.get("date") != today:
            data = {"date": today, "count": 0}
    data["count"] = data.get("count", 0) + 1
    Path(CALL_COUNT_FILE).write_text(json.dumps(data))


AUDIT_SYSTEM_PROMPT = (
    "你是安全审计专家。请以 JSON 格式输出分析结果。"
    "只输出 JSON，不要有任何额外文字。"
)

AUDIT_USER_TEMPLATE = """请分析以下脱敏后的蜜罐日志数据（IP 已降至 /16 粒度）：

## 蜜罐端口身份（最重要的前提，所有判断必须据此展开）
本机是蜜罐节点。下列端口是 OpenCanary 伪造的诱饵，背后没有任何真实服务：
- 2222 = 伪造的 SSH 服务（假的 sshd banner）
- 3306 = 伪造的 MySQL 服务（假的握手包）
- 8021 = 伪造的 FTP 服务
- 8081 = 伪造的 Apache Web 服务（假的 302 跳转页）
- 8090 = 自建的 gitee-mirror 诱饵站点
只有这两个是真实服务：22 = 真实 sshd，且仅 VPN 内网段可达；80 = 真实 nginx。

判定铁律：命中诱饵端口的高频流量是被诱捕的扫描流量，属于采集成果，不是泄露风险。绝不可建议封禁、限速、加白名单、关闭这些端口，也不可建议为其设置口令或访问认证——那样做会直接中断采集。只有真实端口 22 和 80 才允许提出暴露面收敛类建议。

## 本周汇总
窗口：最近 {lookback} 天（{date_from} ~ {date_to}）
证据链捕获事件 {chain_events} 条，独立攻击 IP {unique_ips} 个（全窗口去重统计，非抽样推算）。
日报覆盖 {report_days} 天、合计 {report_events} 条（日报只用于下面的端口/类型/用户名分布）。
端口分布：{ports}
事件类型分布：{logtypes}

## 攻击源 IP TOP 5
{top_ips}

## 高频尝试用户名 TOP 5
{top_usernames}

## 事件样本（共 {sample_count} 条，已脱敏）
{events_json}

输出前请逐条自检，不满足就改到满足为止：
1. 建议若涉及 2222/3306/8021/8081/8090，只能提"增强诱捕、补充记录、调整告警阈值"，禁止提封禁、限速、白名单、关闭。
2. 禁止把诱饵端口写成"数据库暴露""管理端口暴露""Web 服务暴露"，禁止建议为其加口令或认证。
3. category 不得使用 nginx（本机 nginx 只托管 80，当前无问题）。
4. suggestions 最多 2 条，只保留真正需要人工决策的新问题；没有值得报的，就输出空数组。
5. 不得把往周已提过、仍在待批状态的事项换个措辞重复提交。

请输出 JSON：
{{
  "risk_level": "低|中|高|严重",
  "trends": "本周攻击趋势分析（100字内）",
  "anomalies": "发现的异常模式（如多IP协同、慢速扫描、新攻击手法等，100字内，无则写'未发现明显异常'）",
  "suggestions": [
    {{"category": "iptables|opencanary|auth|other", "action": "建议操作（20字内）", "detail": "具体说明（50字内）"}}
  ],
  "raw_analysis": "完整分析文字（200字内）"
}}"""


def build_prompt(data: Dict[str, Any]) -> str:
    summary = data["summary"]
    top_ips_text = json.dumps(summary.get("top_ips", []), ensure_ascii=False)
    top_users_text = json.dumps(
        summary.get("top_usernames", []), ensure_ascii=False
    )
    now = datetime.now()
    start = now - timedelta(days=LOOKBACK_DAYS)
    return AUDIT_USER_TEMPLATE.format(
        lookback=LOOKBACK_DAYS,
        date_from=start.strftime("%Y-%m-%d"),
        date_to=now.strftime("%Y-%m-%d"),
        chain_events=data.get("raw_event_count", summary.get("total_events", 0)),
        report_days=summary.get("days", 0),
        report_events=summary.get("total_events", 0),
        unique_ips=summary.get("unique_ips_all", 0),
        ports=json.dumps(summary.get("by_port", {}), ensure_ascii=False),
        logtypes=json.dumps(summary.get("by_logtype", {}), ensure_ascii=False),
        top_ips=top_ips_text,
        top_usernames=top_users_text,
        sample_count=len(data.get("samples", [])),
        events_json=json.dumps(data.get("samples", []), ensure_ascii=False, indent=2),
    )


def parse_audit_response(text: str) -> Dict[str, Any]:
    """解析 DeepSeek 返回的 JSON。

    容忍 markdown code fence 包裹。
    """
    text = text.strip()
    # 去掉 ```json 包装
    if text.startswith("```"):
        text = "\n".join(text.split("\n")[1:])
    if text.endswith("```"):
        text = "\n".join(text.split("\n")[:-1])
    text = text.strip()
    try:
        result = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"DeepSeek 返回非 JSON: {text[:200]}") from exc
    # 校验字段
    risk = result.get("risk_level", "未知")
    if risk not in RISK_LEVELS:
        risk = "未知"
    return {
        "risk_level": risk,
        "trends": str(result.get("trends", "")),
        "anomalies": str(result.get("anomalies", "")),
        "suggestions": result.get("suggestions") or [],
        "raw_analysis": str(result.get("raw_analysis", "")),
    }


def call_deepseek(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """调用 DeepSeek JSON 模式，返回解析后的审计结果。"""
    if not API_KEY:
        print("DEEPSEEK_API_KEY not set", file=sys.stderr)
        return None
    if not can_call():
        print("Daily API call limit reached", file=sys.stderr)
        return None
    if data["summary"].get("total_events", 0) == 0:
        print("No events this week, skip audit", file=sys.stderr)
        return None

    prompt = build_prompt(data)
    requests = _get_requests()
    try:
        resp = requests.post(
            API_URL,
            headers={
                "Authorization": f"Bearer {API_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "model": MODEL,
                "messages": [
                    {"role": "system", "content": AUDIT_SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                "response_format": {"type": "json_object"},
                "max_tokens": 1024,
            },
            timeout=60,
        )
        resp.raise_for_status()
        text = resp.json()["choices"][0]["message"]["content"]
        inc_call()
        audit = parse_audit_response(text)
        return audit
    except Exception as exc:
        print(f"DeepSeek API error: {exc}", file=sys.stderr)
        return None


# ═══════════════════════════════════════════════════════════════
# 待审批写入（绝不做任何配置更改）
# ═══════════════════════════════════════════════════════════════


def _read_pending(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        return {"version": 1, "updated_at": "", "items": []}
    try:
        return json.loads(Path(path).read_text())
    except ValueError:
        return {"version": 1, "updated_at": "", "items": []}


def _write_pending(path: str, content: Dict[str, Any]) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(content, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _suggestion_key(category: Any, action: Any) -> str:
    """建议去重键：category + 归一化后的 action（去空白与标点）。"""
    cat = str(category or "other").strip().lower()
    act = "".join(ch for ch in str(action or "") if ch.isalnum())
    return f"{cat}|{act}"


def _next_item_seq(items: List[Dict[str, Any]]) -> int:
    """按已有 id 的最大序号 +1 取号，避免删除条目后撞号。"""
    max_seq = 0
    for it in items:
        m = str(it.get("id", ""))
        if m.startswith("pa-"):
            try:
                max_seq = max(max_seq, int(m[3:]))
            except ValueError:
                continue
    return max_seq + 1


def append_pending(
    path: str, audit_result: Dict[str, Any], lock_dir: str
) -> List[Dict[str, Any]]:
    """把审计建议追加进 pending_approval.json（flock 原子化）。

    返回新增的待审批项列表。

    与仍在 pending 的旧建议重复（同 category + 同 action）时跳过，
    避免每周把同一件事换个说法再录一遍。
    """
    os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
    with open(
        os.path.join(lock_dir, ".pending.lock"), "w", encoding="utf-8"
    ) as lock:
        if fcntl is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        pending = _read_pending(path)
        items: List[Dict[str, Any]] = pending.get("items", [])
        next_id = _next_item_seq(items)
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")

        open_keys = {
            _suggestion_key(it.get("category"), it.get("action"))
            for it in items
            if it.get("status") == "pending"
        }

        new_items: List[Dict[str, Any]] = []
        skipped = 0
        for sug in audit_result.get("suggestions", []):
            key = _suggestion_key(sug.get("category"), sug.get("action"))
            if key in open_keys:
                skipped += 1
                continue
            item = {
                "id": f"pa-{next_id:04d}",
                "created_at": now,
                "source": "weekly_audit",
                "status": "pending",
                "risk_level": audit_result.get("risk_level", "未知"),
                "category": sug.get("category", "other"),
                "action": sug.get("action", ""),
                "detail": sug.get("detail", ""),
            }
            items.append(item)
            new_items.append(item)
            open_keys.add(key)
            next_id += 1

        pending["items"] = items
        pending["updated_at"] = now
        _write_pending(path, pending)
    if skipped:
        print(f"  dedup: {skipped} 条建议与待批项重复，已跳过")
    return new_items


# ═══════════════════════════════════════════════════════════════
# Webhook 通知（飞书/企微双兼容，支持飞书签名校验）
# ═══════════════════════════════════════════════════════════════


def _feishu_sign(secret: str) -> Tuple[str, str]:
    """飞书签名校验：返回 (timestamp, sign)。

    公式：timestamp + "\n" + secret → HMAC-SHA256 → Base64。
    """
    timestamp = str(int(time.time()))
    string_to_sign = f"{timestamp}\n{secret}"
    hmac_digest = hmac.new(
        string_to_sign.encode("utf-8"), digestmod=hashlib.sha256
    ).digest()
    sign = base64.b64encode(hmac_digest).decode("utf-8")
    return timestamp, sign


def _notify_text(text: str) -> bool:
    """发送文本通知到配置的 Webhook。

    返回 True 表示发送成功（或不发也没问题）。
    飞书启用签名校验时，自动计算 timestamp + sign 拼接到 URL。
    """
    if not WEBHOOK_URL:
        print("[webhook] skip: WEBHOOK_URL not configured")
        return True
    payload: Dict[str, Any]
    if WEBHOOK_TYPE == "feishu":
        payload = {"msg_type": "text", "content": {"text": text}}
    else:  # wecom (default)
        payload = {"msgtype": "text", "text": {"content": text}}

    url = WEBHOOK_URL
    if WEBHOOK_TYPE == "feishu" and WEBHOOK_SECRET:
        ts, sign = _feishu_sign(WEBHOOK_SECRET)
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}timestamp={ts}&sign={sign}"

    requests = _get_requests()
    try:
        resp = requests.post(
            url,
            headers={"Content-Type": "application/json"},
            json=payload,
            timeout=10,
        )
        # 飞书返回 {"code":0,"msg":"success"}，固化错误仅影响日志，不抛异常
        try:
            body = resp.json()
            if isinstance(body, dict) and body.get("code", -1) != 0:
                print(
                    f"[webhook] feishu error code={body.get('code')} "
                    f"msg={body.get('msg')}",
                    file=sys.stderr,
                )
                return False
        except ValueError:
            pass
        return True
    except Exception as exc:
        print(f"[webhook] send error: {exc}", file=sys.stderr)
        return False


def send_audit_notice(audit: Dict[str, Any], new_items: List[Dict[str, Any]]) -> None:
    """构造审计简讯并通过 webhook 发送。"""
    suggestions_count = len(new_items)
    lines = [
        f"【蜜罐周审计】风险评级：{audit.get('risk_level', '未知')}",
        f"趋势：{audit.get('trends', '')}",
        f"异常：{audit.get('anomalies', '')}",
        f"建议 {suggestions_count} 条已写入 pending_approval.json，请登录服务器审批。",
    ]
    text = "\n".join(lines)
    _notify_text(text)


# ═══════════════════════════════════════════════════════════════
# 审计历史
# ═══════════════════════════════════════════════════════════════


def append_history(
    history_path: str, audit: Dict[str, Any], item_count: int
) -> None:
    history = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "risk_level": audit.get("risk_level"),
        "trends": audit.get("trends"),
        "anomalies": audit.get("anomalies"),
        "suggestions_count": item_count,
    }
    with open(history_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(history, ensure_ascii=False) + "\n")


# ═══════════════════════════════════════════════════════════════
# 主入口
# ═══════════════════════════════════════════════════════════════


def run() -> int:
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] weekly_audit start")
    data = gather_week_data()
    summary = data["summary"]
    print(
        f"  week data: {summary['days']}d, {summary['total_events']} events, "
        f"{summary['unique_ips_all']} IPs, {len(data['samples'])} samples"
    )

    audit = call_deepseek(data)
    if audit is None:
        if summary["total_events"] == 0:
            print("  skip: no events this week")
            return 0
        return 1

    new_items = append_pending(PENDING_FILE, audit, LOG_DIR)
    append_history(AUDIT_HISTORY, audit, len(new_items))

    print(
        f"  risk={audit['risk_level']} suggestions={len(new_items)} "
        f"pending_file={PENDING_FILE}"
    )

    send_audit_notice(audit, new_items)

    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] weekly_audit done")
    return 0


if __name__ == "__main__":
    sys.exit(run())