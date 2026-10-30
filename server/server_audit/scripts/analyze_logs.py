#!/usr/bin/env python3
"""OpenCanary 攻击日志 DeepSeek 分析（P1 升级版）。

数据来源由原始日志改为哈希证据链 security_events.jsonl：
- 链中只含真实攻击事件（内部启动噪声已在入链时过滤）；
- 发往 DeepSeek 的内容必须经 sanitize 脱敏（IP 降至 /16、密钥打码）；
- 本地 analysis.log 只写分析结论与事件数，不回写明文密钥。

systemd timer 每 5 分钟触发；偏移存 .analyze_pos（针对证据链文件）。
每日 API 调用上限 MAX_CALLS_PER_DAY，跨天自动重置。
"""
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import requests  # noqa: E402
from sanitize import sanitize_obj  # noqa: E402

LOG_DIR = os.environ.get("HONEYPOT_LOG_DIR", "/opt/opencanary/logs")
CHAIN_FILE = os.path.join(LOG_DIR, "security_events.jsonl")
ANALYSIS_LOG = "/var/log/opencanary/analysis.log"
STATE_FILE = "/opt/opencanary/.analyze_pos"
API_KEY = os.environ.get("DEEPSEEK_API_KEY", "")
API_URL = (
    os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com").rstrip("/")
    + "/chat/completions"
)
MODEL = os.environ.get("DEEPSEEK_MODEL", "deepseek-chat")
MAX_CALLS_PER_DAY = int(os.environ.get("MAX_API_CALLS_PER_DAY", "50"))
CALL_COUNT_FILE = "/opt/opencanary/.call_count"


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


def read_new_chain_events():
    """从证据链增量读取新增攻击事件，自动跳过创世记录。"""
    pos = 0
    if os.path.exists(STATE_FILE):
        pos = int(Path(STATE_FILE).read_text().strip() or "0")
    if not os.path.exists(CHAIN_FILE):
        return [], 0
    size = os.path.getsize(CHAIN_FILE)
    if size < pos:
        pos = 0  # 证据链重建/轮转
    events = []
    with open(CHAIN_FILE, "r", encoding="utf-8") as fh:
        fh.seek(pos)
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            event = record.get("event") or {}
            if event.get("type") == "genesis":
                continue
            events.append(event)
        new_pos = fh.tell()
    Path(STATE_FILE).write_text(str(new_pos))
    return events, new_pos


def main() -> None:
    if not API_KEY:
        print("DEEPSEEK_API_KEY not set, skip analysis")
        return
    events, _ = read_new_chain_events()
    if not events:
        return
    if not can_call():
        print("Daily API call limit reached, skip")
        return

    # 外发副本：脱敏后再发给 DeepSeek（原始数据不出服务器）
    sample = events[-5:]
    safe_sample = sanitize_obj(sample)
    prompt = (
        "蜜罐捕获到以下攻击事件（IP 已做 /16 脱敏），请分析攻击意图"
        "并给出简短处置建议（50字内）：\n"
        + json.dumps(safe_sample, ensure_ascii=False, indent=2)
    )
    try:
        resp = requests.post(
            API_URL,
            headers={
                "Authorization": f"Bearer {API_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "model": MODEL,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": 150,
            },
            timeout=15,
        )
        resp.raise_for_status()
        analysis = resp.json()["choices"][0]["message"]["content"]
        inc_call()
        with open(ANALYSIS_LOG, "a", encoding="utf-8") as fh:
            fh.write(
                f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] "
                f"事件数: {len(events)}\n"
            )
            fh.write(analysis + "\n\n")
        print("Analysis written.")
    except Exception as exc:  # noqa: BLE001
        print(f"DeepSeek API error: {exc}")


if __name__ == "__main__":
    main()
