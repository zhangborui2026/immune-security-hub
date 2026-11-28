#!/usr/bin/env python3
"""蜜罐日志哈希证据链（P1）。

每分钟由 systemd timer 触发一次：
- 增量读取 OpenCanary 原始 JSON 日志（按字节偏移，状态存 .chain_pos）；
- 过滤内部启动噪声（logtype=1001 且无 src_host）；
- 把每条真实事件包装为带序号、时间戳、前一条哈希的记录，
  SHA-256 串联后追加写入 security_events.jsonl（只增不改）。

篡改任何一条历史记录都会导致后续所有哈希失配，verify_chain.py 可随时校验。

所有路径均可用环境变量覆盖，便于单元测试：
  OPENCANARY_RAW_LOG   原始日志（默认 /var/log/opencanary/opencanary.log）
  HONEYPOT_LOG_DIR     证据库目录（默认 /opt/opencanary/logs）
  CHAIN_POS_FILE       偏移文件（默认 /opt/opencanary/.chain_pos）
"""
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

try:  # fcntl 仅 Unix 可用；非 Unix（如本地 Windows 跑测试）退化为不加锁
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

RAW_LOG = os.environ.get(
    "OPENCANARY_RAW_LOG", "/var/log/opencanary/opencanary.log"
)
CHAIN_DIR = os.environ.get("HONEYPOT_LOG_DIR", "/opt/opencanary/logs")
CHAIN_FILE = os.path.join(CHAIN_DIR, "security_events.jsonl")
POS_FILE = os.environ.get("CHAIN_POS_FILE", "/opt/opencanary/.chain_pos")
BAD_FILE = os.path.join(CHAIN_DIR, "opencanary-badlines.log")
LOCK_FILE = os.path.join(CHAIN_DIR, ".chain.lock")

# OpenCanary 内部消息（服务加载/启动），无源地址，不算攻击事件
NOISE_LOGTYPE = 1001

GENESIS_SEQ = 0
HASH_ZERO = "0" * 64


def now_iso() -> str:
    """证据链时间统一用 UTC ISO8601（带时区），避免时区歧义。"""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def canonical(seq: int, ts: str, event: Dict[str, Any], prev_hash: str) -> str:
    payload = {"seq": seq, "ts": ts, "event": event, "prev_hash": prev_hash}
    return json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )


def digest(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def is_attack_event(event: Dict[str, Any]) -> bool:
    if event.get("logtype") == NOISE_LOGTYPE and not event.get("src_host"):
        return False
    return True


def read_new_events(
    raw_path: str, pos: int
) -> Tuple[List[Dict[str, Any]], int, List[str]]:
    """从 pos 偏移读取原始日志。

    返回 (事件列表, 新偏移, 无法解析的坏行)。
    日志被截断/轮转（文件变小）时偏移归零从头读。
    """
    events: List[Dict[str, Any]] = []
    bad: List[str] = []
    if not os.path.exists(raw_path):
        return events, pos, bad

    size = os.path.getsize(raw_path)
    if size < pos:
        pos = 0  # 日志被截断或轮转
    with open(raw_path, encoding="utf-8", errors="replace") as fh:
        fh.seek(pos)
        for raw_line in fh:
            line = raw_line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                bad.append(line)
                continue
            if is_attack_event(event):
                events.append(event)
        new_pos = fh.tell()
    return events, new_pos, bad


def load_pos(path: str) -> int:
    try:
        with open(path, encoding="utf-8") as fh:
            return int(fh.read().strip() or "0")
    except (FileNotFoundError, ValueError):
        return 0


def save_pos(path: str, pos: int) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(str(pos))
    os.replace(tmp, path)


def read_head(chain_path: str) -> Tuple[int, str]:
    """读取链尾的 (seq, hash)；链不存在时返回 (-1, '')。"""
    if not os.path.exists(chain_path):
        return -1, ""
    last: Optional[Dict[str, Any]] = None
    with open(chain_path, encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if line:
                last = json.loads(line)
    if last is None:
        return -1, ""
    return int(last["seq"]), last["hash"]


def build_record(
    seq: int, event: Dict[str, Any], prev_hash: str, ts: Optional[str] = None
) -> Dict[str, Any]:
    ts = ts or now_iso()
    line = canonical(seq, ts, event, prev_hash)
    return {
        "seq": seq,
        "ts": ts,
        "event": event,
        "prev_hash": prev_hash,
        "hash": digest(line),
    }


def append_records(chain_path: str, records: List[Dict[str, Any]]) -> None:
    with open(chain_path, "a", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def verify_chain_file(
    chain_path: str,
) -> Tuple[bool, int, str]:
    """完整重算哈希链。

    返回 (是否完整, 最后一条序号, 错误描述)。
    """
    if not os.path.exists(chain_path):
        return False, -1, "chain file not found"
    expected_prev = HASH_ZERO
    expected_seq = GENESIS_SEQ
    count = 0
    with open(chain_path, encoding="utf-8") as fh:
        for lineno, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError as exc:
                return False, expected_seq, f"line {lineno}: invalid JSON ({exc})"
            seq = record.get("seq")
            ts = record.get("ts", "")
            event = record.get("event")
            prev_hash = record.get("prev_hash", "")
            stored_hash = record.get("hash", "")
            if seq != expected_seq:
                return (
                    False,
                    expected_seq,
                    f"line {lineno}: seq gap, expected {expected_seq}, got {seq}",
                )
            if prev_hash != expected_prev:
                return (
                    False,
                    expected_seq,
                    f"line {lineno}: prev_hash mismatch at seq {seq}",
                )
            recomputed = digest(canonical(seq, ts, event, prev_hash))
            if recomputed != stored_hash:
                return (
                    False,
                    expected_seq,
                    (f"line {lineno}: hash mismatch at seq {seq} "
                    f"(record may be tampered)"),
                )
            expected_prev = stored_hash
            expected_seq = seq + 1
            count += 1
    if count == 0:
        return False, -1, "chain file is empty"
    return True, expected_seq - 1, ""


def run() -> int:
    os.makedirs(CHAIN_DIR, mode=0o750, exist_ok=True)

    # 防止上一轮执行超过 1 分钟导致并发追加
    with open(LOCK_FILE, "w", encoding="utf-8") as lock:
        try:
            if fcntl is not None:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("another chain_log run is active, skip", file=sys.stderr)
            return 0

        pos = load_pos(POS_FILE)
        events, new_pos, bad_lines = read_new_events(RAW_LOG, pos)
        if bad_lines:
            with open(BAD_FILE, "a", encoding="utf-8") as fh:
                for item in bad_lines:
                    fh.write(f"[{now_iso()}] {item}\n")

        seq, prev_hash = read_head(CHAIN_FILE)
        if seq < 0:
            # 首次建链：写入创世记录
            genesis = build_record(
                GENESIS_SEQ,
                {"type": "genesis", "note": "OpenEduLab honeypot evidence chain"},
                HASH_ZERO,
            )
            append_records(CHAIN_FILE, [genesis])
            seq, prev_hash = GENESIS_SEQ, genesis["hash"]

        records: List[Dict[str, Any]] = []
        for event in events:
            seq += 1
            record = build_record(seq, event, prev_hash)
            records.append(record)
            prev_hash = record["hash"]
        if records:
            append_records(CHAIN_FILE, records)

        save_pos(POS_FILE, new_pos)
        print(
            f"chained {len(records)} event(s), head seq={seq}, "
            f"raw offset={new_pos}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(run())
