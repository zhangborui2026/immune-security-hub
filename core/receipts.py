"""AI-CAP 回执哈希链（与 tools/AI-CAP-Receipt.ps1 算法一致）。

规范化规则：
  · 取回执对象除 hash/sig 外的全部字段
  · 键按名称升序，紧凑 JSON，嵌套递归规范化
  · UTF-8 → SHA-256 → 小写十六进制 → 前缀 "sha256:"
  · prev_hash = 前一条回执的 hash（首条为 64 个 0）

P0 加固（2026-11-28）：新增 HMAC-SHA256 签名 `sig`。
  · 签名密钥保存在本机（默认 C:\\Logs\\aegis-evidence.key，可用
    AEGIS_EVIDENCE_KEY_PATH 覆盖），不进入仓库、不进入回执；
  · append_receipt 自动签名；verify_chain 校验已有签名；
  · `require_signed=True` 时，缺少 sig 的旧回执也会失败，适合新证据链；
  · 只改写链并重算 hash、但没有密钥时无法伪造 sig（旧链默认兼容为未签名）。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any, Dict, Iterable, List, Optional

ZERO_HASH = 'sha256:' + '0' * 64
SIG_PREFIX = 'hmac-sha256:'

#: 独立锚点文件（每日链头摘要，带 HMAC）的格式版本与失败原因。
ANCHOR_VERSION = 1
ANCHOR_MISMATCH = 'CHAIN_ANCHOR_MISMATCH'
ANCHOR_SUFFIX = '.anchor.json'


def _key_path() -> str:
    env = os.environ.get('AEGIS_EVIDENCE_KEY_PATH', '').strip()
    if env:
        return env
    if os.name == 'nt' and os.path.isdir('C:\\Logs'):
        return os.path.join('C:\\Logs', 'aegis-evidence.key')
    return os.path.join(os.path.expanduser('~'), '.aegis', 'evidence.key')


def _load_key(create: bool = True) -> Optional[bytes]:
    path = _key_path()
    try:
        if os.path.isfile(path):
            with open(path, 'rb') as f:
                key = f.read().strip()
            if key:
                return key
        if not create:
            return None
        os.makedirs(os.path.dirname(path), exist_ok=True)
        key = secrets.token_bytes(32).hex().encode('ascii')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
        return key
    except Exception:
        # 无法落盘时退回临时密钥：本次进程内签名/校验仍可用，但跨进程不可验证
        return None


def _sign(key: bytes, digest: str) -> str:
    return SIG_PREFIX + hmac.new(key, digest.encode('utf-8'), hashlib.sha256).hexdigest()


def canonical_json(obj: Any) -> str:
    """紧凑、键排序的 JSON（与 PowerShell 侧 Get-CanonicalJson 等价）。"""
    if isinstance(obj, dict):
        items = []
        for key in sorted(obj.keys(), key=str):
            items.append(json.dumps(str(key), ensure_ascii=False) + ':' + canonical_json(obj[key]))
        return '{' + ','.join(items) + '}'
    if isinstance(obj, (list, tuple)):
        return '[' + ','.join(canonical_json(v) for v in obj) + ']'
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False)
    if obj is None:
        return 'null'
    if isinstance(obj, bool):
        return 'true' if obj else 'false'
    if isinstance(obj, (int, float)):
        return json.dumps(obj)
    return json.dumps(str(obj), ensure_ascii=False)


def receipt_hash(receipt: Dict[str, Any]) -> str:
    payload = {k: v for k, v in receipt.items() if k not in ('hash', 'sig')}
    digest = hashlib.sha256(canonical_json(payload).encode('utf-8')).hexdigest()
    return 'sha256:' + digest


# ---------------------------------------------------------------- 锚点（P0-3）
def anchor_path_for(receipt_path: str) -> str:
    """返回某条回执链的独立锚点文件路径（与链文件同目录，不写进链）。"""
    return os.path.abspath(receipt_path) + ANCHOR_SUFFIX


def _default_anchor_path() -> str:
    env = os.environ.get('AEGIS_RECEIPT_ANCHOR_PATH', '').strip()
    if env:
        return env
    if os.name == 'nt' and os.path.isdir('C:\\Logs'):
        return os.path.join('C:\\Logs', 'aegis-receipt-anchor.json')
    return os.path.join(os.path.expanduser('~'), '.aegis', 'receipts.anchor.json')


def _anchor_body(record: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in record.items() if k != 'sig'}


def _anchor_mac(key: bytes, body: Dict[str, Any]) -> str:
    digest = hmac.new(key, canonical_json(body).encode('utf-8'),
                      hashlib.sha256).hexdigest()
    return SIG_PREFIX + digest


def _anchor_sig_ok(record: Dict[str, Any], key: bytes) -> bool:
    sig = record.get('sig')
    if not sig:
        return False
    return hmac.compare_digest(str(sig), _anchor_mac(key, _anchor_body(record)))


def _read_anchor(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _hash_at(lines: List[str], total: int) -> Optional[str]:
    """返回链中第 total 条回执的 hash（total=0 表示空链）。"""
    if total < 0 or total > len(lines):
        return None
    if total == 0:
        return ZERO_HASH
    try:
        receipt = json.loads(lines[total - 1])
    except Exception:
        return None
    if not isinstance(receipt, dict):
        return None
    return receipt_hash(receipt)


def _first_hash(lines: Iterable[str]) -> str:
    for raw_line in lines:
        line = (raw_line or '').strip()
        if not line:
            continue
        try:
            got = json.loads(line).get('hash')
        except Exception:
            continue
        if got:
            return str(got)
    return ZERO_HASH


def _anchor_matches(record: Dict[str, Any], lines: List[str]) -> bool:
    raw_total = record.get('total')
    if raw_total is None:
        return False
    try:
        total = int(raw_total)
    except (TypeError, ValueError):
        return False
    head = str(record.get('head_hash') or '')
    return bool(head) and _hash_at(lines, total) == head


def _check_anchor(lines: List[str], anchor_path: str = '') -> Dict[str, Any]:
    """校验锚点；仅当锚点存在且可读时才参与判定。

    默认锚点只约束"写入它的那条链"（通过 chain_id = 首条 hash 识别），
    避免把 C:\\Logs 下其它回执文件误判为被篡改；显式传入 anchor_path 或
    设置 AEGIS_RECEIPT_ANCHOR_PATH 时则强制校验。
    """
    explicit = bool(str(anchor_path or '').strip())
    path = str(anchor_path or '').strip()
    if not path:
        path = os.environ.get('AEGIS_RECEIPT_ANCHOR_PATH', '').strip()
        explicit = bool(path)
    if not path:
        path = _default_anchor_path()
    if not os.path.isfile(path):
        return {'checked': False, 'ok': True, 'path': path, 'reason': 'anchor missing'}
    record = _read_anchor(path)
    if record is None:
        return {'checked': True, 'ok': False, 'path': path,
                'reason': ANCHOR_MISMATCH, 'detail': 'anchor unreadable'}
    key = _load_key(create=False)
    if not key:
        return {'checked': True, 'ok': False, 'path': path,
                'reason': ANCHOR_MISMATCH, 'detail': 'signature key unavailable'}
    if not _anchor_sig_ok(record, key):
        return {'checked': True, 'ok': False, 'path': path,
                'reason': ANCHOR_MISMATCH, 'detail': 'anchor signature invalid'}
    if not explicit and str(record.get('chain_id') or '') != _first_hash(lines):
        return {'checked': False, 'ok': True, 'path': path,
                'reason': 'anchor belongs to another chain'}
    ok = _anchor_matches(record, lines)
    return {'checked': True, 'ok': ok, 'path': path,
            'total': int(record.get('total') or 0),
            'head_hash': record.get('head_hash'),
            'reason': '' if ok else ANCHOR_MISMATCH}


def write_daily_anchor(lines: Iterable[str], anchor_path: str = '',
                       date: str = '') -> Dict[str, Any]:
    """把当前链头摘要写入独立锚点文件（HMAC 签名），按日更新。

    安全性质：
      · 已存在锚点且与当前链不一致时**拒绝覆盖**（返回 ok=False），
        防止攻击者用一次正常 append 把被改写的链"洗白"；
      · 同一天、同一链头时幂等（不重复落盘）；
      · 锚点文件与回执链分离，删改链文件不会顺带改掉锚点。
    """
    items = [(line or '').strip() for line in lines]
    items = [line for line in items if line]
    path = str(anchor_path or '').strip() or _default_anchor_path()
    key = _load_key(create=True)
    if not key:
        return {'ok': False, 'written': False, 'path': path,
                'reason': 'signature key unavailable'}
    body = {
        'version': ANCHOR_VERSION,
        'date': date or time.strftime('%Y-%m-%d'),
        'total': len(items),
        'head_hash': last_hash(items),
        'chain_id': _first_hash(items),
    }
    existing = _read_anchor(path)
    if existing is not None:
        if not _anchor_sig_ok(existing, key):
            return {'ok': False, 'written': False, 'path': path,
                    'reason': ANCHOR_MISMATCH, 'detail': 'anchor signature invalid'}
        if not _anchor_matches(existing, items):
            return {'ok': False, 'written': False, 'path': path,
                    'reason': ANCHOR_MISMATCH,
                    'detail': 'chain does not match existing anchor'}
        same = (int(existing.get('total', -1)) == body['total']
                and existing.get('head_hash') == body['head_hash']
                and existing.get('date') == body['date'])
        if same:
            return {'ok': True, 'written': False, 'path': path,
                    'reason': '', 'anchor': existing}
    record = dict(body)
    record['sig'] = _anchor_mac(key, body)
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp = path + '.tmp'
        with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
            json.dump(record, f, ensure_ascii=False, sort_keys=True)
            f.write('\n')
        os.replace(tmp, path)
    except Exception as e:
        return {'ok': False, 'written': False, 'path': path,
                'reason': 'anchor write failed: %s' % e}
    return {'ok': True, 'written': True, 'path': path,
            'reason': '', 'anchor': record}


def last_hash(lines: Iterable[str]) -> str:
    """返回链上最后一条有效回执的 hash（空链返回 ZERO_HASH）。

    优化（2026-11-07）：从尾部倒序扫描，正常只看 1 行，
    把逐条 append 的复杂度从 O(n²) 降为摊还 O(1)。
    """
    items = lines if isinstance(lines, list) else list(lines)
    for i in range(len(items) - 1, -1, -1):
        line = (items[i] or '').strip()
        if not line:
            continue
        try:
            got = json.loads(line).get('hash')
        except Exception:
            continue
        if got:
            return got
    return ZERO_HASH


def verify_chain(lines: Iterable[str], require_signed: bool = False,
                 anchor_path: str = '') -> Dict[str, Any]:
    """逐条重算哈希并校验 prev_hash 衔接、HMAC 签名与可选锚点。

    返回 {ok, total, signed, unsigned, failures:[...], anchor:{...}}。
    require_signed=True 时，任何未签名/签名缺失的回执都视为失败。
    anchor_path 为空时读取 AEGIS_RECEIPT_ANCHOR_PATH；仍未设置则尝试默认
    锚点文件（仅当它存在，且属于当前链时参与判定）。
    """
    items = [(line or '').strip() for line in lines]
    items = [line for line in items if line]
    expected = ZERO_HASH
    failures: List[Dict[str, Any]] = []
    total = signed = unsigned = 0
    key = _load_key(create=False)
    for idx, line in enumerate(items, start=1):
        total += 1
        try:
            receipt = json.loads(line)
        except Exception as e:
            failures.append({'index': idx, 'reason': 'bad json: %s' % e})
            continue
        calc = receipt_hash(receipt)
        if calc != receipt.get('hash'):
            failures.append({'index': idx, 'reason': 'hash mismatch',
                             'expected': receipt.get('hash'), 'calculated': calc})
        if receipt.get('prev_hash') != expected:
            failures.append({'index': idx, 'reason': 'broken chain',
                             'prev_hash': receipt.get('prev_hash'), 'expected_prev': expected})
        sig = receipt.get('sig')
        if sig:
            signed += 1
            if not key:
                failures.append({'index': idx, 'reason': 'signature key unavailable'})
            else:
                want = _sign(key, calc)
                if not hmac.compare_digest(str(sig), want):
                    failures.append({'index': idx, 'reason': 'signature mismatch'})
        else:
            unsigned += 1
            if require_signed:
                failures.append({'index': idx, 'reason': 'missing signature'})
        expected = calc
    anchor = _check_anchor(items, anchor_path)
    if anchor.get('checked') and not anchor.get('ok'):
        failures.append({'index': int(anchor.get('total') or 0),
                         'reason': ANCHOR_MISMATCH,
                         'anchor': anchor.get('path', ''),
                         'anchor_total': int(anchor.get('total') or 0),
                         'chain_total': total,
                         'detail': anchor.get('detail', '')})
    return {'ok': not failures, 'total': total, 'signed': signed,
            'unsigned': unsigned, 'failures': failures, 'anchor': anchor}


def append_receipt(lines: List[str], receipt: Dict[str, Any]) -> str:
    """追加一条回执：自动填 prev_hash、hash 与 HMAC 签名，返回新 JSON 行。"""
    body = {k: v for k, v in receipt.items() if k not in ('hash', 'sig')}
    body['prev_hash'] = last_hash(lines)
    body['hash'] = receipt_hash({**body, 'hash': ''})
    key = _load_key(create=True)
    if key:
        body['sig'] = _sign(key, body['hash'])
    return json.dumps(body, ensure_ascii=False, separators=(',', ':'))
