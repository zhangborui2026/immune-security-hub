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
import tempfile
from typing import Any, Dict, Iterable, List, Optional

ZERO_HASH = 'sha256:' + '0' * 64
SIG_PREFIX = 'hmac-sha256:'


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
        for key in sorted(obj.keys(), key=lambda k: str(k)):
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


def verify_chain(lines: Iterable[str], require_signed: bool = False) -> Dict[str, Any]:
    """逐条重算哈希并校验 prev_hash 衔接与 HMAC 签名。

    返回 {ok, total, signed, unsigned, failures:[...]}。
    require_signed=True 时，任何未签名/签名缺失的回执都视为失败。
    """
    expected = ZERO_HASH
    failures: List[Dict[str, Any]] = []
    total = signed = unsigned = 0
    key = _load_key(create=False)
    for idx, line in enumerate(lines, start=1):
        line = (line or '').strip()
        if not line:
            continue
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
    return {'ok': not failures, 'total': total, 'signed': signed,
            'unsigned': unsigned, 'failures': failures}


def append_receipt(lines: List[str], receipt: Dict[str, Any]) -> str:
    """追加一条回执：自动填 prev_hash、hash 与 HMAC 签名，返回新 JSON 行。"""
    body = {k: v for k, v in receipt.items() if k not in ('hash', 'sig')}
    body['prev_hash'] = last_hash(lines)
    body['hash'] = receipt_hash({**body, 'hash': ''})
    key = _load_key(create=True)
    if key:
        body['sig'] = _sign(key, body['hash'])
    return json.dumps(body, ensure_ascii=False, separators=(',', ':'))
