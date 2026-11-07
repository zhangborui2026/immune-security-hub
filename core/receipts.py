"""AI-CAP 回执哈希链（与 tools/AI-CAP-Receipt.ps1 算法一致）。

规范化规则：
  · 取回执对象除 hash 外的全部字段
  · 键按名称升序，紧凑 JSON，嵌套递归规范化
  · UTF-8 → SHA-256 → 小写十六进制 → 前缀 "sha256:"
  · prev_hash = 前一条回执的 hash（首条为 64 个 0）
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Optional

ZERO_HASH = 'sha256:' + '0' * 64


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
    payload = {k: v for k, v in receipt.items() if k != 'hash'}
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


def verify_chain(lines: Iterable[str]) -> Dict[str, Any]:
    """逐条重算哈希并校验 prev_hash 衔接。返回 {ok, total, failures:[...]}。"""
    expected = ZERO_HASH
    failures: List[Dict[str, Any]] = []
    total = 0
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
        expected = calc
    return {'ok': not failures, 'total': total, 'failures': failures}


def append_receipt(lines: List[str], receipt: Dict[str, Any]) -> str:
    """追加一条回执：自动填 prev_hash 与 hash，返回新 JSON 行。"""
    body = {k: v for k, v in receipt.items() if k not in ('hash',)}
    body['prev_hash'] = last_hash(lines)
    body['hash'] = receipt_hash({**body, 'hash': ''})
    return json.dumps(body, ensure_ascii=False, separators=(',', ':'))
