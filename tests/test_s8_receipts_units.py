# -*- coding: utf-8 -*-
"""S8.1 覆盖率补齐 · ``core/receipts.py`` 的锚点/密钥/失败分支（纯单元）。

P0-3 的“正常路径”回归在 ``tests/test_s8_p0.py`` 与 S4 的
``tests/test_console_security.py``；本文件专门补齐异常/降级分支，把
``core/receipts.py`` 覆盖率抬到 ≥95%（任务卡硬门槛）。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import List

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import receipts  # noqa: E402


def _chain(count: int = 2, action: str = 'unit') -> List[str]:
    lines: List[str] = []
    for index in range(count):
        lines.append(receipts.append_receipt(lines, {'seq': index, 'action': action}))
    return lines


@pytest.fixture()
def key_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    key_path = tmp_path / 'evidence.key'
    monkeypatch.setenv('AEGIS_EVIDENCE_KEY_PATH', str(key_path))
    monkeypatch.setenv('AEGIS_RECEIPT_ANCHOR_PATH', str(tmp_path / 'default-anchor.json'))
    return key_path


# ---------------------------------------------------------------- 密钥路径/加载

def test_key_path_env_override(key_env: Path) -> None:
    assert receipts._key_path() == str(key_env)


def test_key_path_non_windows_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv('AEGIS_EVIDENCE_KEY_PATH', raising=False)
    monkeypatch.setattr(receipts.os, 'name', 'posix')
    path = receipts._key_path()
    assert '.aegis' in path and path.endswith('evidence.key')


def test_load_key_create_false_without_file_returns_none(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv('AEGIS_EVIDENCE_KEY_PATH', str(tmp_path / 'missing.key'))
    assert receipts._load_key(create=False) is None


def test_load_key_swallows_unwritable_location(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    blocker = tmp_path / 'blocker'
    blocker.write_text('x', encoding='utf-8')
    monkeypatch.setenv('AEGIS_EVIDENCE_KEY_PATH', str(blocker / 'sub' / 'key'))
    assert receipts._load_key(create=True) is None


def test_load_key_round_trip(key_env: Path) -> None:
    key = receipts._load_key(create=True)
    assert key and len(key) == 64
    assert receipts._load_key(create=False) == key


# ---------------------------------------------------------------- 规范化

def test_canonical_json_supports_unknown_objects() -> None:
    class Weird:
        def __str__(self) -> str:
            return 'weird'

    assert receipts.canonical_json({'k': Weird()}) == '{"k":"weird"}'
    assert receipts.canonical_json({1: {2, 3}}).startswith('{"1":')


# ---------------------------------------------------------------- 锚点路径

def test_default_anchor_path_env_and_non_windows(monkeypatch: pytest.MonkeyPatch,
                                                 tmp_path: Path) -> None:
    monkeypatch.setenv('AEGIS_RECEIPT_ANCHOR_PATH', str(tmp_path / 'a.json'))
    assert receipts._default_anchor_path() == str(tmp_path / 'a.json')

    monkeypatch.delenv('AEGIS_RECEIPT_ANCHOR_PATH', raising=False)
    monkeypatch.setattr(receipts.os, 'name', 'posix')
    path = receipts._default_anchor_path()
    assert path.endswith('receipts.anchor.json') and '.aegis' in path


# ---------------------------------------------------------------- 内部纯函数

def test_anchor_sig_ok_without_sig_is_false() -> None:
    assert receipts._anchor_sig_ok({}, b'key') is False
    assert receipts._anchor_sig_ok({'sig': ''}, b'key') is False


def test_hash_at_edge_cases() -> None:
    assert receipts._hash_at([], 0) == receipts.ZERO_HASH
    assert receipts._hash_at(['not-json'], 1) is None
    assert receipts._hash_at(['[]'], 1) is None
    assert receipts._hash_at(['{}'], 2) is None
    assert receipts._hash_at([], -1) is None


def test_first_hash_skips_blank_and_bad_lines() -> None:
    lines = ['', '   ', 'not-json', '{"other": 1}', '{"hash": "sha256:abc"}']
    assert receipts._first_hash(lines) == 'sha256:abc'
    assert receipts._first_hash(['', 'not-json', '{}']) == receipts.ZERO_HASH


def test_anchor_matches_invalid_total() -> None:
    assert receipts._anchor_matches({'total': 'abc', 'head_hash': 'x'}, []) is False
    assert receipts._anchor_matches({'total': None, 'head_hash': 'x'}, []) is False
    assert receipts._anchor_matches({'total': 0, 'head_hash': receipts.ZERO_HASH}, []) is True


# ---------------------------------------------------------------- _check_anchor 分支

def test_check_anchor_missing_file_not_checked(tmp_path: Path) -> None:
    result = receipts._check_anchor(_chain(), anchor_path=str(tmp_path / 'none.json'))
    assert result['checked'] is False and result['ok'] is True
    assert result['reason'] == 'anchor missing'


def test_check_anchor_unreadable_file(tmp_path: Path) -> None:
    anchor = tmp_path / 'bad.anchor.json'
    anchor.write_text('{not-json', encoding='utf-8')
    result = receipts._check_anchor(_chain(), anchor_path=str(anchor))
    assert result['checked'] is True and result['ok'] is False
    assert result['reason'] == receipts.ANCHOR_MISMATCH
    assert result['detail'] == 'anchor unreadable'


def test_check_anchor_key_unavailable(tmp_path: Path,
                                      monkeypatch: pytest.MonkeyPatch) -> None:
    anchor = tmp_path / 'a.anchor.json'
    anchor.write_text(json.dumps({'version': 1, 'total': 0}), encoding='utf-8')
    blocker = tmp_path / 'blocker'
    blocker.write_text('x', encoding='utf-8')
    # 写入密钥的位置不可创建 → create=True/False 都拿不到密钥
    monkeypatch.setenv('AEGIS_EVIDENCE_KEY_PATH', str(blocker / 'sub' / 'key'))
    lines = _chain()
    result = receipts._check_anchor(lines, anchor_path=str(anchor))
    assert result['checked'] is True and result['ok'] is False
    assert result['detail'] == 'signature key unavailable'


def test_check_anchor_belongs_to_another_chain(key_env: Path, tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv('AEGIS_RECEIPT_ANCHOR_PATH', raising=False)
    anchor = tmp_path / 'global.anchor.json'
    monkeypatch.setattr(receipts, '_default_anchor_path', lambda: str(anchor))
    other = _chain(2, 'other-chain')
    assert receipts.write_daily_anchor(other, anchor_path=str(anchor),
                                       date='2026-11-28')['ok']
    current = _chain(2, 'current-chain')
    assert receipts._first_hash(other) != receipts._first_hash(current)
    result = receipts._check_anchor(current)
    assert result['checked'] is False and result['ok'] is True
    assert result['reason'] == 'anchor belongs to another chain'


# ---------------------------------------------------------------- 写锚点分支

def test_write_anchor_key_unavailable(tmp_path: Path,
                                      monkeypatch: pytest.MonkeyPatch) -> None:
    blocker = tmp_path / 'blocker'
    blocker.write_text('x', encoding='utf-8')
    monkeypatch.setenv('AEGIS_EVIDENCE_KEY_PATH', str(blocker / 'sub' / 'key'))
    result = receipts.write_daily_anchor(_chain(), anchor_path=str(tmp_path / 'a.json'))
    assert result['ok'] is False and result['written'] is False
    assert result['reason'] == 'signature key unavailable'


def test_write_anchor_rejects_tampered_signature(key_env: Path, tmp_path: Path) -> None:
    anchor = tmp_path / 'a.anchor.json'
    lines = _chain()
    assert receipts.write_daily_anchor(lines, anchor_path=str(anchor))['ok']
    record = json.loads(anchor.read_text(encoding='utf-8'))
    record['sig'] = receipts.SIG_PREFIX + '0' * 64
    anchor.write_text(json.dumps(record), encoding='utf-8')
    result = receipts.write_daily_anchor(lines, anchor_path=str(anchor))
    assert result['ok'] is False and result['written'] is False
    assert result['reason'] == receipts.ANCHOR_MISMATCH
    assert result['detail'] == 'anchor signature invalid'


def test_write_anchor_idempotent_same_day(key_env: Path, tmp_path: Path) -> None:
    anchor = tmp_path / 'a.anchor.json'
    lines = _chain()
    first = receipts.write_daily_anchor(lines, anchor_path=str(anchor), date='2026-11-28')
    assert first['ok'] and first['written'] is True
    second = receipts.write_daily_anchor(lines, anchor_path=str(anchor), date='2026-11-28')
    assert second['ok'] is True and second['written'] is False
    assert second['anchor']['total'] == len(lines)


def test_write_anchor_write_failure_returns_error(key_env: Path, tmp_path: Path) -> None:
    blocker = tmp_path / 'not-a-dir'
    blocker.write_text('x', encoding='utf-8')
    anchor = blocker / 'a.anchor.json'
    result = receipts.write_daily_anchor(_chain(), anchor_path=str(anchor))
    assert result['ok'] is False and result['written'] is False
    assert result['reason'].startswith('anchor write failed')


# ---------------------------------------------------------------- verify_chain 分支

def test_verify_chain_signed_but_key_unavailable(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    key_path = tmp_path / 'evidence.key'
    monkeypatch.setenv('AEGIS_EVIDENCE_KEY_PATH', str(key_path))
    monkeypatch.setenv('AEGIS_RECEIPT_ANCHOR_PATH', str(tmp_path / 'no-anchor.json'))
    lines = _chain()
    assert json.loads(lines[0])['sig'].startswith(receipts.SIG_PREFIX)

    key_path.unlink()
    result = receipts.verify_chain(lines)
    assert result['signed'] == len(lines)
    assert [f['reason'] for f in result['failures']].count(
        'signature key unavailable') == len(lines)
