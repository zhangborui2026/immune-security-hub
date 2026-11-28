# -*- coding: utf-8 -*-
"""S8.3 · 四个 P0 的正向回归（断言**副作用不存在**，不是“没报错”）。

每个 P0 至少一条用例，且关键断言都是可观察的副作用：

* P0-1 命令注入：恶意 name 不得让 shell 落地任何文件（``assert not marker.exists()``）；
* P0-2 零认证/CSRF：跨站/非 JSON 请求不得到达 ``dispatch``（哨兵文件不存在 + 日志无 token）；
* P0-3 哈希链无锚点：整链重算伪造后必须 ``CHAIN_ANCHOR_MISMATCH``，且锚点文件逐字节不变；
* P0-4 CmdScan 截断：400 字符之后的内容必须进入判定（``cmd_scan`` 无 ``[truncated]``）。

反向验证（逐个临时回滚修复 → 本文件对应用例必须变红）见 ``docs/v2/p0-reverse.md``。
"""
from __future__ import annotations

import contextlib
import importlib.util
import json
import threading
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONSOLE = ROOT / 'web' / 'console.py'
TOKEN = 's8-p0-token'


def load_console() -> Any:
    spec = importlib.util.spec_from_file_location('aegis_console_s8_p0', str(CONSOLE))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _http(port: int, method: str, path: str, body: bytes = b'',
          headers: Dict[str, str] | None = None) -> Tuple[int, str]:
    request = urllib.request.Request(
        'http://127.0.0.1:%d%s' % (port, path),
        data=body if body else None, method=method)
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode('utf-8', 'replace')


def _post_json(port: int, path: str, payload: Dict[str, Any],
               headers: Dict[str, str] | None = None,
               content_type: str = 'application/json') -> Tuple[int, str]:
    merged = {'Content-Type': content_type}
    merged.update(headers or {})
    return _http(port, 'POST', path, json.dumps(payload).encode('utf-8'), merged)


@contextlib.contextmanager
def console_server(tmp_path: Path) -> Iterator[Tuple[Any, int]]:
    c = load_console()
    ops = tmp_path / 'ops'
    ops.mkdir()
    c.init_paths(str(ops), str(tmp_path / 'data'))
    c._console_log = str(tmp_path / 'console.log')
    c.TOKEN = TOKEN
    server = c.ThreadingHTTPServer(('127.0.0.1', 0), c.Handler)
    port = int(server.server_port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield c, port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        c.TOKEN = None


@contextlib.contextmanager
def dispatch_probe(c: Any, tmp_path: Path) -> Iterator[Tuple[Path, List[str]]]:
    """把 dispatch 换成“写哨兵文件”的探针；请求越过鉴权就会产生可观察副作用。"""
    sentinel = tmp_path / 'dispatched.txt'
    calls: List[str] = []
    original = c.dispatch

    def fake_dispatch(action: str, payload: Dict[str, Any]) -> Tuple[int, str]:
        sentinel.write_text(action, encoding='utf-8')
        calls.append(action)
        return 200, 'dispatched'

    c.dispatch = fake_dispatch
    try:
        yield sentinel, calls
    finally:
        c.dispatch = original


# ======================================================================
# P0-1 · 命令注入：name 不得到达 shell，更不得落地文件
# ======================================================================

def _injection(marker: Path) -> str:
    # Windows cmd 注入：闭合 taskkill 的引号后执行 echo，再 rem 掉尾部 .exe"
    return 'x" & echo PWNED>"%s" & rem "' % marker


def test_p0_1_injection_name_rejected_and_no_file_side_effect(tmp_path: Path) -> None:
    c = load_console()
    marker = tmp_path / 'pwned.txt'
    payload = _injection(marker)
    with mock.patch.object(c, '_taskkill') as taskkill, \
            mock.patch.object(c, '_proc_image_name') as image:
        code, message = c.act_proc_kill({'name': payload})
    taskkill.assert_not_called()
    image.assert_not_called()
    # 关键断言：先证明副作用不存在，再谈返回码
    assert not marker.exists(), 'P0-1：注入 payload 落地了文件 %s' % marker
    assert code == 400
    assert '非法进程名' in message


def test_p0_1_http_action_injection_has_no_side_effect(tmp_path: Path) -> None:
    marker = tmp_path / 'pwned-http.txt'
    with console_server(tmp_path) as (_c, port):
        code, body = _post_json(
            port, '/api/action',
            {'action': 'proc_kill', 'name': _injection(marker)},
            {'X-Aegis-Token': TOKEN,
             'Origin': 'http://127.0.0.1:%d' % port})
    assert code == 200, body          # do_POST 把 dispatch 的 400 包在 200 里
    assert not marker.exists(), 'P0-1：HTTP 注入 payload 落地了文件 %s' % marker
    data = json.loads(body)
    assert data['ok'] is False
    assert data['code'] == 400


def test_p0_1_pid_requires_image_verification_and_no_side_effect(tmp_path: Path) -> None:
    """PID 结束必须带 name + 镜像二次校验；校验失败不得调用 taskkill。"""
    c = load_console()
    with mock.patch.object(c, '_proc_image_name', return_value='calc.exe') as image, \
            mock.patch.object(c, '_taskkill') as taskkill:
        code, message = c.act_proc_kill({'pid': 4321, 'name': 'notepad'})
    image.assert_called_once_with(4321)
    taskkill.assert_not_called()
    assert code == 400
    assert '不匹配' in message


# ======================================================================
# P0-2 · 零认证 / CSRF：伪造请求不得到达 dispatch
# ======================================================================

def test_p0_2_cross_site_and_non_json_never_reach_dispatch(tmp_path: Path) -> None:
    with console_server(tmp_path) as (c, port), \
            dispatch_probe(c, tmp_path) as (sentinel, calls):
        # a) 伪造 Origin（跨站）+ text/plain：必须先被同源校验拒绝
        code, _ = _post_json(
            port, '/api/action', {'action': 'report'},
            {'X-Aegis-Token': TOKEN, 'Origin': 'http://evil.example'},
            content_type='text/plain')
        assert not sentinel.exists(), 'P0-2：跨站请求到达了 dispatch'
        assert code == 403
        assert calls == []

        # b) 同源但非 JSON：必须被 Content-Type 校验拒绝
        code, _ = _post_json(
            port, '/api/action', {'action': 'report'},
            {'X-Aegis-Token': TOKEN,
             'Origin': 'http://127.0.0.1:%d' % port},
            content_type='text/plain')
        assert not sentinel.exists(), 'P0-2：非 JSON 请求到达了 dispatch'
        assert code == 415
        assert calls == []

        # c) token 只放在 URL 查询串里：不得授权写操作（旧实现会被放行）
        code, _ = _post_json(
            port, '/api/action?token=' + TOKEN, {'action': 'report'},
            {'Origin': 'http://127.0.0.1:%d' % port})
        assert not sentinel.exists(), 'P0-2：URL token 授权了写操作'
        assert code == 401
        assert calls == []

        # d) 完全无 token：401
        code, _ = _post_json(port, '/api/action', {'action': 'report'})
        assert not sentinel.exists(), 'P0-2：无 token 请求到达了 dispatch'
        assert code == 401
        assert calls == []


def test_p0_2_token_not_written_to_console_log(tmp_path: Path) -> None:
    """token 走 URL 时日志必须脱敏；请求被拒也不得把 token 落盘。"""
    with console_server(tmp_path) as (c, port):
        code, _ = _http(port, 'GET', '/?token=' + TOKEN)
        assert code == 200
        code, _ = _post_json(port, '/api/action', {'action': 'report'},
                             {'X-Aegis-Token': TOKEN,
                              'Origin': 'http://evil.example'})
        assert code == 403
        log_path = Path(c._console_log)
        assert log_path.exists()
        text = log_path.read_text(encoding='utf-8', errors='replace')
    assert TOKEN not in text, 'P0-2：token 被写入 console.log'
    assert '<redacted>' in text


def test_p0_2_loopback_only_and_token_required_for_mutations(tmp_path: Path) -> None:
    """未配置 token 的实例：GET 可读，但任何写操作必须 401（不是默认放行）。"""
    with console_server(tmp_path) as (c, port):
        c.TOKEN = None
        code, _ = _http(port, 'GET', '/api/alerts?limit=1')
        assert code == 200
        code, _ = _post_json(port, '/api/action', {'action': 'report'})
        assert code == 401


# ======================================================================
# P0-3 · 哈希链无外部锚定：整链重算伪造必须被锚点识破
# ======================================================================

def _build_chain(receipts: Any, count: int = 3) -> List[str]:
    lines: List[str] = []
    for index in range(count):
        lines.append(receipts.append_receipt(
            lines, {'seq': index, 'action': 's8-p0-3', 'detail': 'original'}))
    return lines


def _rechain_with_tamper(receipts: Any, lines: List[str]) -> List[str]:
    """攻击者改内容后整链重算（并用本机密钥重新签名，模拟密钥泄漏）。"""
    out: List[str] = []
    for index, line in enumerate(lines):
        obj = json.loads(line)
        if index == 1:
            obj['detail'] = 'tampered'
        body = {key: value for key, value in obj.items()
                if key not in ('hash', 'sig', 'prev_hash')}
        out.append(receipts.append_receipt(out, body))
    return out


def test_p0_3_full_rechain_detected_by_anchor_without_side_effect(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv('AEGIS_EVIDENCE_KEY_PATH', str(tmp_path / 'evidence.key'))
    monkeypatch.setenv('AEGIS_RECEIPT_ANCHOR_PATH',
                       str(tmp_path / 'unused-default-anchor.json'))
    from core import receipts

    lines = _build_chain(receipts)
    chain_path = tmp_path / 'receipts.jsonl'
    chain_path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    anchor_path = tmp_path / 'receipts.anchor.json'
    written = receipts.write_daily_anchor(
        lines, anchor_path=str(anchor_path), date='2026-11-28')
    assert written['ok'] and written['written']

    tampered = _rechain_with_tamper(receipts, lines)
    # 前提：没有锚点时，整链重算的伪造链“自洽”，旧实现会误报 CHAIN_OK
    assert receipts.verify_chain(tampered)['ok'] is True

    chain_path.write_text('\n'.join(tampered) + '\n', encoding='utf-8')
    before_chain = chain_path.read_bytes()
    before_anchor = anchor_path.read_bytes()
    before_files = sorted(p.name for p in tmp_path.iterdir())

    result = receipts.verify_chain(
        chain_path.read_text(encoding='utf-8').splitlines(),
        anchor_path=str(anchor_path))

    assert result['ok'] is False
    assert 'CHAIN_ANCHOR_MISMATCH' in [f['reason'] for f in result['failures']]
    # 副作用不存在：校验不得“修复”链、不得改写/重建锚点、不得新建文件
    assert chain_path.read_bytes() == before_chain
    assert anchor_path.read_bytes() == before_anchor
    assert sorted(p.name for p in tmp_path.iterdir()) == before_files


def test_p0_3_deleted_tail_detected_by_anchor(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv('AEGIS_EVIDENCE_KEY_PATH', str(tmp_path / 'evidence.key'))
    monkeypatch.setenv('AEGIS_RECEIPT_ANCHOR_PATH',
                       str(tmp_path / 'unused-default-anchor.json'))
    from core import receipts

    lines = _build_chain(receipts, 4)
    anchor_path = tmp_path / 'receipts.anchor.json'
    assert receipts.write_daily_anchor(
        lines, anchor_path=str(anchor_path), date='2026-11-28')['ok']

    shortened = lines[:-2]
    assert receipts.verify_chain(shortened)['ok'] is True   # 删尾后仍自洽
    before = anchor_path.read_bytes()
    result = receipts.verify_chain(shortened, anchor_path=str(anchor_path))
    assert result['ok'] is False
    assert 'CHAIN_ANCHOR_MISMATCH' in [f['reason'] for f in result['failures']]
    assert anchor_path.read_bytes() == before


def test_p0_3_write_anchor_cannot_bless_tampered_chain(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    """写锚点也不能成为洗白通道：链被改写后必须拒绝覆盖旧锚点。"""
    monkeypatch.setenv('AEGIS_EVIDENCE_KEY_PATH', str(tmp_path / 'evidence.key'))
    monkeypatch.setenv('AEGIS_RECEIPT_ANCHOR_PATH',
                       str(tmp_path / 'unused-default-anchor.json'))
    from core import receipts

    lines = _build_chain(receipts)
    anchor_path = tmp_path / 'receipts.anchor.json'
    assert receipts.write_daily_anchor(
        lines, anchor_path=str(anchor_path), date='2026-11-28')['ok']
    tampered = _rechain_with_tamper(receipts, lines)
    before = anchor_path.read_bytes()
    result = receipts.write_daily_anchor(
        tampered, anchor_path=str(anchor_path), date='2026-11-28')
    assert result['ok'] is False
    assert result['reason'] == 'CHAIN_ANCHOR_MISMATCH'
    assert anchor_path.read_bytes() == before


# ======================================================================
# P0-4 · CmdScan 400 字符截断：400 之后的内容必须参与判定
# ======================================================================

def test_p0_4_cmdscan_full_scan_via_collector() -> None:
    from collector.normalize import normalize_event_data
    from core import rules_win

    for padding in (401, 4096, 1_000_000):
        command = ('C' * padding) + ' -enc SQBFAFgA'
        event = normalize_event_data({'CommandLine': command},
                                     datetime(2026, 11, 28, 12, 0, 0), 1)
        assert len(event.cmd_scan) == len(command)
        assert event.cmd_scan.endswith(' -enc SQBFAFgA')
        assert '...[truncated]' not in event.cmd_scan
        if len(command) > 600:
            assert '-enc' not in event.command_line   # 展示字段按 600 截断
            assert len(event.command_line) == 614
        else:
            assert event.command_line == command

        rules_event = rules_win.normalize_sysmon_event(
            {'CommandLine': command}, event_id=1)
        assert rules_win.match_r2(rules_event) is True
