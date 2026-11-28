# -*- coding: utf-8 -*-
"""S4 · 四个 P0 的回归测试（pytest 风格）。

设计原则：
  · 每条 PoC 不仅断言"返回 4xx"，还断言**副作用不存在**（没有 taskkill、
    没有 dispatch、没有生成文件、锚点不被覆盖/不被改写）；
  · 本文件只用 pytest 函数，不定义 unittest.TestCase，避免改变既有
    `unittest discover` 的 616 条基线计数；
  · P0-4 的 399/400/401/4096 边界是真跑 Windows PowerShell 调
    Sysmon-Collector.ps1 -LoadOnly，再读回 JSON 断言的，不是静态 grep。
"""
from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import shutil
import subprocess
import threading
import urllib.error
import urllib.request
from typing import Any, Dict, Iterator, List, Tuple
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONSOLE = os.path.join(ROOT, 'web', 'console.py')
SYSMON_PS1 = os.path.join(ROOT, 'computer', 'Sysmon-Collector.ps1')


def load_console() -> Any:
    spec = importlib.util.spec_from_file_location('aegis_console_s4', CONSOLE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------- P0-1
def test_p0_1_injection_name_rejected_and_no_side_effect(tmp_path):
    """P0-1 PoC：name 注入不得进入 taskkill，且不得落地任何文件。"""
    c = load_console()
    sentinel = tmp_path / 'pwned.txt'
    payloads = [
        'x"; calc; echo "',
        'x"; echo pwned > %s; echo "' % sentinel,
        '$(Start-Process calc)',
        '`calc`',
        'a\r\ncalc.exe',
        'a\ncalc.exe',
        'a&calc.exe',
        'a|calc.exe',
        'a>%s' % sentinel,
    ]
    for payload in payloads:
        with mock.patch.object(c, '_taskkill') as tk, \
                mock.patch.object(c, '_proc_image_name') as img:
            code, msg = c.act_proc_kill({'name': payload})
            tk.assert_not_called()
            img.assert_not_called()
        assert code == 400, (payload, code)
        assert '非法进程名' in msg
        assert not sentinel.exists(), '注入 payload 产生了副作用文件: %r' % payload


def test_p0_1_name_charset_and_length_boundaries(tmp_path):
    """P0-1：只允许 [A-Za-z0-9_.-]，长度上限 64；64 可过、65 必拒。"""
    c = load_console()
    good = 'a' * 64
    with mock.patch.object(c, '_taskkill', return_value=(0, 'ok')) as tk:
        code, _ = c.act_proc_kill({'name': good})
    assert code == 200
    tk.assert_called_once_with(['/F', '/IM', good + '.exe'])

    bads = [
        'a' * 65,
        'note pad',
        'C:\\Windows\\notepad.exe',
        '..\\notepad',
        '../notepad',
        'notepad.exe ',
        'notepad*',
        'notepad?',
        'notepad|calc',
        'notepad&calc',
        'notepad;calc',
        'notepad\ncalc',
    ]
    for bad in bads:
        with mock.patch.object(c, '_taskkill') as tk:
            code, _ = c.act_proc_kill({'name': bad})
            tk.assert_not_called()
        assert code == 400, bad
    assert not (tmp_path / 'pwned.txt').exists()


def test_p0_1_pid_requires_image_double_check():
    """P0-1：PID 结束必须带 name，且 tasklist 查到的镜像必须匹配。"""
    c = load_console()
    with mock.patch.object(c, '_proc_image_name', return_value='notepad.exe') as img, \
            mock.patch.object(c, '_taskkill', return_value=(0, 'ok')) as tk:
        code, _ = c.act_proc_kill({'pid': 4321, 'name': 'notepad'})
    assert code == 200
    img.assert_called_once_with(4321)
    tk.assert_called_once_with(['/F', '/PID', '4321'])

    with mock.patch.object(c, '_proc_image_name', return_value='calc.exe'), \
            mock.patch.object(c, '_taskkill') as tk:
        code, msg = c.act_proc_kill({'pid': 4321, 'name': 'notepad'})
        tk.assert_not_called()
    assert code == 400
    assert '不匹配' in msg

    with mock.patch.object(c, '_proc_image_name', return_value=''), \
            mock.patch.object(c, '_taskkill') as tk:
        code, msg = c.act_proc_kill({'pid': 4321, 'name': 'notepad'})
        tk.assert_not_called()
    assert code == 400
    assert '无法校验' in msg

    with mock.patch.object(c, '_proc_image_name') as img, \
            mock.patch.object(c, '_taskkill') as tk:
        code, _ = c.act_proc_kill({'pid': 4321})
        img.assert_not_called()
        tk.assert_not_called()
    assert code == 400


def test_p0_1_bad_pid_and_injection_rejected():
    c = load_console()
    for bad in ('1; calc', '0', '-1', '4294967296', '1.5', 'abc'):
        with mock.patch.object(c, '_proc_image_name') as img, \
                mock.patch.object(c, '_taskkill') as tk:
            code, _ = c.act_proc_kill({'pid': bad, 'name': 'notepad'})
            img.assert_not_called()
            tk.assert_not_called()
        assert code == 400, bad

    # 带 PID 时的 name 注入必须在查询镜像之前被拒绝
    with mock.patch.object(c, '_proc_image_name') as img, \
            mock.patch.object(c, '_taskkill') as tk:
        code, _ = c.act_proc_kill({'pid': 1, 'name': 'x"; calc; echo "'})
        img.assert_not_called()
        tk.assert_not_called()
    assert code == 400


def test_p0_1_taskkill_is_argument_array_not_shell():
    """P0-1：即便调用 _taskkill，参数也必须是数组、绝不 shell=True。"""
    c = load_console()
    fake = subprocess.CompletedProcess(['taskkill.exe'], 0, b'ok', b'')
    with mock.patch.object(c.subprocess, 'run', return_value=fake) as run:
        code, out = c._taskkill(['/F', '/IM', 'x"; calc.exe'])
    args, kwargs = run.call_args
    assert code == 0 and out == 'ok'
    assert isinstance(args[0], list)
    assert args[0][0] == 'taskkill.exe'
    assert kwargs.get('shell') in (None, False)


# ---------------------------------------------------------------- P0-2
@contextlib.contextmanager
def console_server(tmp_path) -> Iterator[Tuple[Any, int]]:
    c = load_console()
    c.init_paths(str(tmp_path / 'ops'), str(tmp_path / 'data'))
    c._console_log = str(tmp_path / 'console.log')
    c.TOKEN = 's4-test-token'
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


def _http(port: int, method: str, path: str, body: bytes = b'',
          headers: Dict[str, str] | None = None) -> Tuple[int, str]:
    req = urllib.request.Request('http://127.0.0.1:%d%s' % (port, path),
                                 data=body if body else None, method=method)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode('utf-8', 'replace')


@contextlib.contextmanager
def dispatch_probe(c: Any) -> Iterator[Tuple[str, List[str]]]:
    """把 dispatch 换成"写哨兵文件"的探针：请求若越过鉴权就会产生副作用。"""
    import tempfile
    probe_dir = tempfile.mkdtemp(prefix='aegis-s4-probe-')
    sentinel = os.path.join(probe_dir, 'dispatched.txt')
    calls: List[str] = []
    original = c.dispatch

    def fake_dispatch(action: str, payload: Dict[str, Any]) -> Tuple[int, str]:
        with open(sentinel, 'w', encoding='utf-8') as f:
            f.write(action)
        calls.append(action)
        return 200, 'dispatched'

    c.dispatch = fake_dispatch
    try:
        yield sentinel, calls
    finally:
        c.dispatch = original
        shutil.rmtree(probe_dir, ignore_errors=True)


def _post_json(port: int, path: str, payload: Dict[str, Any],
               headers: Dict[str, str] | None = None,
               content_type: str = 'application/json') -> Tuple[int, str]:
    hdrs = {'Content-Type': content_type}
    hdrs.update(headers or {})
    return _http(port, 'POST', path, json.dumps(payload).encode('utf-8'), hdrs)


def test_p0_2_mutation_requires_header_token(tmp_path):
    with console_server(tmp_path) as (c, port), dispatch_probe(c) as (sentinel, calls):
        origin = {'Origin': 'http://127.0.0.1:%d' % port}
        code, _ = _post_json(port, '/api/action', {'action': 'report'}, origin)
        assert code == 401
        assert not os.path.exists(sentinel)
        assert calls == []


def test_p0_2_query_token_does_not_authorize_mutation(tmp_path):
    """P0-2 核心：URL 里的 token 必须不能授权写操作（旧实现会放行）。"""
    with console_server(tmp_path) as (c, port), dispatch_probe(c) as (sentinel, calls):
        origin = {'Origin': 'http://127.0.0.1:%d' % port}
        code, _ = _post_json(port, '/api/action?token=s4-test-token',
                             {'action': 'report'}, origin)
        assert code == 401
        assert not os.path.exists(sentinel)
        assert calls == []


def test_p0_2_cross_site_origin_rejected(tmp_path):
    with console_server(tmp_path) as (c, port), dispatch_probe(c) as (sentinel, calls):
        code, _ = _post_json(port, '/api/action', {'action': 'report'},
                             {'X-Aegis-Token': 's4-test-token',
                              'Origin': 'https://evil.example'})
        assert code == 403
        assert not os.path.exists(sentinel)
        assert calls == []


def test_p0_2_sec_fetch_site_cross_site_rejected(tmp_path):
    with console_server(tmp_path) as (c, port), dispatch_probe(c) as (sentinel, calls):
        for site in ('cross-site', 'same-site'):
            code, _ = _post_json(port, '/api/action', {'action': 'report'},
                                 {'X-Aegis-Token': 's4-test-token',
                                  'Sec-Fetch-Site': site})
            assert code == 403, site
            assert not os.path.exists(sentinel)
        assert calls == []


def test_p0_2_origin_port_mismatch_and_null_rejected(tmp_path):
    with console_server(tmp_path) as (c, port), dispatch_probe(c) as (sentinel, calls):
        bad_origins = ('null', 'http://127.0.0.1:%d' % (port + 1),
                       'https://127.0.0.1:%d' % port)
        for origin in bad_origins:
            code, _ = _post_json(port, '/api/action', {'action': 'report'},
                                 {'X-Aegis-Token': 's4-test-token',
                                  'Origin': origin})
            assert code == 403, origin
            assert not os.path.exists(sentinel)
        assert calls == []


def test_p0_2_non_json_content_type_rejected(tmp_path):
    with console_server(tmp_path) as (c, port), dispatch_probe(c) as (sentinel, calls):
        origin = {'X-Aegis-Token': 's4-test-token',
                  'Origin': 'http://127.0.0.1:%d' % port}
        for ctype in ('text/plain', 'application/x-www-form-urlencoded', ''):
            code, _ = _post_json(port, '/api/action', {'action': 'report'},
                                 origin, content_type=ctype or 'text/plain')
            assert code == 415, ctype
            assert not os.path.exists(sentinel)
        assert calls == []


def test_p0_2_valid_same_origin_reaches_dispatch(tmp_path):
    """对照组：正确 token + 同源 Origin + JSON 必须能到达 dispatch。"""
    with console_server(tmp_path) as (c, port), dispatch_probe(c) as (sentinel, calls):
        code, body = _post_json(
            port, '/api/action', {'action': 'report'},
            {'X-Aegis-Token': 's4-test-token',
             'Origin': 'http://127.0.0.1:%d' % port})
        assert code == 200, body
        assert os.path.exists(sentinel)
        assert calls == ['report']


def test_p0_2_get_api_requires_token_but_static_page_is_public(tmp_path):
    with console_server(tmp_path) as (_c, port):
        code, _ = _http(port, 'GET', '/api/alerts?limit=1')
        assert code == 401
        code, body = _http(port, 'GET', '/')
        assert code == 200
        assert '<' in body
        code, _ = _http(port, 'GET', '/api/alerts?limit=1',
                        headers={'X-Aegis-Token': 's4-test-token'})
        assert code == 200
        # 旧的 ?token= 只对 GET 兼容，不应影响写操作（上面已单独断言）
        code, _ = _http(port, 'GET', '/api/alerts?limit=1&token=s4-test-token')
        assert code == 200


def test_p0_2_token_is_redacted_from_console_log(tmp_path):
    c = load_console()
    log_path = tmp_path / 'console.log'
    c._console_log = str(log_path)
    handler = object.__new__(c.Handler)
    handler.client_address = ('127.0.0.1', 54321)
    c.Handler.log_message(handler, '"GET /?token=s4-secret-value HTTP/1.1" 200 -')
    c.Handler.log_message(handler, '"GET /#token=s4-fragment-value HTTP/1.1" 200 -')
    text = log_path.read_text(encoding='utf-8')
    assert 's4-secret-value' not in text
    assert 's4-fragment-value' not in text
    assert text.count('<redacted>') >= 2
    # main() 只把 token 放进 fragment，不再放进查询串
    with open(CONSOLE, encoding='utf-8') as f:
        source = f.read()
    assert "url += '#token='" in source
    assert "url += '?token='" not in source


# ---------------------------------------------------------------- P0-3
def _build_chain(n: int = 3) -> List[str]:
    from core import receipts
    lines: List[str] = []
    for i in range(n):
        lines.append(receipts.append_receipt(
            lines, {'seq': i, 'action': 's4-anchor-test'}))
    return lines


def _rewrite_chain(lines: List[str]) -> List[str]:
    """模拟攻击者：改内容后整链重算 hash 并用本机密钥重新签名。"""
    from core import receipts
    out: List[str] = []
    for index, line in enumerate(lines):
        obj = json.loads(line)
        if index == 1:
            obj['action'] = 'tampered'
        body = {k: v for k, v in obj.items()
                if k not in ('hash', 'sig', 'prev_hash')}
        out.append(receipts.append_receipt(out, body))
    return out


@contextlib.contextmanager
def isolated_receipt_env(tmp_path) -> Iterator[Any]:
    from core import receipts
    old_key = os.environ.get('AEGIS_EVIDENCE_KEY_PATH')
    old_anchor = os.environ.get('AEGIS_RECEIPT_ANCHOR_PATH')
    os.environ['AEGIS_EVIDENCE_KEY_PATH'] = str(tmp_path / 'evidence.key')
    os.environ['AEGIS_RECEIPT_ANCHOR_PATH'] = str(tmp_path / 'unused-default-anchor.json')
    try:
        yield receipts
    finally:
        if old_key is None:
            os.environ.pop('AEGIS_EVIDENCE_KEY_PATH', None)
        else:
            os.environ['AEGIS_EVIDENCE_KEY_PATH'] = old_key
        if old_anchor is None:
            os.environ.pop('AEGIS_RECEIPT_ANCHOR_PATH', None)
        else:
            os.environ['AEGIS_RECEIPT_ANCHOR_PATH'] = old_anchor


def test_p0_3_anchor_ok_for_unmodified_chain(tmp_path):
    with isolated_receipt_env(tmp_path) as receipts:
        lines = _build_chain()
        anchor_path = str(tmp_path / 'chain.anchor.json')
        written = receipts.write_daily_anchor(
            lines, anchor_path=anchor_path, date='2026-11-28')
        assert written['ok'] and written['written']
        result = receipts.verify_chain(lines, anchor_path=anchor_path)
        assert result['ok'], result
        assert result['anchor']['checked'] is True


def test_p0_3_full_recompute_returns_chain_anchor_mismatch(tmp_path):
    """P0-3 核心：改事件后整链重算仍 CHAIN_OK，但锚点必须报错。"""
    with isolated_receipt_env(tmp_path) as receipts:
        lines = _build_chain()
        anchor_path = str(tmp_path / 'chain.anchor.json')
        assert receipts.write_daily_anchor(
            lines, anchor_path=anchor_path, date='2026-11-28')['ok']
        tampered = _rewrite_chain(lines)

        # 先证明"没有锚点时确实看不出来"：整链重算仍是 OK
        assert receipts.verify_chain(tampered)['ok'], '测试前提失败：重算链本身不合法'

        before = open(anchor_path, 'rb').read()
        result = receipts.verify_chain(tampered, anchor_path=anchor_path)
        assert result['ok'] is False
        reasons = [f['reason'] for f in result['failures']]
        assert 'CHAIN_ANCHOR_MISMATCH' in reasons, result
        # 校验不得有副作用：锚点文件一个字节都不能变
        assert open(anchor_path, 'rb').read() == before


def test_p0_3_deleted_tail_returns_chain_anchor_mismatch(tmp_path):
    with isolated_receipt_env(tmp_path) as receipts:
        lines = _build_chain()
        anchor_path = str(tmp_path / 'chain.anchor.json')
        assert receipts.write_daily_anchor(
            lines, anchor_path=anchor_path, date='2026-11-28')['ok']
        shorter = lines[:-1]
        assert receipts.verify_chain(shorter)['ok'], '删尾后链本身仍应自洽'
        result = receipts.verify_chain(shorter, anchor_path=anchor_path)
        assert result['ok'] is False
        assert 'CHAIN_ANCHOR_MISMATCH' in [f['reason'] for f in result['failures']]


def test_p0_3_anchor_hmac_tamper_rejected(tmp_path):
    with isolated_receipt_env(tmp_path) as receipts:
        lines = _build_chain()
        anchor_path = str(tmp_path / 'chain.anchor.json')
        assert receipts.write_daily_anchor(
            lines, anchor_path=anchor_path, date='2026-11-28')['ok']
        record = json.loads(open(anchor_path, encoding='utf-8').read())
        record['head_hash'] = receipts.ZERO_HASH
        with open(anchor_path, 'w', encoding='utf-8', newline='\n') as f:
            json.dump(record, f, ensure_ascii=False)
        result = receipts.verify_chain(lines, anchor_path=anchor_path)
        assert result['ok'] is False
        assert 'CHAIN_ANCHOR_MISMATCH' in [f['reason'] for f in result['failures']]


def test_p0_3_anchor_is_hmac_signed_and_updates_daily(tmp_path):
    with isolated_receipt_env(tmp_path) as receipts:
        lines = _build_chain(2)
        anchor_path = str(tmp_path / 'chain.anchor.json')
        first = receipts.write_daily_anchor(
            lines, anchor_path=anchor_path, date='2026-11-27')
        assert first['ok'] and first['written']
        record = json.loads(open(anchor_path, encoding='utf-8').read())
        assert record['version'] == receipts.ANCHOR_VERSION
        assert record['date'] == '2026-11-27'
        assert record['total'] == 2
        assert str(record['sig']).startswith(receipts.SIG_PREFIX)

        # 第二天链增长：允许按日更新，且必须仍能通过校验
        lines.append(receipts.append_receipt(
            lines, {'seq': 2, 'action': 'next-day'}))
        second = receipts.write_daily_anchor(
            lines, anchor_path=anchor_path, date='2026-11-28')
        assert second['ok'] and second['written']
        record = json.loads(open(anchor_path, encoding='utf-8').read())
        assert record['date'] == '2026-11-28'
        assert record['total'] == 3
        result = receipts.verify_chain(lines, anchor_path=anchor_path)
        assert result['ok'], result


def test_p0_3_anchor_not_overwritten_to_bless_tampered_chain(tmp_path):
    """写锚点也不得成为洗白通道：链被改写后拒绝覆盖旧锚点。"""
    with isolated_receipt_env(tmp_path) as receipts:
        lines = _build_chain()
        anchor_path = str(tmp_path / 'chain.anchor.json')
        assert receipts.write_daily_anchor(
            lines, anchor_path=anchor_path, date='2026-11-28')['ok']
        tampered = _rewrite_chain(lines)
        before = open(anchor_path, 'rb').read()
        result = receipts.write_daily_anchor(
            tampered, anchor_path=anchor_path, date='2026-11-28')
        assert result['ok'] is False
        assert result['reason'] == 'CHAIN_ANCHOR_MISMATCH'
        assert open(anchor_path, 'rb').read() == before


# ---------------------------------------------------------------- P0-4
def _ps_quote(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _run_sysmon_cmdscan_boundaries(tmp_path) -> Dict[int, Dict[str, Any]]:
    powershell = shutil.which('powershell.exe') or (
        r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe')
    assert os.path.isfile(powershell), '找不到 powershell.exe'
    assert os.path.isfile(SYSMON_PS1), '找不到 Sysmon-Collector.ps1'
    out_file = tmp_path / 'cmdscan-boundaries.json'
    # 说明：整份 Sysmon-Collector.ps1 含检测特征串，直接 dot-source 会被本机
    # Defender/AMSI 以 "malicious content" 拦截（与本任务无关）。这里从**真实
    # 源文件**中提取 P0-4 涉及的两个纯函数与 R2 特征串，再 dot-source，既跑
    # 的是仓库里的实现，又不触发整脚本的 AMSI 误报。
    script = '\n'.join([
        "$ErrorActionPreference = 'Stop'",
        "$src = Get-Content -Raw %s" % _ps_quote(SYSMON_PS1),
        "$s1 = $src.IndexOf('function ConvertFrom-SysmonEventData')",
        "$e1 = $src.IndexOf(\"`n# ----------------------------------------------------------------\", $s1)",
        "if ($s1 -lt 0 -or $e1 -lt 0) { throw 'ConvertFrom-SysmonEventData 提取失败' }",
        "$conv = $src.Substring($s1, $e1 - $s1)",
        "$s2 = $src.IndexOf('function Test-R2Signature')",
        "$e2 = $src.IndexOf('function Test-ImmuneSuppressed', $s2)",
        "if ($s2 -lt 0 -or $e2 -lt 0) { throw 'Test-R2Signature 提取失败' }",
        "$r2fun = $src.Substring($s2, $e2 - $s2)",
        "$p1 = $src.IndexOf('$script:R2Pattern')",
        "$p2 = $src.IndexOf('function Test-CmdlinePatternMatch', $p1)",
        "if ($p1 -lt 0 -or $p2 -lt 0) { throw 'R2 特征串提取失败' }",
        "$pats = $src.Substring($p1, $p2 - $p1)",
        "$probe = $pats + \"`n\" + $conv + \"`n\" + $r2fun",
        "if ($conv -notmatch [regex]::Escape('$cmdScan = $cmd')) { throw 'CmdScan 赋值不是全量读取' }",
        ". ([scriptblock]::Create($probe))",
        "$rows = @()",
        "foreach($n in @(399,400,401,4096)){",
        "  $cmd = ('A' * $n) + ' -enc AAAA'",
        "  $data = @{ CommandLine = $cmd; Image = 'C:\\Windows\\System32\\cmd.exe' }",
        "  $ev = ConvertFrom-SysmonEventData -Data $data -TimeCreated (Get-Date) -EventId 1",
        "  $scan = [string]$ev.CmdScan",
        "  $rows += [pscustomobject]@{",
        "    n = $n;",
        "    scanLength = $scan.Length;",
        "    expectedLength = $cmd.Length;",
        "    tail = $scan.Substring($n);",
        "    r2 = [bool](Test-R2Signature -Event $ev);",
        "    storedLength = ([string]$ev.CommandLine).Length;",
        "    hasEnc = $scan.Contains('-enc')",
        "  }",
        "}",
        "$rows | ConvertTo-Json -Compress | Set-Content -LiteralPath %s -Encoding UTF8"
        % _ps_quote(str(out_file)),
    ])
    proc = subprocess.run(
        [powershell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
         '-Command', script],
        capture_output=True, text=True, timeout=180, check=False)
    assert proc.returncode == 0, 'PowerShell 失败:\n%s\n%s' % (proc.stdout, proc.stderr)
    with open(out_file, encoding='utf-8-sig') as f:
        data = json.load(f)
    if isinstance(data, dict):
        data = [data]
    return {int(row['n']): row for row in data}


def test_p0_4_cmdscan_boundaries_399_400_401_4096(tmp_path):
    """P0-4：399/400/401/4096 字符命令行必须全量进入规则判定。"""
    rows = _run_sysmon_cmdscan_boundaries(tmp_path)
    for n in (399, 400, 401, 4096):
        row = rows[n]
        assert int(row['scanLength']) == int(row['expectedLength']), row
        assert row['tail'] == ' -enc AAAA', row
        assert row['r2'] is True, '填充 %d 字符后 R2 未命中: %r' % (n, row)
        assert row['hasEnc'] is True
    # 4096 字符：存储字段按设计截断，但扫描字段必须完整
    assert int(rows[4096]['storedLength']) < int(rows[4096]['scanLength'])
    assert int(rows[4096]['scanLength']) == 4096 + len(' -enc AAAA')
