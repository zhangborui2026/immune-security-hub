# -*- coding: utf-8 -*-
"""S8.1 覆盖率补齐 · ``web/console.py`` 纯单元层（无标记，不依赖真实控制台/PS）。

原则：

* 所有 PowerShell / 外部进程调用一律 mock，本文件**不执行任何真实处置**；
* 不写仓库文件：``_console_log`` / ``OPS`` / ``DATA_DIR`` 全部指向 pytest 的 tmp_path；
* HTTP 路由用 ``ThreadingHTTPServer(('127.0.0.1', 0))`` 动态端口（不写死 8808）。
"""
from __future__ import annotations

import contextlib
import importlib.util
import json
import subprocess
import threading
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterator, List
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONSOLE = ROOT / 'web' / 'console.py'


def load_console() -> Any:
    spec = importlib.util.spec_from_file_location('aegis_console_s8_units', str(CONSOLE))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def console(tmp_path: Path) -> Any:
    c = load_console()
    c._console_log = str(tmp_path / 'console.log')
    c.OPS = str(tmp_path / 'ops')
    Path(c.OPS).mkdir()
    c.DATA_DIR = str(tmp_path / 'data')
    Path(c.DATA_DIR, 'reports').mkdir(parents=True)
    c.TOKEN = None
    c.STATUS_CACHE.update({'ts': 0.0, 'data': None})
    c.CIV_CACHE.update({'ts': 0.0, 'data': None})
    c.CIV_STATE_PATH = str(tmp_path / 'CIV-state.json')
    c.CIV_RECEIPT_LOG = str(tmp_path / 'civ' / 'CIV-console-receipts.jsonl')
    return c


def _proc(stdout: bytes = b'', stderr: bytes = b'', code: int = 0) -> Any:
    return subprocess.CompletedProcess(['x'], code, stdout, stderr)


@contextlib.contextmanager
def serve(c: Any, token: str = '') -> Iterator[int]:
    c.TOKEN = token or None
    server = c.ThreadingHTTPServer(('127.0.0.1', 0), c.Handler)
    port = int(server.server_port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        c.TOKEN = None


def _http(port: int, method: str, path: str, body: bytes = b'',
          headers: Dict[str, str] | None = None) -> tuple:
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


def _fake_handler(c: Any, command: str = 'POST', path: str = '/',
                  headers: Dict[str, str] | None = None) -> Any:
    handler = object.__new__(c.Handler)
    handler.command = command
    handler.path = path
    handler.headers = dict(headers or {})
    handler.client_address = ('127.0.0.1', 50000)
    handler.server = SimpleNamespace(server_port=12345)
    handler.send_response = mock.Mock()
    handler.send_header = mock.Mock()
    handler.end_headers = mock.Mock()
    handler.wfile = mock.Mock()
    handler.log_message = mock.Mock()
    return handler


# ======================================================================
# 基础工具
# ======================================================================

def test_decode_falls_back_between_encodings(console: Any) -> None:
    assert console._decode('中文'.encode('gbk'), 'gbk') == '中文'
    assert console._decode(b'\xff\xfe', 'utf-8') in ('\ufffd\ufffd', '\ufffd\ufffd')


def test_init_paths_creates_data_dirs_and_survives_failure(console: Any, tmp_path: Path) -> None:
    target = tmp_path / 'fresh-data'
    console.init_paths(str(tmp_path / 'ops2'), str(target))
    assert Path(target, 'reports').is_dir()
    assert console.OPS.endswith('ops2')

    blocker = tmp_path / 'blocker'
    blocker.write_text('x', encoding='utf-8')
    console.init_paths(str(tmp_path / 'ops3'), str(blocker))   # 不得抛异常
    assert console.DATA_DIR == str(blocker)


def test_is_loopback_variants(console: Any) -> None:
    for value in ('127.0.0.1', '::1', 'localhost', '::ffff:127.0.0.1',
                  ' 127.0.0.1 '):
        assert console.is_loopback(value) is True, value
    for value in ('', None, '127.0.0.2', '192.168.1.5', '10.0.0.1',
                  '127.0.0.1.evil'):
        assert console.is_loopback(value) is False, value


def test_norm_image_name_and_proc_image_name(console: Any) -> None:
    assert console._norm_image_name(r'C:\Windows\System32\NOTEPAD.EXE') == 'notepad'
    assert console._norm_image_name('notepad') == 'notepad'
    assert console._norm_image_name('') == ''

    with mock.patch.object(console.subprocess, 'run',
                           return_value=_proc(stdout=b'"notepad.exe","4321","Console","1","1,000 K"\r\n')):
        assert console._proc_image_name(4321) == 'notepad.exe'

    with mock.patch.object(console.subprocess, 'run',
                           return_value=_proc(stdout=b'no-quoted-line\r\n')):
        assert console._proc_image_name(4321) == ''

    with mock.patch.object(console.subprocess, 'run', side_effect=OSError('nope')):
        assert console._proc_image_name(4321) == ''


def test_taskkill_uses_argument_array(console: Any) -> None:
    with mock.patch.object(console.subprocess, 'run',
                           return_value=_proc(stdout=b'ok', stderr=b'')) as run:
        code, out = console._taskkill(['/F', '/IM', 'notepad.exe'])
    assert code == 0 and out == 'ok'
    args, kwargs = run.call_args
    assert isinstance(args[0], list)
    assert kwargs.get('shell') in (None, False)


def test_log_and_asset_path(console: Any, tmp_path: Path) -> None:
    console.log('hello')
    assert 'hello' in Path(console._console_log).read_text(encoding='utf-8')

    console._console_log = str(tmp_path)   # 目录 → 写入失败被吞掉
    console.log('still-safe')

    assert console.asset_path('') == ''
    assert console.asset_path('missing-asset.png').endswith('missing-asset.png')
    asset_dir = Path(console.OPS, 'assets')
    asset_dir.mkdir(parents=True)
    (asset_dir / 'x.svg').write_text('<svg/>', encoding='utf-8')
    assert console.asset_path('x.svg') == str(asset_dir / 'x.svg')


def test_auth_origin_and_content_type_helpers(console: Any) -> None:
    handler = _fake_handler(console, 'GET', '/', {'Host': '127.0.0.1:12345'})
    console.TOKEN = None
    assert handler._auth_ok() is True                 # 无 token，本机 GET 放行
    assert handler._auth_ok(require=True) is False    # 写操作必须 token
    handler.client_address = ('10.0.0.8', 1)
    assert handler._auth_ok() is False                # 非本机 GET 拒绝

    console.TOKEN = 't0ken'
    handler.client_address = ('127.0.0.1', 1)
    assert handler._auth_ok() is False
    handler.headers['X-Aegis-Token'] = 't0ken'
    assert handler._auth_ok() is True
    handler.headers = {'Host': '127.0.0.1:12345'}
    assert handler._auth_ok(allow_query=True) is False
    handler.path = '/?token=t0ken'
    assert handler._auth_ok(allow_query=True) is True
    handler.path = '/'
    assert handler._auth_ok(public_static=True) is True

    assert handler._request_port() == 12345
    handler.headers = {'Host': 'localhost:9999'}
    assert handler._request_port() == 9999
    handler.headers = {'Host': 'bad:port'}
    assert handler._request_port() == 12345

    handler.headers = {'Host': '127.0.0.1:12345'}
    assert handler._same_origin_ok('http://127.0.0.1:12345') is True
    assert handler._same_origin_ok('http://localhost:12345') is True
    assert handler._same_origin_ok('null') is False
    assert handler._same_origin_ok('https://127.0.0.1:12345') is False
    assert handler._same_origin_ok('http://127.0.0.1:12346') is False
    assert handler._same_origin_ok('http://10.0.0.9:12345') is False
    assert handler._same_origin_ok('not-a-url') is False
    assert handler._same_origin_ok('http://127.0.0.1:bad') is False

    assert handler._origin_ok() is True
    handler.headers['Sec-Fetch-Site'] = 'cross-site'
    assert handler._origin_ok() is False
    handler.headers['Sec-Fetch-Site'] = 'same-origin'
    handler.headers['Origin'] = 'http://127.0.0.1:12345'
    assert handler._origin_ok() is True

    handler.headers['Content-Type'] = 'application/json; charset=utf-8'
    assert handler._json_content_type() is True
    handler.headers['Content-Type'] = 'text/plain'
    assert handler._json_content_type() is False


def test_send_swallows_broken_connection(console: Any) -> None:
    handler = _fake_handler(console)
    handler.wfile.write.side_effect = ConnectionResetError('gone')
    handler._send(200, '{"ok": true}')
    handler._send(200, 'text', 'text/plain; charset=utf-8')
    assert handler.send_response.call_count == 2


# ======================================================================
# 数据读取：status / metrics / logs / alerts / tolerance
# ======================================================================

def test_get_status_success_cache_and_failure_paths(console: Any, tmp_path: Path) -> None:
    console.DATA_DIR = str(tmp_path / 'status-data')

    def fake_run_ps(args: List[str], timeout: int = 0) -> Any:
        out_file = args[args.index('-OutFile') + 1]
        Path(out_file).parent.mkdir(parents=True, exist_ok=True)
        Path(out_file).write_text(json.dumps({'ok': True, 'metrics': {'cpuPct': 1}}),
                                  encoding='utf-8')
        return 0, ''

    with mock.patch.object(console, 'run_ps', fake_run_ps):
        first = console.get_status()
        assert first['ok'] is True
        cached = console.get_status()
        assert cached is first                       # TTL 缓存命中
        forced = console.get_status(force=True)
        assert forced['ok'] is True

    with mock.patch.object(console, 'run_ps', return_value=(1, 'boom')):
        console.DATA_DIR = str(tmp_path / 'status-data-2')
        assert console.get_status(force=True)['error'] == 'status failed'

    with mock.patch.object(console, 'run_ps', return_value=(0, '')):
        console.DATA_DIR = str(tmp_path / 'status-data-3')
        assert console.get_status(force=True)['error'] == 'status failed'

    console.HERE = str(tmp_path / 'no-script-here')
    assert 'Get-Status.ps1' in console.get_status(force=True)['error']


def test_get_status_parse_error(console: Any, tmp_path: Path) -> None:
    console.DATA_DIR = str(tmp_path / 'status-data')

    def fake_run_ps(args: List[str], timeout: int = 0) -> Any:
        out_file = args[args.index('-OutFile') + 1]
        Path(out_file).parent.mkdir(parents=True, exist_ok=True)
        Path(out_file).write_text('{not json', encoding='utf-8')
        return 0, ''

    with mock.patch.object(console, 'run_ps', fake_run_ps):
        assert console.get_status(force=True)['error'] == 'status parse failed'


def test_get_metrics_paths(console: Any) -> None:
    with mock.patch.object(console, 'run_ps', return_value=(1, 'err')):
        assert 'error' in console.get_metrics()
    with mock.patch.object(console, 'run_ps',
                           return_value=(0, 'noise\n{"cpu": 1}')):
        assert console.get_metrics() == {'cpu': 1}
    with mock.patch.object(console, 'run_ps', return_value=(0, 'not json')):
        assert console.get_metrics()['error'] == 'parse failed'


def test_read_log_paths(console: Any, tmp_path: Path) -> None:
    assert '日志不存在' in console.read_log('not-allowed')
    assert '日志不存在' in console.read_log('sample.log')

    log_path = tmp_path / 'sample.log'
    log_path.write_text('alpha\nbeta\nBETA error\n', encoding='utf-8')
    console.LOG_ALLOW['sample.log'] = str(log_path)
    assert 'beta' in console.read_log('sample.log', lines=2)
    assert console.read_log('sample.log', keyword='beta').lower().count('beta') == 2
    assert console.read_log('sample.log', keyword='nothing') == '（无匹配行）'

    console.LOG_ALLOW['broken.log'] = str(tmp_path)
    with mock.patch.object(console.os.path, 'isfile', return_value=True):
        assert '读取失败' in console.read_log('broken.log')


def test_read_alerts_paths(console: Any, tmp_path: Path) -> None:
    console.ALERT_LOG = str(tmp_path / 'alerts.jsonl')
    missing = console.read_alerts()
    assert missing['items'] == [] and '不存在' in missing['hint']

    Path(console.ALERT_LOG).write_text(
        '\n'.join(['{"rule": "R1"}', '', 'not-json', '{"rule": "R2"}']) + '\n',
        encoding='utf-8')
    result = console.read_alerts(limit=1)
    assert result['items'] == [{'rule': 'R2'}]
    assert result['hint'] == ''

    console.ALERT_LOG = str(tmp_path / 'alerts-as-dir')
    Path(console.ALERT_LOG).mkdir()
    with mock.patch.object(console.os.path, 'isfile', return_value=True):
        assert '读取失败' in console.read_alerts()['hint']


def test_read_tolerance_paths(console: Any, tmp_path: Path) -> None:
    missing = console.read_tolerance()
    assert 'error' in missing

    computer = Path(console.OPS, 'computer')
    computer.mkdir(parents=True)
    (computer / 'immune-tolerance.json').write_text(
        json.dumps({'processNames': ['dev.exe']}), encoding='utf-8')
    assert console.read_tolerance() == {'processNames': ['dev.exe']}


def test_list_processes_paths(console: Any) -> None:
    with mock.patch.object(console, 'run_ps', return_value=(1, 'err')):
        assert console.list_processes() == []
    with mock.patch.object(console, 'run_ps', return_value=(0, 'not-json')):
        assert console.list_processes() == []
    with mock.patch.object(console, 'run_ps',
                           return_value=(0, '{"name": "notepad", "pid": 1}')):
        assert console.list_processes() == [{'name': 'notepad', 'pid': 1}]
    with mock.patch.object(console, 'run_ps',
                           return_value=(0, '[{"name": "notepad"}, {"name": "calc"}]')):
        result = console.list_processes('note')
    assert [item['name'] for item in result] == ['notepad']

    with mock.patch.object(console, 'run_ps',
                           return_value=(0, '[]')) as run:
        assert console.list_processes("o'note") == []
    assert "o''note" in run.call_args[0][0][1]


# ======================================================================
# CIV 只读诊断 / 手动「抚」
# ======================================================================

def _fake_diag() -> Any:
    return SimpleNamespace(
        as_of='2026-11-28T12:00:00', stage='S2', stage_label='警觉', index=42,
        cd4=10, cd4_percent=50, broken=[], unknown=[], strains=['R2'],
        silent_strains=[], viral_load=3, window_hours=24, notes=['note'],
        assets=[SimpleNamespace(to_dict=lambda: {'name': 'a'})])


def _fake_action(key: str = 'repair:one', kind: str = 'pacify',
                 destructive: bool = False) -> Any:
    return SimpleNamespace(key=key, kind=kind, destructive=destructive,
                           to_dict=lambda: {'key': key, 'kind': kind})


def _fake_plan(actions: List[Any] | None = None) -> Any:
    actions = actions or []
    return SimpleNamespace(pacify=actions, eradicate=[], blocked=[], notes=['n'])


def test_civ_import_and_posture_and_commands(console: Any) -> None:
    from core import civ as real_civ
    assert console._civ_import() is real_civ

    with mock.patch('adapters.windows.civ.collect_posture',
                    return_value={'probes': []}):
        assert console.collect_civ_posture() == {'probes': []}
    with mock.patch('adapters.windows.civ.to_commands', return_value=['echo 1']):
        assert console.civ_to_commands(object()) == ['echo 1']


def test_civ_alert_objects_maps_and_skips_bad_items(console: Any) -> None:
    with mock.patch.object(console, 'read_alerts', return_value={'items': [
        {'ruleName': 'R2', 'rule_name': None, 'severity': 'high'},
        'not-a-dict',
        {'rule': 'R1'},
    ]}):
        alerts = console._civ_alert_objects()
    assert len(alerts) == 2
    assert alerts[0].rule_name == 'R2'


def test_civ_rounds_and_state(console: Any, tmp_path: Path) -> None:
    assert console._civ_read_rounds() == 0
    Path(console.CIV_STATE_PATH).write_text('{"rounds": 4}', encoding='utf-8')
    assert console._civ_read_rounds() == 4
    Path(console.CIV_STATE_PATH).write_text('bad json', encoding='utf-8')
    assert console._civ_read_rounds() == 0

    assert console._civ_save_state(5, 'pacify', 'done') is True
    saved = json.loads(Path(console.CIV_STATE_PATH).read_text(encoding='utf-8'))
    assert saved['rounds'] == 5 and saved['lastPacify']
    assert saved['history'][-1]['event'] == 'pacify'

    console.CIV_STATE_PATH = str(tmp_path)   # 目录 → 写失败
    assert console._civ_save_state(6, 'x', 'y') is False


def test_civ_write_receipt_success_and_failure(console: Any, tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv('AEGIS_EVIDENCE_KEY_PATH', str(tmp_path / 'key'))
    monkeypatch.setenv('AEGIS_RECEIPT_ANCHOR_PATH', str(tmp_path / 'anchor.json'))
    receipt, error = console._civ_write_receipt(
        '127.0.0.1', _fake_diag(),
        [{'key': 'repair:one', 'command': 'echo 1'}],
        [{'key': 'repair:two'}], 0, 1)
    assert error == '' and receipt['path'] == console.CIV_RECEIPT_LOG
    assert Path(console.CIV_RECEIPT_LOG).is_file()

    from core import receipts
    with mock.patch.object(receipts, 'append_receipt', side_effect=RuntimeError('boom')):
        receipt, error = console._civ_write_receipt('127.0.0.1', _fake_diag(), [], [], 0, 0)
    assert receipt is None and 'AI-CAP 回执写入失败' in error


def test_civ_diagnose_and_plan_and_payload(console: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_civ = SimpleNamespace(diagnose=lambda **kw: _fake_diag(),
                               plan=lambda *a, **kw: _fake_plan())
    monkeypatch.setattr(console, '_civ_import', lambda: fake_civ)
    monkeypatch.setattr(console, 'collect_civ_posture', lambda: {})
    monkeypatch.setattr(console, '_civ_alert_objects', lambda limit=200: [])
    monkeypatch.setattr(console, '_civ_read_rounds', lambda: 3)

    civ, diag, aplan, rounds = console._civ_diagnose_and_plan()
    assert civ is fake_civ and diag.stage == 'S2' and rounds == 3
    assert console._civ_actions_payload(aplan) == {
        'pacify': [], 'eradicate': [], 'blocked': [], 'notes': ['n']}


def test_get_civ_cache_success_and_error(console: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    console.CIV_CACHE.update({'ts': 0.0, 'data': None})
    fake_civ = SimpleNamespace(KIND_PACIFY='pacify')
    monkeypatch.setattr(console, '_civ_diagnose_and_plan',
                        lambda: (fake_civ, _fake_diag(),
                                 _fake_plan([_fake_action()]), 2))
    payload = console.get_civ()
    assert payload['ok'] is True and payload['can_pacify'] is True
    cached = console.get_civ()
    assert cached['cached'] is True

    monkeypatch.setattr(console, '_civ_diagnose_and_plan',
                        lambda: (_ for _ in ()).throw(RuntimeError('nope')))
    failed = console.get_civ(force=True)
    assert failed['ok'] is False and 'CIV 诊断失败' in failed['error']


def test_select_pacify_actions_filters(console: Any) -> None:
    civ = SimpleNamespace(KIND_PACIFY='pacify')
    good = _fake_action('repair:one')
    wrong_kind = _fake_action('repair:two', kind='eradicate')
    destructive = _fake_action('freeze:three', destructive=True)
    unknown_head = _fake_action('unknown:four')
    selected = console._select_pacify_actions(
        SimpleNamespace(pacify=[good, wrong_kind, destructive, unknown_head]), civ)
    assert [action.key for action in selected] == ['repair:one']
    assert console._select_pacify_actions(SimpleNamespace(pacify=None), civ) == []


def test_civ_command_forbidden_and_runner(console: Any) -> None:
    for command in ('-Stage Eradicate', 'Invoke-CIVResponse.ps1', 'strike:x',
                    'pursue:y', 'Eradicate'):
        assert console._civ_command_forbidden(command) is True
    assert console._civ_command_forbidden('Get-Service Sysmon64') is False
    assert console._civ_command_forbidden(None) is False

    with mock.patch.object(console, 'run_ps', return_value=(0, 'ok')):
        assert console._run_civ_command('echo 1') == (0, 'ok')


def test_pacify_civ_rejects_non_loopback_and_bad_confirm(console: Any) -> None:
    code, body = console.pacify_civ('10.0.0.9', {'confirm': 'pacify'})
    assert code == 403 and body['ok'] is False
    code, body = console.pacify_civ('127.0.0.1', {})
    assert code == 400 and '二次确认' in body['error']
    code, body = console.pacify_civ('127.0.0.1', 'not-a-dict')
    assert code == 400


def test_pacify_civ_diagnose_failure(console: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(console, '_civ_diagnose_and_plan',
                        lambda: (_ for _ in ()).throw(RuntimeError('boom')))
    code, body = console.pacify_civ('127.0.0.1', {'confirm': 'pacify'})
    assert code == 500 and 'CIV 诊断失败' in body['error']


def test_pacify_civ_no_actions(console: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_civ = SimpleNamespace(KIND_PACIFY='pacify')
    monkeypatch.setattr(console, '_civ_diagnose_and_plan',
                        lambda: (fake_civ, _fake_diag(), _fake_plan([]), 1))
    code, body = console.pacify_civ('127.0.0.1', {'confirm': 'pacify'})
    assert code == 200 and body['executed'] == [] and body['rounds'] == 1


def test_pacify_civ_executes_filters_and_records(console: Any,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    fake_civ = SimpleNamespace(KIND_PACIFY='pacify')
    action = _fake_action('repair:one')
    monkeypatch.setattr(console, '_civ_diagnose_and_plan',
                        lambda: (fake_civ, _fake_diag(), _fake_plan([action]), 2))
    monkeypatch.setattr(console, 'civ_to_commands',
                        lambda act: ['echo ok', '# comment', '',
                                     'Invoke-CIVResponse -Stage Eradicate',
                                     'echo fail'])
    saved = {}
    monkeypatch.setattr(console, '_civ_save_state',
                        lambda rounds, event, detail: saved.update(
                            {'rounds': rounds, 'event': event}) or True)
    receipts = {}
    monkeypatch.setattr(console, '_civ_write_receipt',
                        lambda *args: (receipts.update({'called': True}) or
                                       ({'path': 'receipt.jsonl'}, '')))

    def runner(command: str) -> Any:
        return (0, 'ok') if command == 'echo ok' else (1, 'fail')

    code, body = console.pacify_civ('127.0.0.1', {'confirm': 'pacify'}, runner=runner)
    assert code == 500                       # 有失败 → 500
    assert [item['command'] for item in body['executed']] == ['echo ok']
    failed_commands = [item['command'] for item in body['failed']]
    assert 'Invoke-CIVResponse -Stage Eradicate' in failed_commands
    assert 'echo fail' in failed_commands
    assert saved['rounds'] == 3 and saved['event'] == 'pacify'
    assert receipts['called'] is True
    assert body['next_rounds'] == 3

    # runner 抛异常 + 命令翻译失败的分支
    monkeypatch.setattr(console, 'civ_to_commands',
                        lambda act: (_ for _ in ()).throw(RuntimeError('translate')))
    code, body = console.pacify_civ('127.0.0.1', {'confirm': 'pacify'})
    assert code == 500
    assert '命令翻译失败' in body['failed'][0]['error']

    monkeypatch.setattr(console, 'civ_to_commands', lambda act: ['echo boom'])
    def raising_runner(command: str) -> Any:
        raise OSError('runner down')
    code, body = console.pacify_civ('127.0.0.1', {'confirm': 'pacify'},
                                    runner=raising_runner)
    assert code == 500 and '执行异常' in body['failed'][0]['error']


# ======================================================================
# 动作：act_* 与 dispatch
# ======================================================================

def test_act_task_and_daemon_restart(console: Any) -> None:
    assert console.act_task('not-in-list')[0] == 400
    with mock.patch.object(console, 'run_ps', return_value=(0, 'ok')) as run:
        assert console.act_task('Guardian', True) == (200, 'ok')
        assert '/Run' in run.call_args[0][0][1]
        assert console.act_task('Guardian', False) == (200, 'ok')
    with mock.patch.object(console, 'run_ps', return_value=(0, '')):
        assert console.act_task('Guardian')[1].startswith('执行完成')

    assert console.act_daemon_restart('nope')[0] == 400
    with mock.patch.object(console, 'run_ps', return_value=(0, 'killed=1 now=1')):
        assert console.act_daemon_restart('Monitor') == (200, 'killed=1 now=1')


def test_act_service(console: Any) -> None:
    assert console.act_service('nope') == (400, '未知服务动作')
    for mode in ('start', 'stop', 'restart'):
        with mock.patch.object(console, 'run_ps', return_value=(0, 'status=Running')) as run:
            assert console.act_service(mode)[0] == 200
        assert mode.capitalize() + '-Service' in run.call_args[0][0][1]


def test_act_immune_validation_and_args(console: Any) -> None:
    assert console.act_immune({'name': 'x'})[0] == 400       # 脚本缺失
    script = Path(console.OPS, 'computer', 'Add-ImmuneTolerance.ps1')
    script.parent.mkdir(parents=True)
    script.write_text('# stub', encoding='utf-8')

    assert console.act_immune({'name': ''})[0] == 400
    assert console.act_immune({'name': 'bad name!'})[0] == 400
    with mock.patch.object(console, 'run_ps', return_value=(0, 'ok')) as run:
        code, _ = console.act_immune({'name': 'dev.exe', 'category': 'devTools',
                                      'undo': True, 'preview': True})
    assert code == 200
    args = run.call_args[0][0]
    assert '-Category' in args and '-Undo' in args and '-Preview' in args


def test_act_script(console: Any) -> None:
    assert console.act_script('fim')[0] == 400
    assert console.act_script('unknown')[0] == 400
    for key, filename in (('fim', 'Verify-ImmuneTolerance.ps1'),
                          ('deepclean_preview', 'Deep-Cleaner.ps1')):
        script = Path(console.OPS, 'computer', filename)
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text('# stub', encoding='utf-8')
        with mock.patch.object(console, 'run_ps', return_value=(0, 'ok')):
            assert console.act_script(key) == (200, 'ok')


def test_act_guerrilla(console: Any) -> None:
    assert console.act_guerrilla({'phase': 'Harass'})[0] == 400
    script = Path(console.OPS, 'computer', 'Guerrilla-Response.ps1')
    script.parent.mkdir(parents=True)
    script.write_text('# stub', encoding='utf-8')
    assert console.act_guerrilla({'phase': 'Eradicate'})[0] == 400
    with mock.patch.object(console, 'run_ps', return_value=(0, 'ok')) as run:
        assert console.act_guerrilla({'phase': 'Retreat', 'target': 'x.exe'})[0] == 200
    assert '-Target' in run.call_args[0][0]


def test_act_sysmon_once(console: Any) -> None:
    assert console.act_sysmon_once({})[0] == 400
    script = Path(console.OPS, 'computer', 'Sysmon-Collector.ps1')
    script.parent.mkdir(parents=True)
    script.write_text('# stub', encoding='utf-8')
    with mock.patch.object(console, 'run_ps', return_value=(0, 'done')):
        assert console.act_sysmon_once({'minutes': 5}) == (200, 'done')
    with mock.patch.object(console, 'run_ps', return_value=(0, '')):
        code, out = console.act_sysmon_once({})
    assert code == 200 and '检测完成' in out


def test_act_report_success_and_failure(console: Any, tmp_path: Path) -> None:
    with mock.patch.object(console, 'get_status', return_value={'error': 'bad'}):
        assert console.act_report()[0] == 500

    status = {
        'time': '2026-11-28T12:00:00', 'host': 'host', 'opsRoot': console.OPS,
        'opsFound': True,
        'metrics': {'cpuPct': 1, 'memUsedMB': 2, 'memTotalMB': 3, 'memPct': 4,
                    'diskFreeGB': 5, 'diskTotalGB': 6, 'diskPct': 7, 'procs': 8},
        'immune': {'categories': ['devTools'], 'processNames': 1, 'hardPaths': 2,
                   'pathPrefixes': 3, 'cmdlinePatterns': 4, 'forbidden': 5},
        'daemons': [{'name': 'Guardian', 'alive': True, 'pids': [1]}],
        'services': [{'name': 'Sysmon64', 'status': 'Running'}],
        'tasks': [{'name': 'AegisGuardian', 'state': 'Ready', 'last': 'x',
                   'next': 'y', 'lastResult': 0}],
        'events': [{'source': 'sysmon', 'text': 'event'}],
    }
    with mock.patch.object(console, 'get_status', return_value=status):
        code, out = console.act_report()
    assert code == 200 and '报告已生成' in out
    reports = list(Path(console.DATA_DIR, 'reports').glob('status_*.md'))
    assert reports and 'Guardian' in reports[0].read_text(encoding='utf-8')


def test_dispatch_routes(console: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: List[str] = []

    def record(name: str, value: Any = (200, 'ok')) -> Any:
        def inner(*args: Any, **kwargs: Any) -> Any:
            calls.append(name)
            return value
        return inner

    monkeypatch.setattr(console, 'act_task', record('task_run'))
    monkeypatch.setattr(console, 'act_daemon_restart', record('daemon'))
    monkeypatch.setattr(console, 'act_service', record('service'))
    monkeypatch.setattr(console, 'act_immune', record('immune'))
    monkeypatch.setattr(console, 'act_script', record('script'))
    monkeypatch.setattr(console, 'act_guerrilla', record('guerrilla'))
    monkeypatch.setattr(console, 'act_proc_kill', record('proc_kill'))
    monkeypatch.setattr(console, 'act_sysmon_once', record('sysmon_once'))
    monkeypatch.setattr(console, 'act_report', record('report'))

    for action in ('task_run', 'task_end', 'daemon_restart', 'svc_start',
                   'svc_stop', 'svc_restart', 'immune', 'fim',
                   'deepclean_preview', 'guerrilla', 'proc_kill',
                   'sysmon_once', 'report'):
        assert console.dispatch(action, {})[0] == 200, action
    assert console.dispatch('unknown', {})[0] == 400
    assert len(calls) == 13

    console.OPS = str(Path(console.OPS) / 'missing')
    assert console.dispatch('proc_kill', {})[0] == 400


# ======================================================================
# HTTP 路由（真实监听 127.0.0.1:0）
# ======================================================================

def test_http_get_routes(console: Any, tmp_path: Path) -> None:
    asset = tmp_path / 'x.svg'
    asset.write_text('<svg/>', encoding='utf-8')
    with mock.patch.object(console, 'get_status', return_value={'ok': True}), \
            mock.patch.object(console, 'get_metrics', return_value={'cpu': 1}), \
            mock.patch.object(console, 'list_processes',
                              return_value=[{'name': 'a'}]), \
            mock.patch.object(console, 'read_alerts',
                              return_value={'items': [], 'hint': ''}), \
            mock.patch.object(console, 'read_tolerance',
                              return_value={'categories': []}), \
            mock.patch.object(console, 'get_civ', return_value={'ok': True}), \
            mock.patch.object(console, 'read_log', return_value='log-line'), \
            mock.patch.object(console, 'asset_path',
                              side_effect=lambda name: str(asset)
                              if name in ('x.svg', 'favicon.ico')
                              else str(tmp_path / 'missing')):
        with serve(console) as port:
            for path in ('/', '/index.html', '/favicon.ico', '/assets/x.svg',
                         '/api/status', '/api/status?refresh=1', '/api/metrics',
                         '/api/processes?q=a', '/api/alerts?limit=5',
                         '/api/tolerance', '/api/civ', '/api/civ?refresh=1',
                         '/api/logs?name=Guardian.log&lines=5&kw=x'):
                code, _body = _http(port, 'GET', path)
                assert code == 200, path
            code, _ = _http(port, 'GET', '/api/definitely-missing')
            assert code == 404
            code, _ = _http(port, 'GET', '/assets/missing.svg')
            assert code == 404


def test_http_post_routes_and_bad_json(console: Any, tmp_path: Path) -> None:
    dispatch_calls: List[str] = []
    with mock.patch.object(console, 'dispatch',
                           side_effect=lambda action, payload: (
                               dispatch_calls.append(action) or (200, 'ok'))), \
            mock.patch.object(console, 'pacify_civ',
                              return_value=(200, {'ok': True})):
        with serve(console, token='tok') as port:
            headers = {'Content-Type': 'application/json', 'X-Aegis-Token': 'tok',
                       'Origin': 'http://127.0.0.1:%d' % port}
            code, _ = _http(port, 'POST', '/api/action',
                            json.dumps({'action': 'report'}).encode(), headers)
            assert code == 200 and dispatch_calls == ['report']
            code, _ = _http(port, 'POST', '/api/civ/pacify',
                            json.dumps({'confirm': 'pacify'}).encode(), headers)
            assert code == 200
            code, _ = _http(port, 'POST', '/api/action', b'{bad-json', headers)
            assert code == 400
            code, _ = _http(port, 'POST', '/api/unknown',
                            json.dumps({}).encode(), headers)
            assert code == 404


def test_http_file_helper_and_public_routes(console: Any, tmp_path: Path) -> None:
    file_path = tmp_path / 'a.txt'
    file_path.write_text('hello', encoding='utf-8')
    with mock.patch.object(console, 'read_alerts',
                           return_value={'items': [], 'hint': ''}):
        with serve(console) as port:
            assert _http(port, 'GET', '/')[0] == 200       # 首页匿名可读
            assert _http(port, 'GET', '/api/alerts')[0] == 200  # 无 token 本机 GET 可读

    handler = _fake_handler(console)
    handler._file(str(tmp_path / 'missing'), 'text/plain')
    handler._file(str(file_path), 'text/plain')
    assert handler.send_response.call_args_list[-1][0][0] == 200


# ======================================================================
# main()：参数校验 / 启动 / 退出
# ======================================================================

class _FakeServer:
    def __init__(self, address: Any, handler: Any) -> None:
        self.address = address
        self.handler = handler
        self.server_port = 0
        self.closed = False

    def serve_forever(self) -> None:
        raise KeyboardInterrupt

    def server_close(self) -> None:
        self.closed = True


def test_main_requires_token_for_non_loopback(console: Any,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    with mock.patch.object(console.sys, 'argv', ['console.py', '--host', '0.0.0.0']):
        assert console.main() == 2
    assert '需要同时提供 --token' in capsys.readouterr().out


def test_main_starts_and_stops_cleanly(console: Any, tmp_path: Path,
                                       capsys: pytest.CaptureFixture[str]) -> None:
    servers: List[_FakeServer] = []

    def fake_server(address: Any, handler: Any) -> _FakeServer:
        server = _FakeServer(address, handler)
        servers.append(server)
        return server

    argv = ['console.py', '--port', '0', '--host', '127.0.0.1', '--no-open',
            '--token', 'tok', '--ops-root', str(tmp_path / 'ops'),
            '--data-dir', str(tmp_path / 'data')]
    with mock.patch.object(console.sys, 'argv', argv), \
            mock.patch.object(console, 'ThreadingHTTPServer', fake_server):
        console.main()
    output = capsys.readouterr().out
    assert '#token=tok' in output
    assert '已启用访问令牌' in output
    assert servers and servers[0].closed


def test_main_without_token_prints_notice_and_opens_browser(console: Any,
                                                            tmp_path: Path,
                                                            capsys: pytest.CaptureFixture[str]) -> None:
    opened: List[str] = []

    class ImmediateTimer:
        def __init__(self, _interval: float, function: Any) -> None:
            self.function = function
            self.daemon = False

        def start(self) -> None:
            self.function()

        def cancel(self) -> None:
            return None

    argv = ['console.py', '--port', '0', '--ops-root', str(tmp_path / 'ops'),
            '--data-dir', str(tmp_path / 'data')]
    with mock.patch.object(console.sys, 'argv', argv), \
            mock.patch.object(console, 'ThreadingHTTPServer', _FakeServer), \
            mock.patch.object(console.threading, 'Timer', ImmediateTimer), \
            mock.patch.object(console.webbrowser, 'open',
                              side_effect=lambda url: opened.append(url)):
        console.main()
    output = capsys.readouterr().out
    assert '未配置 --token' in output
    assert opened and opened[0].startswith('http://127.0.0.1')
