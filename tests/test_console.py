# -*- coding: utf-8 -*-
"""console.py 单元测试（标准库 unittest，无第三方依赖）。

运行：
    python -m unittest discover -s tests -p "test_*.py" -v

覆盖：路径初始化、告警解析、白名单读取、日志读取、资源路径防穿越、
     路由分发、页面常量。不启动 HTTP 服务、不调用 PowerShell。
"""

import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

CONSOLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'web', 'console.py')


def load_console():
    spec = importlib.util.spec_from_file_location('aegis_console_under_test', CONSOLE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ConsoleTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name != 'nt':
            raise unittest.SkipTest('web/console.py 是 Windows 侧组件（调用 PowerShell），非 Windows 平台跳过')
        cls.c = load_console()

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aegis-console-test-')
        self.ops = os.path.join(self.tmp, 'ops')
        self.data = os.path.join(self.tmp, 'data')
        os.makedirs(os.path.join(self.ops, 'computer'), exist_ok=True)
        os.makedirs(os.path.join(self.ops, 'assets'), exist_ok=True)
        self.c.init_paths(self.ops, self.data)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- helpers ----
    def write(self, relpath, text, encoding='utf-8'):
        p = os.path.join(self.ops, relpath)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with io.open(p, 'w', encoding=encoding, newline='\n') as f:
            f.write(text)
        return p


class TestPaths(ConsoleTestBase):
    def test_init_paths_creates_reports_dir(self):
        self.assertTrue(os.path.isdir(os.path.join(self.data, 'reports')))

    def test_computer_joins_under_ops(self):
        p = self.c.computer('immune-tolerance.json')
        self.assertEqual(os.path.normpath(p), os.path.normpath(os.path.join(self.ops, 'computer', 'immune-tolerance.json')))

    def test_init_paths_ignores_empty_root(self):
        self.c.init_paths(None, self.data)
        self.assertEqual(self.c.OPS, self.c.DEFAULT_OPS)


class TestDecode(ConsoleTestBase):
    def test_utf8_bytes(self):
        self.assertEqual(self.c._decode('中文'.encode('utf-8'), 'utf-8'), '中文')

    def test_gbk_bytes_with_gbk_preference(self):
        raw = '中文'.encode('gbk')
        self.assertEqual(self.c._decode(raw, 'gbk'), '中文')

    def test_unknown_encoding_falls_back(self):
        # prefer 乱填时，仍应能解码 UTF-8 内容而不是抛异常
        self.assertEqual(self.c._decode('hello'.encode('utf-8'), 'no-such-encoding'), 'hello')

    def test_invalid_bytes_never_raise(self):
        out = self.c._decode(b'\xff\xfe\x00bad', 'gbk')
        self.assertIsInstance(out, str)


class TestReadAlerts(ConsoleTestBase):
    def _set_alert_log(self, content):
        p = os.path.join(self.tmp, 'Sysmon-Alerts.jsonl')
        with io.open(p, 'w', encoding='utf-8', newline='\n') as f:
            f.write(content)
        self.c.ALERT_LOG = p
        return p

    def test_missing_log_returns_hint(self):
        self.c.ALERT_LOG = os.path.join(self.tmp, 'nope.jsonl')
        r = self.c.read_alerts()
        self.assertEqual(r['items'], [])
        self.assertTrue(r['hint'])

    def test_parses_jsonl_and_reverses(self):
        lines = [
            json.dumps({'ts': '2026-11-06T10:00:00', 'rule': 'R1'}),
            json.dumps({'ts': '2026-11-06T10:01:00', 'rule': 'R16'}),
        ]
        self._set_alert_log('\n'.join(lines) + '\n')
        r = self.c.read_alerts()
        self.assertEqual(len(r['items']), 2)
        self.assertEqual(r['items'][0]['rule'], 'R16')  # 倒序：最新在前

    def test_skips_malformed_lines(self):
        content = '{"rule":"R1"}\nNOT-JSON\n{"rule":"R2"}\n'
        self._set_alert_log(content)
        r = self.c.read_alerts()
        self.assertEqual([x['rule'] for x in r['items']], ['R2', 'R1'])

    def test_limit_is_respected(self):
        content = '\n'.join(json.dumps({'i': i}) for i in range(10)) + '\n'
        self._set_alert_log(content)
        r = self.c.read_alerts(limit=3)
        self.assertEqual(len(r['items']), 3)
        self.assertEqual(r['items'][0]['i'], 9)


class TestReadTolerance(ConsoleTestBase):
    def test_missing_file_returns_error_dict(self):
        r = self.c.read_tolerance()
        self.assertIn('error', r)

    def test_reads_utf8_bom_json(self):
        payload = {'version': 13, 'categories': {'systemBaseline': {'processNames': ['explorer']}}}
        p = os.path.join(self.ops, 'computer', 'immune-tolerance.json')
        with io.open(p, 'w', encoding='utf-8-sig', newline='') as f:
            json.dump(payload, f, ensure_ascii=False)
        r = self.c.read_tolerance()
        self.assertEqual(r['version'], 13)
        self.assertEqual(r['categories']['systemBaseline']['processNames'], ['explorer'])


class TestReadLog(ConsoleTestBase):
    def test_unknown_name_reports_missing(self):
        out = self.c.read_log('NoSuchLog.log')
        self.assertIn('日志不存在', out)

    def test_tail_lines(self):
        p = os.path.join(self.tmp, 'a.log')
        with io.open(p, 'w', encoding='utf-8', newline='\n') as f:
            f.write('\n'.join('line%d' % i for i in range(10)) + '\n')
        self.c.LOG_ALLOW = dict(self.c.LOG_ALLOW)
        self.c.LOG_ALLOW['test.log'] = p
        out = self.c.read_log('test.log', lines=3)
        self.assertIn('line9', out)
        self.assertNotIn('line0', out)

    def test_keyword_filter(self):
        p = os.path.join(self.tmp, 'b.log')
        with io.open(p, 'w', encoding='utf-8', newline='\n') as f:
            f.write('alpha 命中\nbeta 平静\ngamma 命中\n')
        self.c.LOG_ALLOW = dict(self.c.LOG_ALLOW)
        self.c.LOG_ALLOW['b.log'] = p
        out = self.c.read_log('b.log', keyword='命中')
        self.assertIn('alpha', out)
        self.assertIn('gamma', out)
        self.assertNotIn('beta', out)


class TestAssetPath(ConsoleTestBase):
    def test_normal_asset_inside_ops(self):
        p = os.path.join(self.ops, 'assets', 'favicon.ico')
        io.open(p, 'w', encoding='utf-8').close()
        out = self.c.asset_path('favicon.ico')
        self.assertTrue(os.path.isfile(out))
        self.assertEqual(os.path.normpath(out), os.path.normpath(p))

    def test_path_traversal_is_neutralized(self):
        # 在 assets 之外放一个"机密"文件，确保穿越取不到
        secret = os.path.join(self.tmp, 'secret.txt')
        with io.open(secret, 'w', encoding='utf-8') as f:
            f.write('TOP-SECRET')
        for name in ('../secret.txt', '..\\secret.txt', '../../secret.txt'):
            out = self.c.asset_path(name)
            self.assertNotEqual(os.path.normpath(out), os.path.normpath(secret),
                                '资源路径发生穿越: %r -> %r' % (name, out))
            self.assertIn('assets', os.path.normpath(out))

    def test_empty_name_returns_empty(self):
        self.assertEqual(self.c.asset_path(''), '')

    def test_fallback_to_console_assets_when_ops_missing(self):
        # assets 不存在时，应回退到 console 自带 assets 路径（可能不存在文件，但路径必须在 assets 目录下）
        self.c.init_paths(os.path.join(self.tmp, 'no-such-ops'), self.data)
        out = self.c.asset_path('aegis-icon.svg')
        self.assertIn('assets', out)


class TestDispatch(ConsoleTestBase):
    def test_unknown_action_returns_400(self):
        code, msg = self.c.dispatch('no_such_action', {})
        self.assertEqual(code, 400)
        self.assertIn('未知动作', msg)

    def test_disconnected_reports_not_connected(self):
        self.c.init_paths(os.path.join(self.tmp, 'no-such-ops'), self.data)
        code, msg = self.c.dispatch('immune', {})
        self.assertEqual(code, 400)
        self.assertIn('未连接', msg)


class TestProcKillSafety(ConsoleTestBase):
    """P0（2026-11-28）：进程名不得拼进 shell；非法输入必须拒绝。"""

    def test_injection_name_rejected_before_taskkill(self):
        with mock.patch.object(self.c, '_taskkill') as tk:
            code, msg = self.c.act_proc_kill({'name': 'x"; touch /tmp/pwned; echo "'})
            tk.assert_not_called()
        self.assertEqual(code, 400)
        self.assertIn('非法进程名', msg)

    def test_wildcard_and_path_rejected(self):
        for bad in ('*.exe', '..\\cmd', 'cmd|whoami', 'a/b', 'x?.exe'):
            with mock.patch.object(self.c, '_taskkill') as tk:
                code, _ = self.c.act_proc_kill({'name': bad})
                tk.assert_not_called()
            self.assertEqual(code, 400, bad)

    def test_safe_name_calls_taskkill_as_arg_array(self):
        with mock.patch.object(self.c, '_taskkill', return_value=(0, 'ok')) as tk:
            code, out = self.c.act_proc_kill({'name': 'notepad'})
        self.assertEqual(code, 200)
        self.assertEqual(out, 'ok')
        tk.assert_called_once_with(['/F', '/IM', 'notepad.exe'])

    def test_hard_protect_rejected(self):
        with mock.patch.object(self.c, '_taskkill') as tk:
            code, _ = self.c.act_proc_kill({'name': 'lsass'})
            tk.assert_not_called()
        self.assertEqual(code, 403)

    def test_bad_pid_rejected(self):
        with mock.patch.object(self.c, '_taskkill') as tk:
            code, _ = self.c.act_proc_kill({'pid': '1; whoami'})
            tk.assert_not_called()
        self.assertEqual(code, 400)


class TestPageConstants(ConsoleTestBase):
    def test_html_page_has_key_markers(self):
        html = self.c.HTML_PAGE
        for marker in ('免疫耐受', '/api/status', '/api/alerts'):
            self.assertIn(marker, html)

    def test_service_name_present(self):
        self.assertIn('AegisConsole', self.c.Handler.server_version)

    def test_static_route_uses_basename(self):
        src = io.open(CONSOLE, encoding='utf-8').read()
        self.assertIn("os.path.basename(path)", src)


if __name__ == '__main__':
    unittest.main(verbosity=2)
