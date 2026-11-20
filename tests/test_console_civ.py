# -*- coding: utf-8 -*-
"""web/console.py 的 CIV 接口测试（GET 只读诊断 / POST 手动「抚」）。

不启动 HTTP 服务、不跑真实 PowerShell 探针、不执行任何修复动作：
姿态采集、命令翻译、命令执行全部用桩替换；只验证接口契约与安全边界。

运行：python -m unittest discover -s tests -p "test_*.py"
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
from datetime import datetime, timezone
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core import civ, receipts  # noqa: E402

CONSOLE = os.path.join(ROOT, 'web', 'console.py')


def load_console():
    spec = importlib.util.spec_from_file_location('aegis_console_civ_under_test', CONSOLE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ConsoleCivBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = load_console()

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aegis-console-civ-')
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self._orig = {
            name: getattr(self.c, name)
            for name in ('collect_civ_posture', 'read_alerts', 'civ_to_commands',
                         '_civ_diagnose_and_plan', '_run_civ_command',
                         'CIV_STATE_PATH', 'CIV_RECEIPT_LOG', 'CIV_CACHE')
        }
        self.c.CIV_STATE_PATH = os.path.join(self.tmp, 'CIV-state.json')
        self.c.CIV_RECEIPT_LOG = os.path.join(self.tmp, 'civ', 'receipts.jsonl')
        self.c.CIV_CACHE = {'ts': 0.0, 'data': None}
        self.addCleanup(self._restore)

    def _restore(self):
        for name, value in self._orig.items():
            setattr(self.c, name, value)

    # ---- 桩 ----
    def patch_posture(self, mapping):
        self.c.collect_civ_posture = lambda: dict(mapping)

    def patch_alerts(self, items):
        self.c.read_alerts = lambda limit=50: {'items': list(items), 'hint': ''}

    def patch_plan(self, aplan, diag=None, rounds=0):
        diag = diag or types.SimpleNamespace(stage=aplan.stage, index=aplan.index)
        self.c._civ_diagnose_and_plan = lambda: (civ, diag, aplan, rounds)

    def patch_commands(self, mapping):
        calls = []

        def fake(action):
            calls.append(action.key)
            return list(mapping.get(action.key, ['noop:%s' % action.key]))

        self.c.civ_to_commands = fake
        return calls

    def make_runner(self, failures=()):
        calls = []

        def runner(cmd):
            calls.append(cmd)
            if cmd in failures:
                return 1, 'boom'
            return 0, 'ok'

        return calls, runner

    @staticmethod
    def make_plan(pacify_keys=(), eradicate_keys=()):
        pacify = [civ.Action(kind=civ.KIND_PACIFY, ladder=civ.LADDER_RETREAT,
                             key=key, reason='测试抚动作：' + key)
                  for key in pacify_keys]
        eradicate = [civ.Action(kind=civ.KIND_ERADICATE, ladder=civ.LADDER_STRIKE,
                                key=key, target='C:\\Temp\\evil.exe',
                                reason='测试剿动作：' + key, destructive=True)
                     for key in eradicate_keys]
        return civ.Plan(stage='immunodeficiency', index=58, rounds=1,
                        pacify=pacify, eradicate=eradicate)


# ================================================================ GET 只读诊断
class CivGetTest(ConsoleCivBase):
    def test_readonly_diagnosis_shape(self):
        self.patch_posture({'av-realtime': {'healthy': False, 'evidence': '实时防护关闭'},
                            'sensor': {'healthy': False, 'evidence': 'Sysmon 停止'}})
        self.patch_alerts([])
        c = self.c

        def forbidden_run(*_a, **_k):  # 只读接口绝不能执行命令
            raise AssertionError('GET /api/civ 不应执行任何命令')

        with mock.patch.object(c, 'run_ps', forbidden_run), \
                mock.patch.object(c, '_run_civ_command', forbidden_run):
            data = c.get_civ(force=True)

        self.assertTrue(data['ok'])
        self.assertTrue(data['readonly'])
        self.assertEqual(data['stage'], 'immunodeficiency')
        self.assertLess(data['index'], 75)
        for key in ('stage', 'index', 'assets', 'actions', 'as_of', 'can_pacify'):
            self.assertIn(key, data)
        self.assertEqual(len(data['assets']), 8)
        self.assertIn('av-realtime', data['broken'])
        self.assertIn('repair:av-realtime',
                      [a['key'] for a in data['actions']['pacify']])
        self.assertTrue(data['can_pacify'])
        self.assertEqual(data['actions']['eradicate'], [])  # rounds=0 + 无白名单 → 不剿

    def test_negative_when_all_unknown(self):
        self.patch_posture({})
        self.patch_alerts([])
        data = self.c.get_civ(force=True)
        self.assertEqual(data['stage'], 'negative')
        self.assertEqual(data['index'], 100)
        self.assertEqual(len(data['unknown']), 8)

    def test_alert_evidence_drives_acute_and_contain_action(self):
        self.patch_posture({asset.id: True for asset in civ.IMMUNE_ASSETS})
        self.patch_alerts([{
            'ts': datetime.now(timezone.utc).astimezone().isoformat(timespec='seconds'),
            'rule': 'R8', 'rule_name': '关闭防火墙',
            'level': 'high', 'image': 'C:\\Temp\\x.exe',
            'cmdline': 'netsh advfirewall set allprofiles state off',
        }])
        data = self.c.get_civ(force=True)
        self.assertEqual(data['stage'], 'acute')
        self.assertIn('C4', data['strains'])
        self.assertGreaterEqual(data['viral_load'], 1)
        keys = [a['key'] for a in data['actions']['pacify']]
        self.assertIn('contain:C4', keys)

    def test_cache_second_call_and_force_refresh(self):
        calls = {'n': 0}

        def posture():
            calls['n'] += 1
            return {}

        self.c.collect_civ_posture = posture
        self.patch_alerts([])
        self.c.get_civ(force=True)
        cached = self.c.get_civ()
        self.assertTrue(cached['cached'])
        self.assertEqual(calls['n'], 1)
        self.c.get_civ(force=True)
        self.assertEqual(calls['n'], 2)

    def test_alert_objects_map_camelcase_fields(self):
        # 真实 Sysmon-Alerts.jsonl 用 ruleName/image 等 camelCase 字段，需归一化成 core.Alert
        self.patch_alerts([{
            'ts': '2026-11-14T10:00:00+08:00', 'rule': 'R5', 'ruleName': '敏感目录落盘',
            'level': 'medium', 'image': 'C:\\Windows\\powershell.exe',
            'target': 'C:\\Temp\\a.exe', 'detail': '写入敏感目录',
        }])
        alerts = self.c._civ_alert_objects()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule, 'R5')
        self.assertEqual(alerts[0].rule_name, '敏感目录落盘')

    def test_diagnose_error_returns_error_json(self):
        self.c._civ_diagnose_and_plan = mock.Mock(side_effect=RuntimeError('probe boom'))
        data = self.c.get_civ(force=True)
        self.assertFalse(data['ok'])
        self.assertIn('probe boom', data['error'])
        self.assertTrue(data['readonly'])


# ================================================================ 安全边界
class CivSafetyTest(ConsoleCivBase):
    def test_is_loopback_variants(self):
        for addr in ('127.0.0.1', '::1', '::ffff:127.0.0.1', 'localhost'):
            self.assertTrue(self.c.is_loopback(addr), addr)
        for addr in ('192.168.1.10', '10.0.0.5', '', None, '127.0.0.2'):
            self.assertFalse(self.c.is_loopback(addr), addr)

    def test_pacify_rejects_non_loopback(self):
        calls, runner = self.make_runner()
        code, result = self.c.pacify_civ('10.0.0.5', {'confirm': 'pacify'},
                                         runner=runner)
        self.assertEqual(code, 403)
        self.assertFalse(result['ok'])
        self.assertIn('127.0.0.1', result['error'])
        self.assertEqual(calls, [])

    def test_pacify_requires_confirm_token(self):
        self.patch_posture({})
        self.patch_alerts([])
        calls, runner = self.make_runner()
        for payload in ({}, {'confirm': ''}, {'confirm': 'Pacify'}, {'confirm': 'yes'}):
            code, result = self.c.pacify_civ('127.0.0.1', payload, runner=runner)
            self.assertEqual(code, 400, payload)
            self.assertIn('confirm', result['error'])
        self.assertEqual(calls, [])

    def test_console_never_launches_civ_ps_script(self):
        with open(CONSOLE, encoding='utf-8') as handle:
            src = handle.read()
        # 只允许在注释/禁用标记里提到 CIV PS 脚本，绝不允许把它当执行入口传入 run_ps
        self.assertNotIn("computer('Invoke-CIVResponse.ps1')", src)
        self.assertNotIn("-File', computer('Invoke-CIVResponse", src)
        self.assertIn("'/api/civ'", src)
        self.assertIn("'/api/civ/pacify'", src)


# ================================================================ 手动「抚」
class CivPacifyTest(ConsoleCivBase):
    def test_executes_only_pacify_actions_never_eradicate(self):
        plan = self.make_plan(pacify_keys=('repair:av-realtime', 'contain:C1'),
                              eradicate_keys=('strike:C:\\Temp\\evil.exe',
                                              'pursue:C:\\Temp\\evil.exe'))
        self.patch_plan(plan)
        translated = self.patch_commands({
            'repair:av-realtime': ['imported-repair'],
            'contain:C1': ['imported-contain'],
            'strike:C:\\Temp\\evil.exe': ['STRIKE-CMD'],
            'pursue:C:\\Temp\\evil.exe': ['PURSUE-CMD'],
        })
        calls, runner = self.make_runner()
        code, result = self.c.pacify_civ('127.0.0.1', {'confirm': 'pacify'},
                                         runner=runner)
        self.assertEqual(code, 200, result)
        self.assertTrue(result['ok'])
        self.assertEqual(calls, ['imported-repair', 'imported-contain'])
        self.assertEqual(translated, ['repair:av-realtime', 'contain:C1'])
        joined = ' '.join(calls)
        self.assertNotIn('STRIKE', joined)
        self.assertNotIn('PURSUE', joined)
        self.assertNotIn('Eradicate', joined)
        self.assertEqual([item['key'] for item in result['executed']],
                         ['repair:av-realtime', 'contain:C1'])

    def test_forbidden_command_is_blocked_before_execution(self):
        plan = self.make_plan(pacify_keys=('repair:av-realtime',))
        self.patch_plan(plan)
        self.patch_commands({
            'repair:av-realtime': ['powershell.exe -Command "-Stage Eradicate -Apply"'],
        })
        calls, runner = self.make_runner()
        code, result = self.c.pacify_civ('127.0.0.1', {'confirm': 'pacify'},
                                         runner=runner)
        self.assertEqual(code, 500)
        self.assertFalse(result['ok'])
        self.assertEqual(calls, [])
        self.assertIn('拒绝执行', result['failed'][0]['error'])

    def test_command_failure_maps_error_json(self):
        plan = self.make_plan(pacify_keys=('repair:sensor',))
        self.patch_plan(plan)
        self.patch_commands({'repair:sensor': ['fail-cmd']})
        calls, runner = self.make_runner(failures=('fail-cmd',))
        code, result = self.c.pacify_civ('127.0.0.1', {'confirm': 'pacify'},
                                         runner=runner)
        self.assertEqual(code, 500)
        self.assertFalse(result['ok'])
        self.assertEqual(len(result['executed']), 0)
        self.assertEqual(result['failed'][0]['returncode'], 1)
        self.assertIn('失败', result['message'])

    def test_success_writes_receipt_chain_and_state(self):
        plan = self.make_plan(pacify_keys=('repair:av-realtime', 'contain:C2'))
        self.patch_plan(plan, rounds=2)
        self.patch_commands({'repair:av-realtime': ['cmd-a'],
                             'contain:C2': ['cmd-b']})
        calls, runner = self.make_runner()
        code, result = self.c.pacify_civ('127.0.0.1', {'confirm': 'pacify'},
                                         runner=runner)
        self.assertEqual(code, 200)
        self.assertTrue(result['ok'])
        self.assertEqual(result['rounds'], 2)
        self.assertEqual(result['next_rounds'], 3)
        # 状态文件（与 PS 的 CIV-state.json 同结构）
        with open(self.c.CIV_STATE_PATH, encoding='utf-8') as f:
            state = json.load(f)
        self.assertEqual(state['rounds'], 3)
        self.assertTrue(state['lastPacify'])
        # AI-CAP 回执链
        self.assertTrue(os.path.isfile(self.c.CIV_RECEIPT_LOG))
        with open(self.c.CIV_RECEIPT_LOG, encoding='utf-8') as f:
            lines = [line.strip() for line in f if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertTrue(receipts.verify_chain(lines)['ok'])
        receipt = json.loads(lines[0])
        self.assertEqual(receipt['action'], 'civ_pacify')
        self.assertEqual(receipt['client'], '127.0.0.1')
        self.assertFalse(receipt['failed'])

    def test_no_actions_returns_ok_without_execution(self):
        plan = self.make_plan(pacify_keys=(), eradicate_keys=('strike:C:\\Temp\\e.exe',))
        self.patch_plan(plan)
        calls, runner = self.make_runner()
        code, result = self.c.pacify_civ('127.0.0.1', {'confirm': 'pacify'},
                                         runner=runner)
        self.assertEqual(code, 200)
        self.assertTrue(result['ok'])
        self.assertEqual(result['executed'], [])
        self.assertEqual(calls, [])
        self.assertIn('没有需要执行', result['message'])

    def test_pacify_diagnose_error_maps_json(self):
        self.c._civ_diagnose_and_plan = mock.Mock(side_effect=RuntimeError('no probes'))
        code, result = self.c.pacify_civ('127.0.0.1', {'confirm': 'pacify'})
        self.assertEqual(code, 500)
        self.assertFalse(result['ok'])
        self.assertIn('no probes', result['error'])


# ================================================================ 页面
class CivPageTest(ConsoleCivBase):
    def test_html_has_civ_panel_with_only_pacify_button(self):
        html = self.c.HTML_PAGE
        for marker in ('CIV 免疫诊断', '/api/civ', 'id="civ-pacify-btn"', '执行抚'):
            self.assertIn(marker, html)
        self.assertNotIn('/api/civ/eradicate', html)
        self.assertNotIn('-Stage Eradicate', html)
        self.assertIn('仅「抚」', html)

    def test_html_has_civ_js_functions(self):
        html = self.c.HTML_PAGE
        self.assertIn('function loadCiv(', html)
        self.assertIn('function pacifyCiv(', html)
        self.assertIn("confirm:'pacify'", html)


if __name__ == '__main__':
    unittest.main(verbosity=2)
