# -*- coding: utf-8 -*-
"""v2.0.5 用户态处置闭环：分析、待确认、确认执行/拒绝、审计。"""
from __future__ import annotations

import logging
import sys
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collector.models import NormalizedEvent
from collector.sysmon import CollectedEvent
from core.rules_win import RuleHit
from service import config as cfg_mod
from service import response_actions
from service.alerts import Alert
from service.engine import Engine
from service.paths import Layout
from service.response_center import ResponseCenter


def _alert(rule: str = 'R7', level: str = 'medium', image: str = r'C:\Apps\host.exe') -> Alert:
    return Alert(
        kind='detection', time='2026-12-26T21:00:00', session_id=0, pid=999,
        rule=rule, rule_name='可疑模块加载', level=level,
        technique='T1055 / T1574.002', detail='test alert',
        event_id=7, record_id=101, image=image,
        command_line='host.exe', user='NT AUTHORITY\\SYSTEM',
    )


class _Executor:
    def __init__(self, ok: bool = True) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.ok = ok

    def __call__(self, record: Dict[str, Any]) -> Dict[str, Any]:
        self.calls.append(dict(record))
        return {'ok': self.ok, 'actions': [{'action': 'fake', 'ok': self.ok}]}


class ResponseCenterTest(unittest.TestCase):
    def setUp(self) -> None:
        self._home = tempfile.TemporaryDirectory()
        self._target = tempfile.TemporaryDirectory()
        self.addCleanup(self._home.cleanup)
        self.addCleanup(self._target.cleanup)
        self.layout = Layout(repo_root=ROOT, home=Path(self._home.name))
        self.target = Path(self._target.name) / 'evil.dll'
        self.target.write_bytes(b'MZ-test-dll')

    def _center(self, analyzer: Any = None, executor: Any = None,
                resolver: Any = None) -> ResponseCenter:
        return ResponseCenter(
            self.layout, analyzer=analyzer, executor=executor,
            provider_resolver=resolver, synchronous=True)

    def _consider(self, center: ResponseCenter, alert: Alert, **overrides: Any) -> None:
        args = {
            'process_id': 1234,
            'target_path': str(self.target),
            'target_image': alert.image,
            'image_loaded': str(self.target),
            'record_id': alert.record_id,
            'event_id': alert.event_id,
        }
        args.update(overrides)
        center.consider(alert, **args)

    def test_malicious_creates_pending_only_after_approval(self):
        executor = _Executor()
        analyzer = lambda summary: {  # noqa: E731
            'ok': True, 'verdict': 'malicious', 'confidence': 0.95,
            'recommended_action': 'quarantine', 'evidence': ['test'],
            'rationale': 'malicious dll',
        }
        center = self._center(analyzer=analyzer, executor=executor)
        self._consider(center, _alert())
        pending = center.pending()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]['actions'], ['quarantine'])
        self.assertEqual(pending[0]['analysis']['verdict'], 'malicious')
        self.assertEqual(executor.calls, [], '未确认前绝不可执行')
        result = center.approve(pending[0]['id'])
        self.assertTrue(result['ok'])
        self.assertEqual(len(executor.calls), 1)
        self.assertEqual(center.pending(), [])
        done = list((self.layout.state_dir / 'responses' / 'done').glob('*.json'))
        self.assertEqual(len(done), 1)
        audit = (self.layout.logs_dir / 'response-audit.jsonl').read_text(encoding='utf-8')
        self.assertIn('"event": "pending"', audit)
        self.assertIn('"event": "resolved"', audit)

    def test_deny_does_not_execute(self):
        executor = _Executor()
        analyzer = lambda summary: {  # noqa: E731
            'ok': True, 'verdict': 'malicious', 'confidence': 0.9,
            'recommended_action': 'quarantine', 'rationale': 'x',
        }
        center = self._center(analyzer=analyzer, executor=executor)
        self._consider(center, _alert())
        item = center.pending()[0]
        self.assertTrue(center.deny(item['id'])['ok'])
        self.assertEqual(executor.calls, [])
        self.assertEqual(center.pending(), [])

    def test_benign_does_not_create_pending(self):
        executor = _Executor()
        analyzer = lambda summary: {  # noqa: E731
            'ok': True, 'verdict': 'benign', 'confidence': 0.99,
            'recommended_action': 'none', 'rationale': 'normal dev tool',
        }
        center = self._center(analyzer=analyzer, executor=executor)
        self._consider(center, _alert())
        self.assertEqual(center.pending(), [])
        self.assertEqual(executor.calls, [])
        audit = (self.layout.logs_dir / 'response-audit.jsonl').read_text(encoding='utf-8')
        self.assertIn('"verdict": "benign"', audit)

    def test_no_ai_falls_back_to_rule_but_still_requires_confirmation(self):
        executor = _Executor()
        center = self._center(executor=executor, resolver=lambda: '')
        self._consider(center, _alert())
        pending = center.pending()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]['analysis_source'], 'rule_fallback')
        self.assertEqual(pending[0]['actions'], ['quarantine'])
        self.assertEqual(executor.calls, [])
        center.approve(pending[0]['id'])
        self.assertEqual(len(executor.calls), 1)

    def test_high_rule_fallback_can_kill_process(self):
        executor = _Executor()
        center = self._center(executor=executor, resolver=lambda: '')
        self._consider(center, _alert(rule='R16', level='high'),
                       target_path='', target_image=r'C:\Temp\evil.exe')
        pending = center.pending()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]['actions'], ['kill'])

    def test_protected_target_path_is_never_offered(self):
        protected = self.layout.home / 'protected.dll'
        protected.parent.mkdir(parents=True, exist_ok=True)
        protected.write_bytes(b'x')
        center = self._center(executor=_Executor(), resolver=lambda: '')
        self._consider(center, _alert(), target_path=str(protected))
        self.assertEqual(center.pending(), [])

    def test_rejects_missing_pending_id(self):
        center = self._center(executor=_Executor())
        from service.response_center import ResponseCenterError
        with self.assertRaises(ResponseCenterError):
            center.approve('missing')
        with self.assertRaises(ResponseCenterError):
            center.deny('missing')

    def test_ai_eradicate_on_r7_can_offer_host_kill_after_approval(self):
        analyzer = lambda summary: {  # noqa: E731
            'ok': True, 'verdict': 'malicious', 'confidence': 0.9,
            'recommended_action': 'eradicate', 'rationale': 'loaded malicious dll',
        }
        center = self._center(analyzer=analyzer, executor=_Executor())
        self._consider(center, _alert())
        item = center.pending()[0]
        self.assertEqual(item['actions'], ['kill', 'quarantine'])

    def test_background_worker_creates_pending(self):
        center = ResponseCenter(
            self.layout, synchronous=False, executor=_Executor(),
            analyzer=lambda summary: {
                'ok': True, 'verdict': 'malicious', 'confidence': 0.9,
                'recommended_action': 'quarantine', 'rationale': 'worker test',
            })
        self.addCleanup(center.stop)
        self._consider(center, _alert())
        deadline = time.monotonic() + 3.0
        while not center.pending() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(len(center.pending()), 1)

    def test_console_reads_pending_from_v2_home(self):
        import os

        from web import console as web_console
        center = self._center(analyzer=lambda summary: {
            'ok': True, 'verdict': 'malicious', 'confidence': 0.9,
            'recommended_action': 'quarantine', 'rationale': 'x',
        }, executor=_Executor())
        self._consider(center, _alert())
        old_home = os.environ.get('AEGIS_HOME')
        os.environ['AEGIS_HOME'] = str(self.layout.home)
        try:
            data = web_console.read_pending_responses()
        finally:
            if old_home is None:
                os.environ.pop('AEGIS_HOME', None)
            else:
                os.environ['AEGIS_HOME'] = old_home
        self.assertEqual(data['error'], '')
        self.assertEqual(len(data['items']), 1)
        self.assertEqual(data['items'][0]['alert']['rule'], 'R7')

    def test_same_alert_is_not_reprocessed(self):
        calls = {'n': 0}

        def analyzer(summary: str) -> Dict[str, Any]:
            calls['n'] += 1
            return {'ok': True, 'verdict': 'malicious', 'confidence': 0.9,
                    'recommended_action': 'quarantine'}

        center = self._center(analyzer=analyzer, executor=_Executor())
        self._consider(center, _alert())
        self._consider(center, _alert())
        self.assertEqual(calls['n'], 1)
        self.assertEqual(len(center.pending()), 1)


class EngineResponseCenterTest(unittest.TestCase):
    def test_real_engine_creates_pending_without_ai(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as target_tmp:
            layout = Layout(repo_root=ROOT, home=Path(tmp))
            layout.ensure_dirs()
            config = cfg_mod.default_config()
            cfg_mod.install_config(layout, config)
            target = Path(target_tmp) / 'eng-bad.dll'
            target.write_bytes(b'dll')
            logger = logging.getLogger('test.response.engine.real')
            logger.handlers = [logging.NullHandler()]
            logger.propagate = False
            center = ResponseCenter(layout, synchronous=True, provider_resolver=lambda: '',
                                    executor=_Executor())
            event = CollectedEvent(record_id=81, event=NormalizedEvent(
                time_created=datetime(2026, 12, 26, 21, 0, 0), event_id=7,
                image=r'C:\Apps\host.exe', command_line='host.exe',
                process_id='4321', image_loaded=str(target),
                user='NT AUTHORITY\\SYSTEM'))
            hit = RuleHit(rule='R7', rule_name='可疑模块加载', level='medium',
                          technique='T1055', detail='loaded dll')
            Engine(layout, config, logger=logger, response_center=center,
                   stream_factory=lambda stop: iter([event]),
                   evaluator=lambda collected: [hit], session_id=0).run(max_events=1)
            pending = center.pending()
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0]['alert']['rule'], 'R7')
            self.assertEqual(pending[0]['analysis_source'], 'rule_fallback')


class _FakeResponseCenter:
    def __init__(self) -> None:
        self.started = 0
        self.stopped = 0
        self.items: List[Dict[str, Any]] = []

    def start(self) -> None:
        self.started += 1

    def stop(self) -> None:
        self.stopped += 1

    def consider(self, alert: Alert, **context: Any) -> None:
        self.items.append({'alert': alert, 'context': context})


class EngineResponseIntegrationTest(unittest.TestCase):
    def test_engine_sends_detection_alert_to_response_center(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = Layout(repo_root=ROOT, home=Path(tmp))
            layout.ensure_dirs()
            config = cfg_mod.default_config()
            cfg_mod.install_config(layout, config)
            logger = logging.getLogger('test.response.engine')
            logger.handlers = [logging.NullHandler()]
            logger.propagate = False
            event = CollectedEvent(record_id=77, event=NormalizedEvent(
                time_created=datetime(2026, 12, 26, 21, 0, 0), event_id=7,
                image=r'C:\Apps\host.exe', command_line='host.exe',
                process_id='4321', image_loaded=r'C:\Users\x\bad.dll',
                user='NT AUTHORITY\\SYSTEM'))
            hit = RuleHit(rule='R7', rule_name='可疑模块加载', level='medium',
                          technique='T1055', detail='loaded dll')
            center = _FakeResponseCenter()
            Engine(layout, config, logger=logger, response_center=center,
                   stream_factory=lambda stop: iter([event]),
                   evaluator=lambda collected: [hit], session_id=0).run(max_events=1)
            self.assertEqual(center.started, 1)
            self.assertEqual(center.stopped, 1)
            self.assertEqual(len(center.items), 1)
            seen = center.items[0]
            self.assertEqual(seen['alert'].rule, 'R7')
            self.assertEqual(seen['context']['process_id'], '4321')
            self.assertEqual(seen['context']['target_path'], r'C:\Users\x\bad.dll')
            self.assertEqual(seen['context']['record_id'], 77)
            self.assertEqual(seen['context']['target_image'], r'C:\Apps\host.exe')


class QuarantineActionTest(unittest.TestCase):
    def test_quarantine_copies_verifies_and_deletes_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / 'home'
            target_dir = Path(tmp) / 'target'
            target_dir.mkdir(parents=True)
            target = target_dir / 'bad.dll'
            payload = b'quarantine-test' * 100
            target.write_bytes(payload)
            expected = response_actions._sha256(target)
            result = response_actions.quarantine_file(
                target, home / 'quarantine', 'abc123',
                protected_roots=[Path(tmp) / 'system', home])
            self.assertTrue(result['ok'], result)
            self.assertFalse(target.exists())
            self.assertEqual(result['sha256'], expected)
            self.assertTrue(Path(result['quarantine_path']).is_file())
            metadata = Path(result['metadata_path']).read_text(encoding='utf-8')
            self.assertIn('bad.dll', metadata)

    def test_protected_path_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / 'home'
            home.mkdir()
            target = home / 'own.dll'
            target.write_bytes(b'x')
            result = response_actions.quarantine_file(
                target, home / 'quarantine', 'abc', protected_roots=[home])
            self.assertFalse(result['ok'])
            self.assertTrue(target.exists())

    def test_process_name_protection(self):
        self.assertTrue(response_actions.is_protected_process(r'C:\Windows\System32\lsass.exe'))
        self.assertTrue(response_actions.is_protected_process(r'C:\Apps\AegisEngine.exe'))
        self.assertFalse(response_actions.is_protected_process(r'C:\Temp\evil.exe'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
