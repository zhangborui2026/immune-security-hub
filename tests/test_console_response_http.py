# -*- coding: utf-8 -*-
"""真实 HTTP 验证：待确认处置的读取/确认/拒绝入口，不在 AI 侧自动确认。"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONSOLE = ROOT / 'web' / 'console.py'
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from service.alerts import Alert
from service.paths import Layout
from service.response_center import ResponseCenter

ADMIN_TOKEN = 'response-admin-token'


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _wait_port(port: int, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(('127.0.0.1', port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def _get(port: int, path: str, token: str = '') -> tuple[int, str]:
    req = urllib.request.Request('http://127.0.0.1:%d%s' % (port, path))
    if token:
        req.add_header('X-Aegis-Token', token)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            return response.status, response.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode('utf-8', 'replace')


def _post(port: int, path: str, payload: dict, token: str = '') -> tuple[int, str]:
    req = urllib.request.Request(
        'http://127.0.0.1:%d%s' % (port, path),
        data=json.dumps(payload).encode('utf-8'), method='POST')
    req.add_header('Content-Type', 'application/json')
    if token:
        req.add_header('X-Aegis-Token', token)
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return response.status, response.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode('utf-8', 'replace')


class ConsoleResponseHttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.port = _free_port()
        cls._tmp_home = tempfile.TemporaryDirectory()
        cls.home = Path(cls._tmp_home.name)
        env = dict(os.environ)
        env['AEGIS_HOME'] = str(cls.home)
        cls.proc = subprocess.Popen(
            [sys.executable, str(CONSOLE), '--port', str(cls.port), '--host', '127.0.0.1',
             '--no-open', '--ops-root', str(ROOT), '--data-dir', str(cls.home / 'webdata'),
             '--token', ADMIN_TOKEN],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not _wait_port(cls.port):
            cls.proc.terminate()
            raise unittest.SkipTest('console 未能在 20 秒内监听端口')
        cls._seq = 0

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls.proc.terminate()
            cls.proc.wait(timeout=10)
        except Exception:
            try:
                cls.proc.kill()
            except Exception:
                pass
        cls._tmp_home.cleanup()

    def setUp(self) -> None:
        type(self)._seq += 1
        self._tmp_target = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp_target.cleanup)
        self.target = Path(self._tmp_target.name) / ('http-bad-%d.dll' % self._seq)
        self.target.write_bytes(b'http-response-test')
        layout = Layout(repo_root=ROOT, home=self.home)
        analyzer = lambda summary: {  # noqa: E731
            'ok': True, 'verdict': 'malicious', 'confidence': 0.9,
            'recommended_action': 'quarantine', 'rationale': 'http test',
        }
        self.center = ResponseCenter(layout, analyzer=analyzer, synchronous=True)
        alert = Alert(kind='detection', time='2026-12-26T21:31:00', session_id=0,
                      pid=1, rule='R7', rule_name='可疑模块加载', level='medium',
                      technique='T1574.002', detail='http test', event_id=7,
                      record_id=500 + self._seq, image=r'C:\Apps\host.exe')
        self.center.consider(alert, process_id=4321, target_path=str(self.target),
                             target_image=alert.image, record_id=500 + self._seq,
                             event_id=7)
        self.pending = self.center.pending()[0]

    def tearDown(self) -> None:
        try:
            self.center.deny(self.pending['id'])
        except Exception:
            pass

    def test_pending_requires_token(self) -> None:
        code, _ = _get(self.port, '/api/response/pending')
        self.assertEqual(code, 401)
        code, body = _get(self.port, '/api/response/pending', ADMIN_TOKEN)
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertEqual(data['count'], 1)
        self.assertEqual(data['items'][0]['id'], self.pending['id'])

    def test_approve_requires_explicit_confirm_and_admin_token(self) -> None:
        item_id = self.pending['id']
        code, _ = _post(self.port, '/api/response/approve',
                        {'id': item_id, 'confirm': True}, token='wrong')
        self.assertEqual(code, 401)
        code, body = _post(self.port, '/api/response/approve',
                           {'id': item_id}, token=ADMIN_TOKEN)
        self.assertEqual(code, 400)
        self.assertIn('confirm=true', body)
        self.assertTrue(self.target.exists())

    def test_approve_executes_quarantine_and_removes_pending(self) -> None:
        item_id = self.pending['id']
        code, body = _post(self.port, '/api/response/approve',
                           {'id': item_id, 'confirm': True}, token=ADMIN_TOKEN)
        self.assertEqual(code, 200, body)
        data = json.loads(body)
        self.assertTrue(data['ok'])
        self.assertEqual(data['status'], 'executed')
        self.assertFalse(self.target.exists())
        code, body = _get(self.port, '/api/response/pending', ADMIN_TOKEN)
        self.assertEqual(json.loads(body)['count'], 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
