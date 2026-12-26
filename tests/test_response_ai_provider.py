# -*- coding: utf-8 -*-
"""验证自动分析实际走 ``ResponseCenter -> ai_analyst -> ai_providers``。

不访问外网：本地启一个 OpenAI 兼容端点，返回一条 malicious JSON；密钥由
环境变量提供。这样 `ResponseCenter` 不依赖注入的 analyzer，也能验证默认
provider 解析、摘要包装和 AI 结果落成待确认项。
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from service import ai_providers
from service.alerts import Alert
from service.paths import Layout
from service.response_center import ResponseCenter


class _MockProvider(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, handler):
        super().__init__(server_address, handler)
        self.requests = []


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get('Content-Length') or 0)
        payload = json.loads(self.rfile.read(length).decode('utf-8'))
        self.server.requests.append((self.path, payload, self.headers.get('Authorization')))
        content = json.dumps({
            'verdict': 'malicious',
            'confidence': 0.97,
            'evidence': ['test fixture'],
            'recommended_action': 'quarantine',
            'rationale': 'mock AI reports malicious loaded module',
        }, ensure_ascii=False)
        body = json.dumps({'choices': [{'message': {'content': content}}]}).encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


class _Executor:
    def __init__(self):
        self.calls = []

    def __call__(self, record):
        self.calls.append(record)
        return {'ok': True, 'actions': []}


class ResponseAiProviderTest(unittest.TestCase):
    def setUp(self):
        self.server = _MockProvider(('127.0.0.1', 0), _Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)
        self._home = tempfile.TemporaryDirectory()
        self._target = tempfile.TemporaryDirectory()
        self.addCleanup(self._home.cleanup)
        self.addCleanup(self._target.cleanup)
        self.target = Path(self._target.name) / 'loaded.dll'
        self.target.write_bytes(b'auto-ai-test')
        self.layout = Layout(repo_root=ROOT, home=Path(self._home.name))

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_default_provider_path_creates_pending_without_injected_analyzer(self):
        port = self.server.server_address[1]
        env = {
            'AEGIS_AI_DEEPSEEK_KEY': 'local-test-key',
            'NO_PROXY': '127.0.0.1,localhost',
            'no_proxy': '127.0.0.1,localhost',
        }
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.dict(ai_providers.PROVIDERS['deepseek'], {'base': 'http://127.0.0.1:%d' % port}):
            executor = _Executor()
            center = ResponseCenter(self.layout, executor=executor, synchronous=True)
            alert = Alert(kind='detection', time='2026-12-26T21:30:00', session_id=0,
                          pid=1, rule='R7', rule_name='可疑模块加载', level='medium',
                          technique='T1574.002', detail='loaded module', event_id=7,
                          record_id=701, image=r'C:\Apps\host.exe')
            center.consider(alert, process_id=4321, target_path=str(self.target),
                            target_image=alert.image, record_id=701, event_id=7)
            pending = center.pending()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]['analysis_source'], 'ai')
        self.assertEqual(pending[0]['analysis']['verdict'], 'malicious')
        self.assertEqual(pending[0]['actions'], ['quarantine'])
        self.assertEqual(executor.calls, [], 'AI 只提建议，不能自己批准')
        self.assertEqual(len(self.server.requests), 1)
        path, payload, auth = self.server.requests[0]
        self.assertEqual(path, '/chat/completions')
        self.assertEqual(auth, 'Bearer local-test-key')
        self.assertEqual(len(payload['messages']), 2)
        self.assertIn('UNTRUSTED_EVENT', payload['messages'][1]['content'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
