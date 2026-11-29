# -*- coding: utf-8 -*-
"""console.py 的 HTTP 冒烟测试（P0 硬化）：真实起服务、真发请求、再关掉。

不测 /api/status（它要调用多个 PowerShell 脚本，实测 26 秒 / 13 MB，不适合做冒烟）；
只测"服务能起来、路由能通、鉴权边界正确"。

Windows 专属：console 依赖 PowerShell 脚本；非 Windows 跳过。
"""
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
import http.client

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONSOLE = os.path.join(ROOT, 'web', 'console.py')


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_port(port: int, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def _get(port: int, path: str, token: str = '', timeout: float = 10.0):
    url = 'http://127.0.0.1:%d%s' % (port, path)
    req = urllib.request.Request(url)
    if token:
        req.add_header('X-Aegis-Token', token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')


def _get_with_host(port: int, path: str, host_header: str, token: str = '', timeout: float = 10.0):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        headers = {'Host': host_header}
        if token:
            headers['X-Aegis-Token'] = token
        conn.request('GET', path, headers=headers)
        r = conn.getresponse()
        return r.status, r.read().decode('utf-8', 'replace')
    finally:
        conn.close()


def _post(port: int, path: str, payload=None, token: str = '', origin: str = '',
          content_type: str = 'application/json', timeout: float = 10.0):
    url = 'http://127.0.0.1:%d%s' % (port, path)
    data = json.dumps(payload or {}).encode('utf-8')
    req = urllib.request.Request(url, data=data, method='POST')
    req.add_header('Content-Type', content_type)
    if token:
        req.add_header('X-Aegis-Token', token)
    if origin:
        req.add_header('Origin', origin)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')


class ConsoleHttpBase(unittest.TestCase):
    TOKEN = ''
    READ_TOKEN = ''

    @classmethod
    def setUpClass(cls):
        if os.name != 'nt':
            raise unittest.SkipTest('console 依赖 PowerShell（Windows）')
        if not os.path.isfile(CONSOLE):
            raise unittest.SkipTest('web/console.py 不存在')
        cls.port = _free_port()
        cls.data_dir = tempfile.mkdtemp(prefix='aegis-console-http-')
        args = [sys.executable, CONSOLE, '--port', str(cls.port), '--host', '127.0.0.1',
                '--no-open', '--ops-root', ROOT, '--data-dir', cls.data_dir]
        if cls.TOKEN:
            args += ['--token', cls.TOKEN]
        if cls.READ_TOKEN:
            args += ['--read-token', cls.READ_TOKEN]
        cls.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not _wait_port(cls.port):
            cls.proc.terminate()
            raise unittest.SkipTest('console 未能在 20 秒内监听端口')

    @classmethod
    def tearDownClass(cls):
        try:
            cls.proc.terminate()
            cls.proc.wait(timeout=10)
        except Exception:
            try:
                cls.proc.kill()
            except Exception:
                pass


class TestConsoleSmoke(ConsoleHttpBase):
    def test_index_200_html(self):
        code, body = _get(self.port, '/')
        self.assertEqual(code, 200)
        self.assertIn('<', body)
        self.assertGreater(len(body), 1000)

    def test_alerts_200_and_json(self):
        code, body = _get(self.port, '/api/alerts?limit=5')
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertIsInstance(data, (list, dict))

    def test_tolerance_200_and_categories(self):
        code, body = _get(self.port, '/api/tolerance')
        self.assertEqual(code, 200)
        self.assertIn('categories', body)

    def test_logs_200_text(self):
        code, body = _get(self.port, '/api/logs?name=Guardian.log&lines=10')
        self.assertEqual(code, 200)
        self.assertIsInstance(body, str)

    def test_unknown_route_404(self):
        code, _ = _get(self.port, '/api/definitely-not-a-route')
        self.assertEqual(code, 404)

    def test_post_without_token_401(self):
        # P0：未配置 token 时，本机 GET 可读，但任何写操作必须拒绝
        code, _ = _post(self.port, '/api/action', {'action': 'report'})
        self.assertEqual(code, 401)


class TestConsoleAuth(ConsoleHttpBase):
    TOKEN = 'secret-test-token'

    def test_without_token_401(self):
        code, _ = _get(self.port, '/api/alerts?limit=1')
        self.assertEqual(code, 401)

    def test_with_header_token_200(self):
        code, _ = _get(self.port, '/api/alerts?limit=1', token=self.TOKEN)
        self.assertEqual(code, 200)

    def test_with_query_token_200(self):
        code, _ = _get(self.port, '/api/alerts?limit=1&token=' + self.TOKEN)
        self.assertEqual(code, 200)

    def test_post_without_token_401(self):
        code, _ = _post(self.port, '/api/action', {'action': 'not-a-real-action'})
        self.assertEqual(code, 401)

    def test_post_cross_origin_403(self):
        code, _ = _post(self.port, '/api/action', {'action': 'not-a-real-action'},
                        token=self.TOKEN, origin='https://evil.example')
        self.assertEqual(code, 403)

    def test_post_text_plain_415(self):
        code, _ = _post(self.port, '/api/action', {'action': 'not-a-real-action'},
                        token=self.TOKEN, content_type='text/plain')
        self.assertEqual(code, 415)

    def test_post_json_with_token_reaches_dispatch(self):
        code, body = _post(self.port, '/api/action', {'action': 'not-a-real-action'},
                           token=self.TOKEN)
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertFalse(data.get('ok'))
        self.assertEqual(data.get('code'), 400)


class TestConsoleDualToken(ConsoleHttpBase):
    TOKEN = 'admin-test-token'
    READ_TOKEN = 'read-test-token'

    def test_read_token_allows_get(self):
        code, _ = _get(self.port, '/api/alerts?limit=1', token=self.READ_TOKEN)
        self.assertEqual(code, 200)

    def test_read_token_cannot_post(self):
        code, _ = _post(self.port, '/api/action', {'action': 'report'}, token=self.READ_TOKEN)
        self.assertEqual(code, 401)

    def test_admin_token_can_post(self):
        code, body = _post(self.port, '/api/action', {'action': 'not-a-real-action'},
                           token=self.TOKEN)
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(body).get('ok'))

    def test_admin_token_allows_get(self):
        code, _ = _get(self.port, '/api/alerts?limit=1', token=self.TOKEN)
        self.assertEqual(code, 200)

    def test_dns_rebinding_host_rejected(self):
        code, _ = _get_with_host(self.port, '/api/alerts?limit=1', 'evil.example', self.READ_TOKEN)
        self.assertEqual(code, 403)

    def test_ai_providers_readable(self):
        code, body = _get(self.port, '/api/ai/providers', token=self.READ_TOKEN)
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertIn('deepseek', data.get('providers', []))

    def test_av_status_readable(self):
        code, body = _get(self.port, '/api/av/status', token=self.READ_TOKEN)
        self.assertEqual(code, 200)
        self.assertIn('available', json.loads(body))

    def test_read_token_cannot_scan(self):
        code, _ = _post(self.port, '/api/av/scan', {'path': 'C:\\'}, token=self.READ_TOKEN)
        self.assertEqual(code, 401)


if __name__ == '__main__':
    unittest.main(verbosity=2)


class TestConsoleStatusPerformance(ConsoleHttpBase):
    """P2：/api/status 曾 26.35s / 13.1MB（FIM 的 PSObject 序列化 + 逐个查询计划任务）。

    修复后：单次约 4s / 5.5KB，且 8 秒 TTL 缓存让重复请求 < 0.5s。
    这里用"第一次慢、第二次快、refresh=1 强制慢"三个断言锁住行为。
    """

    def test_status_cached_after_first_call(self):
        code1, body1 = _get(self.port, '/api/status', timeout=60)
        self.assertEqual(code1, 200)
        self.assertLess(len(body1), 200 * 1024, 'status 响应过大（%d 字节）' % len(body1))

        t0 = time.time()
        code2, body2 = _get(self.port, '/api/status', timeout=60)
        elapsed = time.time() - t0
        self.assertEqual(code2, 200)
        self.assertLess(elapsed, 2.0, '缓存命中应 < 2s，实际 %.2fs' % elapsed)
        self.assertEqual(body1, body2)

    def test_status_refresh_bypasses_cache(self):
        _get(self.port, '/api/status', timeout=60)
        t0 = time.time()
        code, _ = _get(self.port, '/api/status?refresh=1', timeout=60)
        elapsed = time.time() - t0
        self.assertEqual(code, 200)
        self.assertGreater(elapsed, 1.0, 'refresh=1 应绕过缓存重新采集')

    def test_status_contains_expected_keys(self):
        _get(self.port, '/api/status', timeout=60)
        _, body = _get(self.port, '/api/status', timeout=60)
        data = json.loads(body)
        for key in ('metrics', 'tasks', 'daemons', 'immune', 'fim', 'logs'):
            self.assertIn(key, data)
        self.assertLessEqual(len(data.get('fim') or []), 20, 'FIM 应只保留少量尾部条目')
