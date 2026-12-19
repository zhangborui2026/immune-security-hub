# -*- coding: utf-8 -*-
"""v2.0.3 新接口的真实 HTTP 测试：真起 console.py、真发请求、真关服务。

覆盖 /api/threat/cluster 与 /api/posture/audit 的鉴权、示例、真实文件输入、
错误输入与未知路由，不依赖 PowerShell、不访问外网。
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONSOLE = os.path.join(ROOT, 'web', 'console.py')
ADMIN_TOKEN = 'threat-admin-token'
READ_TOKEN = 'threat-read-token'


def _free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _wait_port(port, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def _get(port, path, token=''):
    req = urllib.request.Request('http://127.0.0.1:%d%s' % (port, path))
    if token:
        req.add_header('X-Aegis-Token', token)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            return response.status, response.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode('utf-8', 'replace')


def _post_raw(port, path, raw_body, *, token='', origin='', content_type='application/json'):
    data = raw_body if isinstance(raw_body, bytes) else str(raw_body).encode('utf-8')
    req = urllib.request.Request('http://127.0.0.1:%d%s' % (port, path), data=data, method='POST')
    req.add_header('Content-Type', content_type)
    if token:
        req.add_header('X-Aegis-Token', token)
    if origin:
        req.add_header('Origin', origin)
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return response.status, response.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode('utf-8', 'replace')


def _post(port, path, payload, **kwargs):
    return _post_raw(port, path, json.dumps(payload), **kwargs)


class ConsoleThreatHttpBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.isfile(CONSOLE):
            raise unittest.SkipTest('web/console.py 不存在')
        cls.port = _free_port()
        cls.tmp = tempfile.mkdtemp(prefix='aegis-threat-http-')
        args = [sys.executable, CONSOLE, '--port', str(cls.port), '--host', '127.0.0.1',
                '--no-open', '--ops-root', ROOT, '--data-dir', cls.tmp,
                '--token', ADMIN_TOKEN, '--read-token', READ_TOKEN]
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


class TestThreatClusterEndpoint(ConsoleThreatHttpBase):
    def test_demo_requires_admin_token(self):
        code, _ = _post(self.port, '/api/threat/cluster', {'demo': True})
        self.assertEqual(code, 401)
        code, _ = _post(self.port, '/api/threat/cluster', {'demo': True}, token=READ_TOKEN)
        self.assertEqual(code, 401)
        code, body = _post(self.port, '/api/threat/cluster', {'demo': True}, token=ADMIN_TOKEN)
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertTrue(data['ok'])
        self.assertTrue(data['demo'])

    def test_demo_response_contract(self):
        code, body = _post(self.port, '/api/threat/cluster', {'demo': True}, token=ADMIN_TOKEN)
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertEqual(data['event_count'], 119)
        result = data['result']
        self.assertEqual(result['schema'], 'aegis-threat-hunt/v1')
        self.assertGreaterEqual(len(result['clusters']), 1)
        cluster = result['clusters'][0]
        self.assertEqual(cluster['kind'], 'reference-match')
        self.assertTrue(all(item.endswith('/32') for item in cluster['block_suggestions']['cidrs']))
        self.assertFalse(cluster['abuse_draft']['auto_send'])
        self.assertIn('不自动下发防火墙', data['report'])
        # 不应回传示例里的明文口令。
        self.assertNotIn('pw01', body)

    def test_real_files_via_http(self):
        users = ['u%03d' % i for i in range(60)]
        pwds = ['p%03d' % i for i in range(60)]
        events_path = os.path.join(self.tmp, 'real-events.jsonl')
        refs_path = os.path.join(self.tmp, 'real-refs.json')
        with open(events_path, 'w', encoding='utf-8') as handle:
            for ip in ('198.51.100.150', '198.51.100.151'):
                for user, pwd in zip(users, pwds, strict=False):
                    handle.write(json.dumps({
                        'src_host': ip, 'dst_port': 2222, 'logtype': 4002,
                        'local_time_adjusted': '2026-12-13 10:00:00',
                        'logdata': {'USERNAME': user, 'PASSWORD': pwd,
                                    'REMOTEVERSION': 'SSH-2.0-Go'},
                    }) + '\n')
        with open(refs_path, 'w', encoding='utf-8') as handle:
            json.dump({'id': 'http-ref', 'label': 'HTTP 参照', 'remote_version': 'SSH-2.0-Go',
                       'ports': ['2222'], 'usernames': users, 'passwords': pwds}, handle)
        code, body = _post(self.port, '/api/threat/cluster',
                           {'events_path': events_path, 'refs_path': refs_path},
                           token=ADMIN_TOKEN)
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertFalse(data['demo'])
        self.assertEqual(data['event_count'], 120)
        self.assertEqual(data['result']['clusters'][0]['cluster_id'], 'http-ref')

    def test_missing_events_path_returns_400(self):
        code, body = _post(self.port, '/api/threat/cluster',
                           {'events_path': os.path.join(self.tmp, 'nope.jsonl')}, token=ADMIN_TOKEN)
        self.assertEqual(code, 400)
        data = json.loads(body)
        self.assertFalse(data['ok'])
        self.assertIn('不存在', data['error'])

    def test_empty_payload_returns_400(self):
        code, body = _post(self.port, '/api/threat/cluster', {}, token=ADMIN_TOKEN)
        self.assertEqual(code, 400)
        self.assertFalse(json.loads(body)['ok'])

    def test_bad_json_returns_400(self):
        code, _ = _post_raw(self.port, '/api/threat/cluster', '{not json', token=ADMIN_TOKEN)
        self.assertEqual(code, 400)

    def test_non_object_json_body_is_400_for_all_post_routes(self):
        endpoints = ('/api/action', '/api/civ/pacify', '/api/ai/permission', '/api/ai/manage',
                     '/api/ai/key', '/api/ai/analyze', '/api/av/scan', '/api/report/pdf',
                     '/api/threat/cluster', '/api/posture/audit')
        for endpoint in endpoints:
            for body in ('[]', '"text"', '123', 'null'):
                code, text = _post_raw(self.port, endpoint, body, token=ADMIN_TOKEN)
                self.assertEqual(code, 400, endpoint + ' body=' + body + ' -> ' + text[:120])
                self.assertFalse(json.loads(text).get('ok', False), endpoint)

    def test_unknown_threat_route_is_404(self):
        code, _ = _post(self.port, '/api/threat/block', {'demo': True}, token=ADMIN_TOKEN)
        self.assertEqual(code, 404)
        code, _ = _post(self.port, '/api/threat/cluster/extra', {'demo': True}, token=ADMIN_TOKEN)
        self.assertEqual(code, 404)
        code, _ = _get(self.port, '/api/threat/cluster', token=ADMIN_TOKEN)
        self.assertEqual(code, 404)

    def test_query_token_not_accepted_for_write(self):
        code, _ = _post(self.port, '/api/threat/cluster?token=' + ADMIN_TOKEN,
                        {'demo': True})
        self.assertEqual(code, 401)

    def test_cross_origin_and_content_type_guards(self):
        code, _ = _post(self.port, '/api/threat/cluster', {'demo': True},
                        token=ADMIN_TOKEN, origin='https://evil.example')
        self.assertEqual(code, 403)
        code, _ = _post(self.port, '/api/threat/cluster', {'demo': True},
                        token=ADMIN_TOKEN, content_type='text/plain')
        self.assertEqual(code, 415)


class TestPostureAuditEndpoint(ConsoleThreatHttpBase):
    def test_demo_requires_admin_token(self):
        code, _ = _post(self.port, '/api/posture/audit', {'demo': True})
        self.assertEqual(code, 401)
        code, _ = _post(self.port, '/api/posture/audit', {'demo': True}, token=READ_TOKEN)
        self.assertEqual(code, 401)

    def test_demo_response_contract(self):
        code, body = _post(self.port, '/api/posture/audit', {'demo': True}, token=ADMIN_TOKEN)
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertTrue(data['ok'])
        self.assertTrue(data['demo'])
        summary = data['result']['summary']
        self.assertEqual(summary['highest'], 'high')
        self.assertGreaterEqual(summary['total'], 8)
        self.assertIn('资产加固审计', data['report'])
        self.assertIn('passwordauthentication', data['report'])

    def test_pasted_text_via_http(self):
        payload = {
            'sshd_text': 'passwordauthentication yes\npermitrootlogin yes\n',
            'listeners_text': 'LISTEN 0 128 0.0.0.0:3306 0.0.0.0:* users:(("mysqld",pid=9,fd=7))',
        }
        code, body = _post(self.port, '/api/posture/audit', payload, token=ADMIN_TOKEN)
        self.assertEqual(code, 200)
        data = json.loads(body)
        checks = {item['check'] for item in data['result']['findings']}
        self.assertIn('passwordauthentication', checks)
        self.assertIn('mysql-exposed', checks)
        self.assertEqual(set(data['result']['sections']), {'sshd', 'listeners'})

    def test_empty_payload_returns_400(self):
        code, body = _post(self.port, '/api/posture/audit', {}, token=ADMIN_TOKEN)
        self.assertEqual(code, 400)
        self.assertFalse(json.loads(body)['ok'])

    def test_non_string_text_returns_400(self):
        code, _ = _post(self.port, '/api/posture/audit', {'sshd_text': 123}, token=ADMIN_TOKEN)
        self.assertEqual(code, 400)

    def test_read_token_still_can_read_other_get_endpoints(self):
        code, body = _get(self.port, '/api/ai/permission', token=READ_TOKEN)
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertEqual([item['id'] for item in data['modes']], ['readonly', 'workspace'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
