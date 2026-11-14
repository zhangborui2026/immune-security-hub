# -*- coding: utf-8 -*-
"""tools/Push-FeishuMonthly.py 的单元测试（unittest，不依赖真实网络）。

覆盖：
* 摘要组装（服务器事件/覆盖 13/30、TOP5、本机告警、自动查杀、加固、文件路径）；
* server/local JSON 读取容错（文件不存在 / 坏 JSON / 字段缺失）；
* dry-run 只打印 JSON、不发起网络请求；
* webhook 未配置时报错清晰（exit 非 0）；
* 配置读取（环境变量 / .env / JSON）与脱敏；
* 飞书签名、HTTP 错误与业务错误码处理。

运行：python -m unittest discover -s tests -p "test_*.py"
"""
import base64
import hashlib
import hmac
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, 'tools', 'Push-FeishuMonthly.py')


def _load_module():
    spec = importlib.util.spec_from_file_location('push_feishu_monthly', TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


monthly = _load_module()

# ---------------------------------------------------------------- 固定样本

SERVER = {
    'month': '2026-11',
    'days_in_month': 30,
    'days_with_data': 13,
    'coverage': ['2026-11-%02d' % day for day in range(1, 14)],
    'missing_days': ['2026-11-%02d' % day for day in range(14, 31)],
    'error_days': [],
    'events_total': 220222,
    'unique_ips_per_day_sum': 3836,
    'unique_ips_note': '按天独立 IP 之和；跨天未去重（原始 IP 数据未落盘）',
    'top_ips': [{'ip': '1.1.1.%d' % i, 'count': 1000 - i} for i in range(1, 7)],
    'ports': [
        {'port': '2222', 'service': 'ssh', 'count': 219409},
        {'port': '3306', 'service': 'mysql', 'count': 601},
        {'port': '8081', 'service': 'http', 'count': 211},
        {'port': '8021', 'service': 'ftp', 'count': 1},
    ],
}

LOCAL = {
    'month': '2026-11',
    'alerts': {
        'total': 643,
        'by_level': {'medium': 215, 'low': 8, 'high': 420},
        'by_rule': {'R-360': 224, 'R5': 155, 'R2': 118, 'R6': 54},
        'high': 420,
    },
    'respond': {
        'total': 6,
        'by_result': {'terminated': 4, 'contained-pending': 2},
    },
    'hardening': {
        'available': True,
        'time': '2026-11-14T20:03:34+08:00',
        'verdict': 'PASS',
        'pass': 10,
        'fail': 0,
    },
}

FILES = {
    'docx': r'C:\Logs\reports\monthly\attack-monthly-2026-11.docx',
    'pdf': r'C:\Logs\reports\monthly\attack-monthly-2026-11.pdf',
}

NO_WEBHOOK_ENV = {key: '' for key in
                 (monthly.ENV_URL_KEYS + monthly.ENV_SECRET_KEYS)}


class FakeResponse:
    """模拟 urllib.request.urlopen 的响应对象。"""

    def __init__(self, status=200, body=b'{"code":0,"msg":"success"}'):
        self.status = status
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class _TempDirMixin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aegis-feishu-')
        self.addCleanup(__import__('shutil').rmtree, self.tmp, True)

    def write(self, name, content):
        path = os.path.join(self.tmp, name)
        with io.open(path, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(content)
        return path

    def write_report(self, month='2026-11', server=SERVER, local=LOCAL):
        base = 'attack-monthly-%s' % month
        self.write(base + '-server.json', json.dumps(server, ensure_ascii=False))
        self.write(base + '-local.json', json.dumps(local, ensure_ascii=False))

    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = monthly.main(argv)
        return code, out.getvalue(), err.getvalue()


# ================================================================ 摘要组装
class SummaryTest(unittest.TestCase):
    def setUp(self):
        self.lines = monthly.build_summary_lines(
            '2026-11', SERVER, LOCAL, FILES, now='2026-11-14T20:20:00+08:00')
        self.text = '\n'.join(self.lines)

    def test_title_and_timestamp(self):
        self.assertIn('【攻击月报】2026-11', self.text)
        self.assertIn('生成时间：2026-11-14T20:20:00+08:00', self.text)

    def test_server_numbers_and_coverage(self):
        self.assertIn('事件总数：220,222 条', self.text)
        self.assertIn('采集覆盖：13/30 天（缺 17 天：2026-11-14 ~ 2026-11-30）', self.text)
        self.assertIn('独立 IP（按天累加）：3,836', self.text)

    def test_top5_ips_and_ports(self):
        self.assertIn('攻击源 TOP5：', self.text)
        self.assertIn('1. 1.1.1.1（999 次）', self.text)
        self.assertIn('5. 1.1.1.5（995 次）', self.text)
        self.assertNotIn('1.1.1.6', self.text)          # 第 6 名不应进 TOP5
        self.assertIn('端口 TOP5：', self.text)
        self.assertIn('1. ssh/2222（219,409 次）', self.text)
        self.assertIn('4. ftp/8021（1 次）', self.text)

    def test_local_alerts_respond_hardening(self):
        self.assertIn('本机告警：643 条（high 420 / medium 215 / low 8）', self.text)
        self.assertIn('自动查杀/处置：6 次（终止 4 / 隔离待确认 2）', self.text)
        self.assertIn('自身加固：PASS（10/10 项通过', self.text)
        self.assertIn('DOCX：' + FILES['docx'], self.text)
        self.assertIn('PDF：' + FILES['pdf'], self.text)

    def test_missing_server_data_is_reported_honestly(self):
        text = '\n'.join(monthly.build_summary_lines(
            '2026-11', {}, LOCAL, {}, server_error='文件不存在：x'))
        self.assertIn('服务器数据：未读取到（文件不存在：x）', text)
        self.assertIn('本机告警：643 条', text)          # 局部缺失不影响另一半
        self.assertIn('未找到 docx/pdf 文件', text)

    def test_missing_fields_tolerated(self):
        lines = monthly.build_summary_lines('2026-11', {'days_in_month': 30}, {}, {})
        text = '\n'.join(lines)
        self.assertIn('事件总数：0 条', text)
        self.assertIn('采集覆盖：未读取到', text)
        self.assertIn('本机数据：未读取到', text)

    def test_error_days_mentioned(self):
        server = dict(SERVER, error_days=['2026-11-15', '2026-11-16'])
        text = '\n'.join(monthly.build_summary_lines('2026-11', server, LOCAL, FILES))
        self.assertIn('另有 2 天解析异常', text)


# ================================================================ 消息体
class PayloadTest(unittest.TestCase):
    def _payload(self, fmt):
        return monthly.build_message('2026-11', SERVER, LOCAL, FILES,
                                     msg_format=fmt, now='2026-11-14T20:20:00+08:00')

    def test_post_payload_structure(self):
        payload = self._payload('post')
        self.assertEqual(payload['msg_type'], 'post')
        post = payload['content']['post']['zh_cn']
        self.assertEqual(post['title'], '攻击月报 · 2026-11')
        self.assertIsInstance(post['content'], list)
        self.assertTrue(post['content'])
        for paragraph in post['content']:
            self.assertIsInstance(paragraph, list)
            self.assertEqual(paragraph[0]['tag'], 'text')
        joined = '\n'.join(item[0]['text'] for item in post['content'])
        self.assertIn('220,222', joined)
        self.assertNotIn('【攻击月报】', joined)          # title 已承载，正文不重复

    def test_text_payload_structure(self):
        payload = self._payload('text')
        self.assertEqual(payload['msg_type'], 'text')
        text = payload['content']['text']
        self.assertIn('【攻击月报】2026-11', text)
        self.assertIn('采集覆盖：13/30 天', text)
        self.assertIn('自动查杀/处置：6 次', text)
        self.assertIn('\n', text)

    def test_payload_json_serializable(self):
        json.dumps(self._payload('post'), ensure_ascii=False)


# ================================================================ 读取容错
class ReadJsonTest(_TempDirMixin):
    def test_missing_file_returns_error_without_raising(self):
        data, error = monthly.read_json_report(os.path.join(self.tmp, 'nope.json'))
        self.assertEqual(data, {})
        self.assertIn('文件不存在', error)

    def test_invalid_json_returns_error_without_raising(self):
        path = self.write('bad.json', '{not valid json')
        data, error = monthly.read_json_report(path)
        self.assertEqual(data, {})
        self.assertIn('解析失败', error)

    def test_load_month_data_partial_files(self):
        self.write('attack-monthly-2026-11-local.json', json.dumps(LOCAL))
        data = monthly.load_month_data(self.tmp, '2026-11')
        self.assertEqual(data['server'], {})
        self.assertIn('文件不存在', data['server_error'])
        self.assertEqual(data['local']['alerts']['total'], 643)
        self.assertEqual(data['files'], {'docx': '', 'pdf': ''})

    def test_latest_month_detection(self):
        self.write('attack-monthly-2026-10-server.json', '{}')
        self.write('attack-monthly-2026-11-server.json', '{}')
        self.assertEqual(monthly.find_latest_month(self.tmp), '2026-11')
        self.assertEqual(monthly.find_latest_month(os.path.join(self.tmp, 'nope')), '')


# ================================================================ dry-run
class DryRunTest(_TempDirMixin):
    def test_dry_run_makes_no_network_request(self):
        self.write_report()
        with mock.patch.object(monthly.urllib.request, 'urlopen',
                               side_effect=AssertionError('dry-run 不应联网')):
            code, out, _err = self.run_main(
                ['--month', '2026-11', '--report-dir', self.tmp])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertIn(payload['msg_type'], ('post', 'text'))
        self.assertIn('2026-11', json.dumps(payload, ensure_ascii=False))

    def test_dry_run_reports_missing_webhook_but_still_prints(self):
        self.write_report()
        empty = self.write('empty.env', '# 没有 webhook\n')
        with mock.patch.dict(os.environ, NO_WEBHOOK_ENV, clear=False):
            code, out, err = self.run_main(
                ['--month', '2026-11', '--report-dir', self.tmp,
                 '--config', empty, '--dry-run'])
        self.assertEqual(code, 0)
        self.assertIn('未配置飞书 webhook', err)
        self.assertEqual(json.loads(out)['msg_type'], 'post')

    def test_dry_run_missing_reports_returns_error(self):
        empty_dir = os.path.join(self.tmp, 'empty')
        os.makedirs(empty_dir)
        code, _out, err = self.run_main(['--month', '2026-11', '--report-dir', empty_dir])
        self.assertEqual(code, 1)
        self.assertIn('未找到月报', err)

    def test_auto_detect_latest_month(self):
        self.write_report(month='2026-10')
        self.write_report(month='2026-11')
        code, out, _err = self.run_main(['--report-dir', self.tmp])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload['content']['post']['zh_cn']['title'], '攻击月报 · 2026-11')


# ================================================================ 配置读取
class WebhookConfigTest(_TempDirMixin):
    def test_env_priority_and_masking(self):
        env = {
            'FEISHU_WEBHOOK_URL': 'https://open.feishu.cn/open-apis/bot/v2/hook/<FAKE_TOKEN>',
            'FEISHU_WEBHOOK_SECRET': 'secret-value',
        }
        config = monthly.resolve_webhook_config(env=env)
        self.assertEqual(config['source'], '环境变量')
        self.assertEqual(config['secret'], 'secret-value')
        masked = monthly.mask_webhook(config['url'])
        self.assertIn('open.feishu.cn', masked)
        self.assertNotIn('FAKE_TOKEN', masked)          # token 不能出现在日志里

    def test_dotenv_file(self):
        path = self.write('.env',
                          '# comment\nWEBHOOK_URL=https://open.feishu.cn/hook/ABC\n'
                          'WEBHOOK_SECRET=sec\n')
        config = monthly.resolve_webhook_config(path, env={})
        self.assertTrue(config['url'].endswith('/ABC'))
        self.assertEqual(config['secret'], 'sec')
        self.assertIn('配置文件：', config['source'])

    def test_json_config_file(self):
        path = self.write('feishu.json', json.dumps(
            {'webhook_url': 'https://open.feishu.cn/hook/JSON', 'secret': 's2'}))
        config = monthly.resolve_webhook_config(path, env={})
        self.assertTrue(config['url'].endswith('/JSON'))
        self.assertEqual(config['secret'], 's2')

    def test_missing_config_raises_clear_error(self):
        path = self.write('empty.env', '# nothing\n')
        with self.assertRaises(monthly.ConfigError) as ctx:
            monthly.resolve_webhook_config(path, env={})
        message = str(ctx.exception)
        self.assertIn('未配置飞书 webhook', message)
        self.assertIn('--config', message)


# ================================================================ 签名与发送
class SignatureTest(unittest.TestCase):
    def test_signature_matches_feishu_formula(self):
        secret, timestamp = 'my-secret', 1700000000
        ts, sign = monthly.feishu_signature(secret, timestamp)
        self.assertEqual(ts, '1700000000')
        string_to_sign = '%s\n%s' % (timestamp, secret)
        expected = base64.b64encode(
            hmac.new(string_to_sign.encode('utf-8'),
                     digestmod=hashlib.sha256).digest()).decode('ascii')
        self.assertEqual(sign, expected)


class SendTest(_TempDirMixin):
    def test_send_success_includes_signature(self):
        captured = {}

        def fake_urlopen(request, timeout=10):
            captured['request'] = request
            return FakeResponse(200, b'{"code":0,"msg":"success"}')

        with mock.patch.object(monthly.urllib.request, 'urlopen', fake_urlopen):
            result = monthly.send_webhook(
                'https://open.feishu.cn/hook/TOKEN',
                {'msg_type': 'text', 'content': {'text': 'hi'}},
                secret='sec', timestamp=1700000000)
        self.assertTrue(result['ok'])
        body = json.loads(captured['request'].data.decode('utf-8'))
        self.assertEqual(body['msg_type'], 'text')
        self.assertEqual(body['timestamp'], '1700000000')
        _, expected_sign = monthly.feishu_signature('sec', 1700000000)
        self.assertEqual(body['sign'], expected_sign)

    def test_send_feishu_business_error_code(self):
        def fake_urlopen(request, timeout=10):
            return FakeResponse(200, b'{"code":19021,"msg":"sign match fail"}')

        with mock.patch.object(monthly.urllib.request, 'urlopen', fake_urlopen):
            result = monthly.send_webhook('https://open.feishu.cn/hook/X',
                                          {'msg_type': 'text', 'content': {'text': 'x'}})
        self.assertFalse(result['ok'])
        self.assertIn('19021', result['error'])

    def test_send_http_error(self):
        def fake_urlopen(request, timeout=10):
            raise urllib.error.HTTPError(
                'https://open.feishu.cn/hook/X', 500, 'server error', {},
                io.BytesIO(b'{"code":19001,"msg":"invalid token"}'))

        with mock.patch.object(monthly.urllib.request, 'urlopen', fake_urlopen):
            result = monthly.send_webhook('https://open.feishu.cn/hook/X',
                                          {'msg_type': 'text', 'content': {'text': 'x'}})
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'], 500)
        self.assertIn('19001', result['body'])

    def test_send_without_webhook_exits_nonzero(self):
        self.write_report()
        empty = self.write('empty.env', '# 没有 webhook\n')
        with mock.patch.dict(os.environ, NO_WEBHOOK_ENV, clear=False):
            code, _out, err = self.run_main(
                ['--send', '--month', '2026-11', '--report-dir', self.tmp,
                 '--config', empty])
        self.assertEqual(code, 1)
        self.assertIn('未配置飞书 webhook', err)

    def test_send_cli_success(self):
        self.write_report()
        config = self.write('hook.env',
                            'WEBHOOK_URL=https://open.feishu.cn/hook/TOKEN\n'
                            'WEBHOOK_SECRET=sec\n')
        captured = {}

        def fake_urlopen(request, timeout=10):
            captured['url'] = request.full_url
            captured['body'] = json.loads(request.data.decode('utf-8'))
            return FakeResponse(200, b'{"code":0,"msg":"success"}')

        with mock.patch.object(monthly.urllib.request, 'urlopen', fake_urlopen):
            code, _out, err = self.run_main(
                ['--send', '--month', '2026-11', '--report-dir', self.tmp,
                 '--config', config])
        self.assertEqual(code, 0)
        self.assertIn('[成功]', err)
        self.assertEqual(captured['url'], 'https://open.feishu.cn/hook/TOKEN')
        self.assertEqual(captured['body']['msg_type'], 'post')
        self.assertIn('sign', captured['body'])
        self.assertIn('timestamp', captured['body'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
