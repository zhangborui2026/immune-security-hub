# -*- coding: utf-8 -*-
"""桌面端「威胁狩猎与资产加固」集成测试：真实文件输入、示例、边界与只读约束。"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, 'web')):
    if path not in sys.path:
        sys.path.insert(0, path)

import console  # noqa: E402
from service import threat_demo  # noqa: E402


def _event(ip, user, pwd, ts='2026-12-13 10:00:00', port=2222, client='SSH-2.0-Go'):
    return {
        'src_host': ip, 'dst_port': port, 'logtype': 4002,
        'local_time_adjusted': ts,
        'logdata': {'USERNAME': user, 'PASSWORD': pwd, 'REMOTEVERSION': client},
    }


class _TempFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aegis-desktop-threat-')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def write_jsonl(self, name, items):
        path = self.path(name)
        with open(path, 'w', encoding='utf-8') as handle:
            for item in items:
                handle.write(json.dumps(item, ensure_ascii=False) + '\n')
        return path

    def write_text(self, name, text):
        path = self.path(name)
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(text)
        return path


class TestDemoData(unittest.TestCase):
    def test_demo_data_is_synthetic_and_complete(self):
        events = threat_demo.honeypot_events()
        refs = threat_demo.honeypot_references()
        self.assertEqual(len(events), 119)
        self.assertEqual(len(refs), 1)
        users = refs[0]['usernames']
        pwds = refs[0]['passwords']
        self.assertEqual(len(users), 60)
        self.assertEqual(len(pwds), 60)
        # 仅使用 RFC 5737 文档地址，不携带真实公网攻击数据。
        for item in events:
            self.assertTrue(item['src_host'].startswith(('198.51.100.', '203.0.113.')))
        self.assertEqual(threat_demo.honeypot_events(), events)
        posture = threat_demo.posture_texts()
        self.assertEqual(set(posture), {'sshd', 'authorized_keys', 'listeners'})
        self.assertIn('permitrootlogin yes', posture['sshd'])


class TestThreatClusterReport(_TempFiles):
    def test_demo_produces_same_source_cluster_and_report(self):
        result = console.threat_cluster_report({'demo': True})
        self.assertTrue(result['ok'])
        self.assertTrue(result['demo'])
        self.assertEqual(result['event_count'], 119)
        data = result['result']
        self.assertEqual(data['schema'], 'aegis-threat-hunt/v1')
        self.assertEqual(data['rules']['reference_min_overlap'], 50)
        self.assertGreaterEqual(len(data['clusters']), 1)
        cluster = data['clusters'][0]
        self.assertEqual(cluster['kind'], 'reference-match')
        self.assertEqual(cluster['block_suggestions']['cidrs'],
                         ['198.51.100.10/32', '198.51.100.11/32'])
        self.assertIn('不自动下发防火墙', result['report'])
        self.assertIn('demo-ssh-go', result['report'])

    def test_real_files_with_reference_and_date(self):
        users = ['u%03d' % i for i in range(60)]
        pwds = ['p%03d' % i for i in range(60)]
        events = []
        for ip in ('198.51.100.120', '198.51.100.121'):
            events += [_event(ip, user, pwd) for user, pwd in zip(users, pwds)]
        events.append(_event('198.51.100.120', 'u000', 'p000', ts='2026-12-14 09:00:00'))
        events_path = self.write_jsonl('opencanary.log', events)
        refs_path = self.write_text('refs.json', json.dumps({
            'references': [{
                'id': 'real-ref', 'label': '真实参照字典', 'remote_version': 'SSH-2.0-Go',
                'ports': ['2222'], 'usernames': users, 'passwords': pwds,
                'abuse_to': 'abuse@example.test',
            }],
        }))
        result = console.threat_cluster_report({
            'events_path': events_path, 'refs_path': refs_path, 'date': '2026-12-13',
        })
        self.assertFalse(result['demo'])
        self.assertEqual(result['event_count'], 121)
        self.assertEqual(result['result']['date'], '2026-12-13')
        self.assertEqual(result['result']['profile_count'], 2)
        clusters = result['result']['clusters']
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]['cluster_id'], 'real-ref')
        self.assertEqual({item['ip'] for item in clusters[0]['members']},
                         {'198.51.100.120', '198.51.100.121'})
        self.assertNotIn('p000', json.dumps(result, ensure_ascii=False))

    def test_without_refs_two_similar_sources_still_cluster(self):
        users = ['a', 'b', 'c', 'd', 'e']
        events = []
        for ip in ('198.51.100.130', '198.51.100.131'):
            for _ in range(2):
                for user in users:
                    events.append(_event(ip, user, 'p-' + user))
        events_path = self.write_jsonl('events.jsonl', events)
        result = console.threat_cluster_report({'events_path': events_path})
        self.assertEqual(len(result['result']['clusters']), 1)
        self.assertEqual(result['result']['clusters'][0]['kind'], 'same-day-similarity')

    def test_date_filter_excludes_other_days(self):
        events = [_event('198.51.100.140', 'u', 'p', ts='2026-12-13 10:00:00'),
                  _event('198.51.100.140', 'u', 'p', ts='2026-12-14 10:00:00')]
        events_path = self.write_jsonl('events.jsonl', events)
        result = console.threat_cluster_report({'events_path': events_path, 'date': '2026-12-14'})
        self.assertEqual(result['event_count'], 2)
        self.assertEqual(result['result']['date'], '2026-12-14')
        self.assertEqual(result['result']['profile_count'], 1)

    def test_demo_ignores_missing_paths(self):
        result = console.threat_cluster_report({'demo': True, 'events_path': 'Z:/missing.jsonl'})
        self.assertTrue(result['ok'])
        self.assertTrue(result['demo'])

    def test_missing_events_file_is_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            console.threat_cluster_report({'events_path': self.path('no-such.jsonl')})
        self.assertIn('不存在', str(ctx.exception))

    def test_empty_and_blank_events_path_are_rejected(self):
        for payload in ({}, {'events_path': ''}, {'events_path': '   '}):
            with self.assertRaises(ValueError):
                console.threat_cluster_report(payload)

    def test_directory_instead_of_file_is_rejected(self):
        with self.assertRaises(ValueError):
            console.threat_cluster_report({'events_path': self.tmp})

    def test_empty_events_file_is_rejected(self):
        path = self.write_text('empty.jsonl', '')
        with self.assertRaises(ValueError) as ctx:
            console.threat_cluster_report({'events_path': path})
        self.assertIn('未读取到蜜罐事件', str(ctx.exception))

    def test_bad_refs_json_is_rejected(self):
        events_path = self.write_jsonl('events.jsonl', [_event('198.51.100.141', 'u', 'p')])
        refs_path = self.write_text('refs.json', '{broken')
        with self.assertRaises(ValueError):
            console.threat_cluster_report({'events_path': events_path, 'refs_path': refs_path})

    def test_missing_refs_file_is_rejected(self):
        events_path = self.write_jsonl('events.jsonl', [_event('198.51.100.142', 'u', 'p')])
        with self.assertRaises(ValueError) as ctx:
            console.threat_cluster_report({'events_path': events_path,
                                           'refs_path': self.path('missing-refs.json')})
        self.assertIn('参照字典', str(ctx.exception))

    def test_events_and_refs_size_limits_are_enforced(self):
        events_path = self.write_jsonl('events.jsonl', [_event('198.51.100.143', 'u', 'p')])
        refs_path = self.write_text('refs.json', json.dumps({'id': 'r', 'usernames': [], 'passwords': []}))
        with mock.patch.object(console, 'THREAT_EVENTS_MAX_BYTES', 10):
            with self.assertRaises(ValueError) as ctx:
                console.threat_cluster_report({'events_path': events_path})
        self.assertIn('超过大小上限', str(ctx.exception))
        with mock.patch.object(console, 'THREAT_REFS_MAX_BYTES', 10):
            with self.assertRaises(ValueError) as ctx:
                console.threat_cluster_report({'events_path': events_path, 'refs_path': refs_path})
        self.assertIn('超过大小上限', str(ctx.exception))

    @unittest.skipUnless(os.name == 'nt', 'Windows UNC/设备路径语义')
    def test_unc_and_device_paths_are_rejected(self):
        for path in (r'\\127.0.0.1\c$\Windows\win.ini',
                     r'\\?\C:\Windows\win.ini',
                     r'\\.\C:\Windows\win.ini',
                     '//127.0.0.1/c$/Windows/win.ini',
                     '/Windows/win.ini'):
            with self.assertRaises(ValueError) as ctx:
                console.threat_cluster_report({'events_path': path})
            self.assertIn('UNC', str(ctx.exception))
        events_path = self.write_jsonl('events.jsonl', [_event('198.51.100.1', 'u', 'p')])
        with self.assertRaises(ValueError) as ctx:
            console.threat_cluster_report({'events_path': events_path,
                                           'refs_path': r'\\127.0.0.1\c$\Windows\win.ini'})
        self.assertIn('UNC', str(ctx.exception))

    def test_malformed_event_lines_are_tolerated(self):
        path = self.write_text('mixed.jsonl',
                               'not json\n\n' + json.dumps(_event('198.51.100.144', 'u', 'p')) + '\n'
                               + '{"src_host": "198.51.100.144", "logtype": 4000}\n')
        result = console.threat_cluster_report({'events_path': path})
        self.assertEqual(result['event_count'], 2)


class TestPostureAuditReport(_TempFiles):
    def test_demo_reports_high_findings_and_report_detail(self):
        result = console.posture_audit_report({'demo': True})
        self.assertTrue(result['ok'])
        self.assertTrue(result['demo'])
        summary = result['result']['summary']
        self.assertEqual(summary['highest'], 'high')
        self.assertGreaterEqual(summary['total'], 8)
        self.assertIn('passwordauthentication', result['report'])
        self.assertIn('证据：', result['report'])
        self.assertIn('修复：', result['report'])

    def test_pasted_realistic_sshd_hardened_has_zero_findings(self):
        text = '\n'.join([
            'port 22', 'addressfamily any', 'passwordauthentication no',
            'permitrootlogin prohibit-password', 'permitemptypasswords no',
            'pubkeyauthentication yes', 'kbdinteractiveauthentication no',
            'maxauthtries 3', 'authenticationmethods publickey',
        ])
        result = console.posture_audit_report({'sshd_text': text})
        self.assertTrue(result['ok'])
        self.assertEqual(result['result']['summary']['total'], 0)
        self.assertEqual(result['result']['summary']['highest'], 'info')
        self.assertIn('0 项发现', result['report'])

    def test_pasted_only_one_section_is_audited(self):
        result = console.posture_audit_report({
            'listeners_text': 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))',
        })
        self.assertEqual(set(result['result']['sections']), {'listeners'})
        self.assertGreaterEqual(result['result']['summary']['total'], 1)

    def test_pasted_authorized_keys_duplicate_and_placeholder_are_seen(self):
        blob = 'AAAAC3NzaC1lZDI1NTE5AAAAIP5Z/HUJHLYG2eZdvFkdS7g2vmq6NWCgc40xat880GQK'
        line = 'ssh-ed25519 ' + blob + ' your_email@example.com'
        result = console.posture_audit_report({'authorized_keys_text': line + '\n' + line})
        checks = {item['check'] for item in result['result']['findings']}
        self.assertIn('duplicates', checks)
        self.assertIn('placeholder-comment', checks)
        self.assertIn('重复', result['report'])

    def test_empty_or_whitespace_payload_is_rejected(self):
        for payload in ({}, {'sshd_text': ''}, {'sshd_text': '  \n '},
                        {'authorized_keys_text': '', 'listeners_text': '  '}):
            with self.assertRaises(ValueError):
                console.posture_audit_report(payload)

    def test_non_string_fields_are_rejected(self):
        for key in ('sshd_text', 'authorized_keys_text', 'listeners_text'):
            with self.assertRaises(ValueError) as ctx:
                console.posture_audit_report({key: 123})
            self.assertIn('必须是文本', str(ctx.exception))

    def test_oversized_text_is_rejected(self):
        with mock.patch.object(console, 'THREAT_TEXT_MAX_CHARS', 10):
            with self.assertRaises(ValueError) as ctx:
                console.posture_audit_report({'sshd_text': 'x' * 11})
        self.assertIn('超过大小上限', str(ctx.exception))

    def test_demo_ignores_provided_text(self):
        result = console.posture_audit_report({'demo': True, 'sshd_text': 'invalid text'})
        self.assertTrue(result['ok'])
        self.assertIn('passwordauthentication', result['report'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
