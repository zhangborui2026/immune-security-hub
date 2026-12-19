# -*- coding: utf-8 -*-
"""资产加固审计测试：SSH 配置、authorized_keys 卫生、监听面与 CLI。"""
import base64
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from unittest import mock

from core import asset_posture as ap
from core import cli

KEY_BLOB = 'AAAAC3NzaC1lZDI1NTE5AAAAIP5Z/HUJHLYG2eZdvFkdS7g2vmq6NWCgc40xat880GQK'
KEY_LINE = 'ssh-ed25519 ' + KEY_BLOB + ' your_email@example.com'
HARDENED_SSHD = '\n'.join([
    'passwordauthentication no',
    'permitrootlogin prohibit-password',
    'pubkeyauthentication yes',
    'kbdinteractiveauthentication no',
    'permitemptypasswords no',
    'maxauthtries 6',
    'authenticationmethods publickey',
])
WEAK_SSHD = '\n'.join([
    'passwordauthentication yes',
    'permitrootlogin yes',
    'permitemptypasswords yes',
    'pubkeyauthentication no',
    'kbdinteractiveauthentication yes',
    'maxauthtries 10',
    'authenticationmethods password,publickey',
])
SS_HONEYPOT = '\n'.join([
    'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))',
    'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("twistd",pid=2,fd=4))',
    'LISTEN 0 128 0.0.0.0:3306 0.0.0.0:* users:(("twistd",pid=2,fd=5))',
])
SS_REAL_MYSQL = '\n'.join([
    'LISTEN 0 128 0.0.0.0:3306 0.0.0.0:* users:(("mysqld",pid=9,fd=7))',
])


class TestSshdPosture(unittest.TestCase):
    def test_parse_sshd_effective(self):
        settings = ap.parse_sshd_effective(HARDENED_SSHD)
        self.assertEqual(settings['passwordauthentication'], 'no')
        self.assertEqual(settings['permitrootlogin'], 'prohibit-password')
        self.assertEqual(settings['maxauthtries'], '6')

    def test_hardened_config_has_no_findings(self):
        result = ap.audit_sshd_text(HARDENED_SSHD)
        self.assertEqual(result['findings'], [])

    def test_weak_config_flags_password_and_root(self):
        result = ap.audit_sshd_text(WEAK_SSHD)
        checks = {item['check'] for item in result['findings']}
        self.assertIn('passwordauthentication', checks)
        self.assertIn('permitrootlogin', checks)
        self.assertIn('permitemptypasswords', checks)
        self.assertIn('pubkeyauthentication', checks)
        self.assertIn('kbdinteractiveauthentication', checks)
        self.assertGreaterEqual(sum(1 for item in result['findings'] if item['severity'] == 'high'), 3)

    def test_parse_sshd_with_missing_config_marks_medium(self):
        result = ap.audit_sshd_text('')
        self.assertEqual(result['findings'][0]['severity'], 'medium')


class TestAuthorizedKeysAudit(unittest.TestCase):
    def test_duplicate_and_placeholder_detected(self):
        result = ap.audit_authorized_keys('\n'.join([KEY_LINE, KEY_LINE]))
        self.assertEqual(result['unique_keys'], 1)
        self.assertEqual(result['duplicate_count'], 1)
        self.assertEqual(len(result['keys']), 2)
        checks = {item['check'] for item in result['findings']}
        self.assertIn('duplicates', checks)
        self.assertIn('placeholder-comment', checks)
        self.assertTrue(result['keys'][0]['fingerprint'].startswith('SHA256:'))

    def test_banned_key_sha256_detected(self):
        digest = hashlib.sha256(base64.b64decode(KEY_BLOB)).hexdigest()
        result = ap.audit_authorized_keys(KEY_LINE, banned_sha256=[digest])
        self.assertIn(digest, result['banned_hits'])
        self.assertTrue(any(item['severity'] == 'critical' for item in result['findings']))

    def test_custom_banned_hash_in_comment_detected(self):
        marker = 'deadbeef' * 8
        line = 'ssh-ed25519 ' + KEY_BLOB + ' ' + marker
        result = ap.audit_authorized_keys(line, banned_sha256=[marker])
        self.assertIn(marker, result['banned_hits'])

    def test_malformed_line_reported(self):
        result = ap.audit_authorized_keys('this is not a public key\n' + KEY_LINE)
        self.assertTrue(any(item['check'] == 'parse' for item in result['findings']))


class TestListenersAudit(unittest.TestCase):
    def test_honeypot_3306_is_not_real_database(self):
        result = ap.audit_listeners(SS_HONEYPOT)
        self.assertEqual(len(result['listeners']), 3)
        self.assertFalse(any(item['severity'] == 'high' for item in result['findings']))
        checks = {item['check'] for item in result['findings']}
        self.assertIn('honeypot-3306', checks)
        self.assertIn('honeypot-2222', checks)

    def test_real_mysql_is_high(self):
        result = ap.audit_listeners(SS_REAL_MYSQL)
        self.assertTrue(any(item['check'] == 'mysql-exposed' and item['severity'] == 'high'
                            for item in result['findings']))

    def test_combined_audit_has_blocking_findings(self):
        result = ap.run_posture_audit(
            sshd_text=WEAK_SSHD,
            authorized_keys_text='\n'.join([KEY_LINE, KEY_LINE]),
            listeners_text=SS_REAL_MYSQL,
        )
        self.assertEqual(result['schema'], ap.SCHEMA)
        self.assertGreater(result['summary']['total'], 0)
        self.assertTrue(ap.has_blocking_findings(result))


class TestPostureCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aegis-posture-')
        self.sshd = os.path.join(self.tmp, 'sshd.txt')
        self.keys = os.path.join(self.tmp, 'authorized_keys')
        self.listeners = os.path.join(self.tmp, 'ss.txt')
        with open(self.sshd, 'w', encoding='utf-8') as handle:
            handle.write(WEAK_SSHD)
        with open(self.keys, 'w', encoding='utf-8') as handle:
            handle.write(KEY_LINE + '\n')
        with open(self.listeners, 'w', encoding='utf-8') as handle:
            handle.write(SS_HONEYPOT)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_high_findings_returns_two(self):
        code, out, _ = self.run_cli([
            'posture-audit', '--sshd-text', self.sshd,
            '--authorized-keys', self.keys, '--listeners', self.listeners, '--json',
        ])
        self.assertEqual(code, 2)
        data = json.loads(out)
        self.assertTrue(ap.has_blocking_findings(data))

    def test_cli_requires_an_input(self):
        code, _, err = self.run_cli(['posture-audit'])
        self.assertEqual(code, 1)
        self.assertIn('至少提供', err)

    def test_cli_missing_file_returns_one(self):
        code, _, err = self.run_cli([
            'posture-audit', '--sshd-text', os.path.join(self.tmp, 'missing.txt')])
        self.assertEqual(code, 1)
        self.assertIn('无法读取', err)


REALISTIC_SSHD_T = '\n'.join([
    '# sshd -T on Ubuntu 24.04',
    'port 22',
    'addressfamily any',
    'listenaddress 0.0.0.0:22',
    'listenaddress [::]:22',
    'usepam yes',
    'logingracetime 120',
    'x11displayoffset 10',
    'maxauthtries 3',
    'maxsessions 10',
    'pubkeyauthentication yes',
    'passwordauthentication no',
    'permitemptypasswords no',
    'permitrootlogin prohibit-password',
    'kbdinteractiveauthentication no',
    'authenticationmethods any',
])


def _key_line(blob=KEY_BLOB, comment='ops@example.org', kind='ssh-ed25519', options=''):
    prefix = (options + ' ') if options else ''
    suffix = (' ' + comment) if comment is not None else ''
    return prefix + kind + ' ' + blob + suffix


class TestSshdParsingDeep(unittest.TestCase):
    def test_parse_lowercases_keys_and_values_and_ignores_noise(self):
        text = ('# banner\n'
                'PORT 22\n'
                'AddressFamily any\n'
                'passwordauthentication NO\n'
                '  PermitRootLogin   prohibit-password  \n'
                'MaxAuthTries\t3\n'
                'nonsense-without-value\n'
                '\n')
        settings = ap.parse_sshd_effective(text)
        self.assertEqual(settings['port'], '22')
        self.assertEqual(settings['addressfamily'], 'any')
        self.assertEqual(settings['passwordauthentication'], 'no')
        self.assertEqual(settings['permitrootlogin'], 'prohibit-password')
        self.assertEqual(settings['maxauthtries'], '3')
        self.assertNotIn('nonsense-without-value', settings)
        self.assertNotIn('# banner', settings)

    def test_duplicate_directives_last_value_wins(self):
        text = 'passwordauthentication yes\npasswordauthentication no\n'
        result = ap.audit_sshd_text(text)
        self.assertEqual(result['settings']['passwordauthentication'], 'no')
        checks = {item['check'] for item in result['findings']}
        self.assertNotIn('passwordauthentication', checks)

    def test_realistic_hardened_snapshot_has_no_findings(self):
        settings = ap.parse_sshd_effective(REALISTIC_SSHD_T)
        self.assertEqual(settings['passwordauthentication'], 'no')
        self.assertEqual(settings['permitrootlogin'], 'prohibit-password')
        self.assertEqual(settings['maxauthtries'], '3')
        self.assertGreaterEqual(len(settings), 12)
        self.assertEqual(ap.audit_sshd(settings), [])

    def test_empty_text_reports_medium_parse_gap(self):
        result = ap.audit_sshd_text('')
        self.assertEqual(result['settings'], {})
        self.assertEqual(len(result['findings']), 1)
        finding = result['findings'][0]
        self.assertEqual((finding['check'], finding['severity']), ('parse', 'medium'))
        self.assertTrue(finding['remediation'])

    def test_safe_permitrootlogin_variants_accepted(self):
        for value in ('no', 'prohibit-password', 'without-password', 'forced-commands-only'):
            settings = {'passwordauthentication': 'no', 'permitemptypasswords': 'no',
                        'pubkeyauthentication': 'yes', 'kbdinteractiveauthentication': 'no',
                        'permitrootlogin': value}
            checks = {item.check for item in ap.audit_sshd(settings)}
            self.assertNotIn('permitrootlogin', checks, value)

    def test_each_sshd_check_and_severity(self):
        secure = {'passwordauthentication': 'no', 'permitrootlogin': 'no',
                  'permitemptypasswords': 'no', 'pubkeyauthentication': 'yes',
                  'kbdinteractiveauthentication': 'no', 'maxauthtries': '6',
                  'authenticationmethods': 'publickey'}

        def audit(**overrides):
            settings = dict(secure)
            settings.update(overrides)
            return {item.check: item for item in ap.audit_sshd(settings)}

        weak = {'passwordauthentication': 'yes', 'permitrootlogin': 'yes',
                'permitemptypasswords': 'yes', 'pubkeyauthentication': 'no',
                'kbdinteractiveauthentication': 'yes', 'maxauthtries': '10',
                'authenticationmethods': 'publickey,password'}
        checks = audit(**weak)
        self.assertEqual(checks['passwordauthentication'].severity, 'high')
        self.assertEqual(checks['permitrootlogin'].severity, 'high')
        self.assertEqual(checks['permitemptypasswords'].severity, 'high')
        self.assertEqual(checks['pubkeyauthentication'].severity, 'medium')
        self.assertEqual(checks['kbdinteractiveauthentication'].severity, 'medium')
        self.assertEqual(checks['maxauthtries'].severity, 'low')
        self.assertEqual(checks['authenticationmethods'].severity, 'medium')
        for check in checks.values():
            self.assertTrue(check.title)
            self.assertTrue(check.evidence)
            self.assertTrue(check.remediation)

        self.assertEqual(audit(permitrootlogin='yes')['permitrootlogin'].severity, 'high')
        self.assertIn('permitrootlogin', audit(permitrootlogin='something-else'))
        self.assertEqual(audit(permitrootlogin='something-else')['permitrootlogin'].severity, 'medium')

    def test_missing_password_authentication_is_high_with_marker(self):
        findings = ap.audit_sshd({'permitrootlogin': 'no'})
        by_check = {item.check: item for item in findings}
        self.assertEqual(by_check['passwordauthentication'].severity, 'high')
        self.assertIn('<missing>', by_check['passwordauthentication'].evidence)

    def test_maxauthtries_non_numeric_is_ignored(self):
        checks = {item.check for item in ap.audit_sshd({
            'passwordauthentication': 'no', 'permitrootlogin': 'no',
            'permitemptypasswords': 'no', 'pubkeyauthentication': 'yes',
            'kbdinteractiveauthentication': 'no', 'maxauthtries': 'not-a-number'})}
        self.assertNotIn('maxauthtries', checks)


class TestAuthorizedKeysDeep(unittest.TestCase):
    def test_empty_and_comment_only_input_has_no_findings(self):
        for text in ('', '\n\n', '# just a comment\n# another\n'):
            result = ap.audit_authorized_keys(text)
            self.assertEqual(result['keys'], [])
            self.assertEqual(result['unique_keys'], 0)
            self.assertEqual(result['duplicate_count'], 0)
            self.assertEqual(result['banned_hits'], {})
            self.assertEqual(result['findings'], [])

    def test_realistic_multi_key_file_with_options(self):
        text = '\n'.join([
            '# deployment keys',
            _key_line(options='from="203.0.113.0/24,10.0.0.0/8",no-port-forwarding',
                      comment='ops@example.org'),
            _key_line(kind='ssh-rsa', comment='backup@example.org'),
            _key_line(kind='ecdsa-sha2-nistp256', comment='deploy@example.org'),
        ])
        result = ap.audit_authorized_keys(text)
        self.assertEqual(result['unique_keys'], 3)
        self.assertEqual(result['duplicate_count'], 0)
        self.assertEqual([item['type'] for item in result['keys']],
                         ['ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256'])
        self.assertEqual(result['keys'][0]['comment'], 'ops@example.org')
        for item in result['keys']:
            self.assertTrue(item['fingerprint'].startswith('SHA256:'))
            self.assertEqual(len(item['key_sha256']), 64)
            self.assertEqual(len(item['line_sha256']), 64)
        self.assertEqual(result['findings'], [])

    def test_duplicate_detection_ignores_comment_but_not_key_type(self):
        text = '\n'.join([
            _key_line(comment='one@example.org'),
            _key_line(comment='two@example.org'),
            _key_line(comment='three@example.org'),
            _key_line(kind='ssh-rsa', comment='same-blob-different-type@example.org'),
        ])
        result = ap.audit_authorized_keys(text)
        self.assertEqual(result['unique_keys'], 2)
        self.assertEqual(result['duplicate_count'], 2)
        finding = next(item for item in result['findings'] if item['check'] == 'duplicates')
        self.assertEqual(finding['severity'], 'low')
        self.assertIn('2', finding['evidence'])

    def test_placeholder_comment_is_case_insensitive_and_customizable(self):
        upper = ap.audit_authorized_keys(_key_line(comment='YOUR_EMAIL@EXAMPLE.COM'))
        self.assertIn('placeholder-comment', {item['check'] for item in upper['findings']})
        custom = ap.audit_authorized_keys(_key_line(comment='ops@example.org'),
                                          placeholder_comments={'OPS@EXAMPLE.ORG'})
        checks = {item['check'] for item in custom['findings']}
        self.assertIn('placeholder-comment', checks)
        self.assertNotIn('missing-comment', checks)

    def test_missing_comment_is_reported_as_info(self):
        result = ap.audit_authorized_keys(_key_line(comment=None))
        checks = {item['check']: item for item in result['findings']}
        self.assertIn('missing-comment', checks)
        self.assertEqual(checks['missing-comment']['severity'], 'info')

    def test_malformed_lines_are_counted_not_fatal(self):
        text = 'this is not a public key\nssh-ed25519\n' + _key_line()
        result = ap.audit_authorized_keys(text)
        self.assertEqual(result['unique_keys'], 1)
        parse = [item for item in result['findings'] if item['check'] == 'parse']
        self.assertEqual(len(parse), 1)
        self.assertEqual(parse[0]['severity'], 'low')
        self.assertIn('2', parse[0]['evidence'])

    def test_crlf_and_leading_whitespace_are_tolerated(self):
        text = '  ' + _key_line(comment='crlf@example.org') + '\r\n\r\n'
        result = ap.audit_authorized_keys(text)
        self.assertEqual(result['unique_keys'], 1)
        self.assertEqual(result['keys'][0]['comment'], 'crlf@example.org')

    def test_banned_blob_hash_and_line_hash_and_raw_marker(self):
        line = _key_line(comment='candidate@example.org')
        blob_digest = hashlib.sha256(base64.b64decode(KEY_BLOB)).hexdigest()
        line_digest = hashlib.sha256(line.encode('utf-8')).hexdigest()
        by_blob = ap.audit_authorized_keys(line, banned_sha256=blob_digest)
        self.assertIn(blob_digest, by_blob['banned_hits'])
        by_line = ap.audit_authorized_keys(line, banned_sha256=[line_digest])
        self.assertIn(line_digest, by_line['banned_hits'])
        marker = 'feedface' * 8
        by_marker = ap.audit_authorized_keys(_key_line(comment=marker), banned_sha256=marker)
        self.assertIn(marker, by_marker['banned_hits'])
        for result in (by_blob, by_line, by_marker):
            critical = [item for item in result['findings'] if item['check'] == 'banned-key']
            self.assertEqual(len(critical), 1)
            self.assertEqual(critical[0]['severity'], 'critical')

    def test_banned_mapping_merges_builtin_and_preserves_label(self):
        line = _key_line(comment='ioc-marker-123')
        with mock.patch.dict(ap.KNOWN_BAD_SSH_KEY_SHA256, {'ioc-marker-123': 'known-bad'}, clear=False):
            result = ap.audit_authorized_keys(line)
        hit = result['banned_hits']['ioc-marker-123']
        self.assertTrue(any('known-bad' in value for value in hit))
        result = ap.audit_authorized_keys(line, banned_sha256={'IOC-MARKER-123': 'case-uuid'})
        self.assertIn('case-uuid', result['findings'][-1]['evidence'])

    def test_unrelated_key_does_not_hit_banned_ioc(self):
        result = ap.audit_authorized_keys(_key_line(comment='clean@example.org'),
                                          banned_sha256=['a' * 64])
        self.assertEqual(result['banned_hits'], {})
        self.assertFalse(any(item['check'] == 'banned-key' for item in result['findings']))

    def test_parsed_key_output_does_not_contain_raw_blob(self):
        result = ap.audit_authorized_keys(_key_line())
        dumped = json.dumps(result, ensure_ascii=False)
        self.assertNotIn(KEY_BLOB, dumped)


class TestListenersDeep(unittest.TestCase):
    def test_parse_mixed_realistic_ss_output(self):
        text = '\n'.join([
            'State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process',
            'LISTEN 0      4096   0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=1234,fd=3))',
            'LISTEN 0      128    [::]:22            [::]:*            users:(("sshd",pid=1234,fd=4))',
            'LISTEN 0      70     127.0.0.1:3306     0.0.0.0:*         users:(("mariadbd",pid=2345,fd=21))',
            'LISTEN 0      128    [::1]:2222         [::]:*            users:(("sshd",pid=3456,fd=5))',
            'ESTAB  0      0       10.0.0.1:22       10.0.0.2:50000     users:(("sshd",pid=999,fd=9))',
            'LISTEN 0      128    0.0.0.0:http      0.0.0.0:*         users:(("nginx",pid=1,fd=1))',
        ])
        result = ap.audit_listeners(text)
        self.assertEqual(len(result['listeners']), 4)
        self.assertEqual([item['port'] for item in result['listeners']], [22, 22, 3306, 2222])
        self.assertEqual(result['listeners'][0]['process'], 'sshd')
        self.assertEqual(result['listeners'][2]['process'], 'mariadbd')
        self.assertTrue(any(item['check'] == 'sshd-22' and item['severity'] == 'info'
                            for item in result['findings']))
        self.assertTrue(any(item['check'] == 'mysql-exposed' and item['severity'] == 'info'
                            for item in result['findings']))

    def test_listener_without_process_column_is_currently_skipped(self):
        # 非 root 运行 ss -lntp 时可能没有 Process 列。当前解析器要求行尾带进程列，
        # 这里锁定现状：不能误报，但该行也不会进入 listeners。后续若支持无进程列，
        # 需要同步更新此回归测试。
        self.assertEqual(ap.audit_listeners('LISTEN 0 128 0.0.0.0:12345 0.0.0.0:*')['listeners'], [])

    def test_local_and_ipv6_loopback_are_not_public(self):
        for address in ('127.0.0.1:3306', '[::1]:3306', 'localhost:3306'):
            line = 'LISTEN 0 128 %s 0.0.0.0:* users:(("mysqld",pid=1,fd=1))' % address
            findings = ap.audit_listeners(line)['findings']
            self.assertEqual(findings[0]['severity'], 'info', address)

    def test_public_real_database_is_high(self):
        line = 'LISTEN 0 128 0.0.0.0:3306 0.0.0.0:* users:(("mariadbd",pid=1,fd=1))'
        findings = ap.audit_listeners(line)['findings']
        self.assertEqual((findings[0]['check'], findings[0]['severity']), ('mysql-exposed', 'high'))

    def test_unknown_process_on_3306_is_not_flagged(self):
        line = 'LISTEN 0 128 0.0.0.0:3306 0.0.0.0:* users:(("node",pid=1,fd=1))'
        self.assertEqual(ap.audit_listeners(line)['findings'], [])

    def test_honeypot_processes_on_3306_and_2222_are_info(self):
        text = '\n'.join([
            'LISTEN 0 128 0.0.0.0:3306 0.0.0.0:* users:(("twistd",pid=2,fd=1))',
            'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("python3",pid=2,fd=2))',
            'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=3,fd=3))',
        ])
        checks = {(item['check'], item['severity']) for item in ap.audit_listeners(text)['findings']}
        self.assertEqual(checks, {('honeypot-3306', 'info'), ('honeypot-2222', 'info'),
                                  ('sshd-2222', 'medium')})

    def test_honeypot_web_ports(self):
        for port in (8021, 8081, 8090):
            line = 'LISTEN 0 128 0.0.0.0:%d 0.0.0.0:* users:(("twistd",pid=2,fd=1))' % port
            findings = ap.audit_listeners(line)['findings']
            self.assertEqual([(item['check'], item['severity']) for item in findings],
                             [('honeypot-port-%d' % port, 'info')])

    def test_non_sshd_listener_on_22_and_local_sshd_are_not_flagged(self):
        text = '\n'.join([
            'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("nginx",pid=1,fd=1))',
            'LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=2,fd=1))',
        ])
        self.assertEqual(ap.audit_listeners(text)['findings'], [])

    def test_header_and_unparseable_lines_are_skipped(self):
        text = ('State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
                'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=1))\n'
                'not a listener line\n')
        self.assertEqual(len(ap.audit_listeners(text)['listeners']), 1)


class TestPostureAggregateDeep(unittest.TestCase):
    def test_no_inputs_returns_empty_summary(self):
        result = ap.run_posture_audit()
        self.assertEqual(result['schema'], ap.SCHEMA)
        self.assertEqual(result['sections'], {})
        self.assertEqual(result['findings'], [])
        self.assertEqual(result['summary']['total'], 0)
        self.assertEqual(result['summary']['highest'], 'info')
        self.assertEqual(result['summary']['by_severity'],
                         {'info': 0, 'low': 0, 'medium': 0, 'high': 0, 'critical': 0})

    def test_sections_only_include_supplied_inputs(self):
        result = ap.run_posture_audit(listeners_text=SS_HONEYPOT)
        self.assertEqual(set(result['sections']), {'listeners'})
        self.assertTrue(all(item['section'] == 'listeners' for item in result['findings']))
        self.assertFalse(ap.has_blocking_findings(result))

    def test_summary_counts_and_highest_severity(self):
        result = ap.run_posture_audit(
            sshd_text=WEAK_SSHD,
            authorized_keys_text='\n'.join([KEY_LINE, KEY_LINE]),
            listeners_text=SS_REAL_MYSQL,
        )
        self.assertEqual(result['summary']['total'], len(result['findings']))
        self.assertEqual(sum(result['summary']['by_severity'].values()), len(result['findings']))
        self.assertEqual(result['summary']['highest'], 'critical' if any(
            item['severity'] == 'critical' for item in result['findings']) else 'high')
        self.assertTrue(ap.has_blocking_findings(result))
        json.dumps(result, ensure_ascii=False)

    def test_has_blocking_findings_only_for_high_or_critical(self):
        self.assertFalse(ap.has_blocking_findings({'findings': []}))
        self.assertFalse(ap.has_blocking_findings({'findings': [{'severity': 'medium'}]}))
        self.assertFalse(ap.has_blocking_findings({'findings': [{'severity': 'low'}]}))
        self.assertTrue(ap.has_blocking_findings({'findings': [{'severity': 'high'}]}))
        self.assertTrue(ap.has_blocking_findings({'findings': [{'severity': 'CRITICAL'}]}))

    def test_critical_finding_from_banned_key_wins_highest(self):
        digest = hashlib.sha256(base64.b64decode(KEY_BLOB)).hexdigest()
        result = ap.run_posture_audit(
            sshd_text=REALISTIC_SSHD_T,
            authorized_keys_text=_key_line(),
            banned_sha256=[digest],
        )
        self.assertEqual(result['summary']['highest'], 'critical')
        self.assertEqual(result['summary']['by_severity']['critical'], 1)
        self.assertTrue(ap.has_blocking_findings(result))


class TestPostureCliDeep(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aegis-posture-deep-')
        self.sshd = os.path.join(self.tmp, 'sshd.txt')
        self.keys = os.path.join(self.tmp, 'authorized_keys')
        self.listeners = os.path.join(self.tmp, 'ss.txt')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def _write(self, path, text):
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(text)

    def test_listeners_only_info_returns_zero_and_json(self):
        self._write(self.listeners, SS_HONEYPOT)
        code, out, _ = self.run_cli(['posture-audit', '--listeners', self.listeners, '--json'])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data['summary']['highest'], 'info')
        self.assertEqual(set(data['sections']), {'listeners'})

    def test_empty_sshd_file_is_medium_not_blocking(self):
        self._write(self.sshd, '')
        code, out, _ = self.run_cli(['posture-audit', '--sshd-text', self.sshd])
        self.assertEqual(code, 0)
        self.assertIn('资产加固审计', out)
        self.assertIn('medium', out.lower())

    def test_cli_banned_sha256_arg_can_repeat_and_make_exit_two(self):
        self._write(self.keys, _key_line())
        digest = hashlib.sha256(base64.b64decode(KEY_BLOB)).hexdigest()
        code, out, _ = self.run_cli([
            'posture-audit', '--authorized-keys', self.keys,
            '--banned-sha256', digest, '--json'])
        self.assertEqual(code, 2)
        data = json.loads(out)
        self.assertEqual(data['summary']['highest'], 'critical')

    def test_missing_keys_file_returns_one(self):
        code, _, err = self.run_cli(['posture-audit', '--authorized-keys',
                                     os.path.join(self.tmp, 'missing-keys')])
        self.assertEqual(code, 1)
        self.assertIn('无法读取', err)

    def test_missing_listeners_file_returns_one(self):
        code, _, err = self.run_cli(['posture-audit', '--listeners',
                                     os.path.join(self.tmp, 'missing-ss')])
        self.assertEqual(code, 1)
        self.assertIn('无法读取', err)


if __name__ == '__main__':
    unittest.main(verbosity=2)
