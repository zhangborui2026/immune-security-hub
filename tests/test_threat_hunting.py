# -*- coding: utf-8 -*-
"""蜜罐攻击溯源/聚类模块测试（合成事件，不依赖真实攻击数据）。"""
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

from core import cli
from core import threat_hunting as th


def event(ip, username='', password='', logtype=4002, port=2222,
          client='SSH-2.0-Go', ts='2026-12-13 10:00:00'):
    return {
        'src_host': ip,
        'dst_port': port,
        'logtype': logtype,
        'local_time_adjusted': ts,
        'logdata': {
            'USERNAME': username,
            'PASSWORD': password,
            'REMOTEVERSION': client,
        },
    }


def ref_profile():
    return th.profile_sources([
        event('198.51.100.10', 'root', '123456'),
        event('198.51.100.10', 'admin', 'password'),
        event('198.51.100.10', logtype=4000),
    ])['198.51.100.10']


class TestThreatProfiles(unittest.TestCase):
    def test_profile_counts_and_hashes(self):
        events = [
            event('198.51.100.20', 'root', '123456', logtype=4000),
            event('198.51.100.20', 'root', '123456'),
            event('198.51.100.20', 'admin', 'password'),
            event('198.51.100.21', 'root', '123456', ts='2026-12-14 10:00:00'),
        ]
        profiles = th.profile_sources(events, date='2026-12-13')
        self.assertEqual(list(profiles), ['198.51.100.20'])
        profile = profiles['198.51.100.20']
        self.assertEqual(profile.events, 3)
        self.assertEqual(profile.sessions, 1)
        self.assertEqual(profile.login_attempts, 2)
        self.assertEqual(profile.primary_client, 'SSH-2.0-Go')
        self.assertEqual(profile.port_signature, ('2222',))
        self.assertEqual(len(profile.usernames), 2)
        self.assertEqual(len(profile.passwords), 2)
        self.assertEqual(len(profile.username_sha256), 64)
        self.assertEqual(len(profile.password_sha256), 64)
        self.assertNotIn('123456', json.dumps(profile.to_dict()))

    def test_date_filter_excludes_other_day(self):
        events = [event('198.51.100.20', 'root', '123456', ts='2026-12-14 10:00:00')]
        self.assertEqual(th.profile_sources(events, date='2026-12-13'), {})

    def test_load_events_skips_malformed_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'events.jsonl')
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write(json.dumps(event('198.51.100.20', 'root', '123456')) + '\n')
                handle.write('not-json\n')
                handle.write('\n')
            loaded = th.load_honeypot_events(path)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]['src_host'], '198.51.100.20')

    def test_reference_from_profile_roundtrip(self):
        profile = ref_profile()
        reference = th.reference_from_profile(
            profile, 'demo-ref', '示例同源字典', abuse_to='abuse@example.test')
        self.assertEqual(reference.id, 'demo-ref')
        self.assertEqual(reference.remote_version, 'SSH-2.0-Go')
        self.assertEqual(reference.ports, ('2222',))
        self.assertEqual(reference.usernames, {'root', 'admin'})
        self.assertEqual(th.ReferenceDictionary.from_dict(reference.to_dict()).usernames, {'root', 'admin'})


class TestThreatClusters(unittest.TestCase):
    def _build(self):
        reference = th.reference_from_profile(
            ref_profile(), 'demo-ref', '示例同源字典',
            abuse_to='abuse@example.test', abuse_cc=('cc@example.test',),
            case_reference='ticket-123')
        matching = [
            event('198.51.100.30', 'root', '123456', logtype=4000),
            event('198.51.100.30', 'root', '123456'),
            event('198.51.100.30', 'admin', 'password'),
        ]
        other = [
            event('198.51.100.31', 'admin', '111111'),
            event('198.51.100.31', 'guest', '222222'),
        ]
        profiles = th.profile_sources(matching + other)
        result = th.cluster_sources(
            profiles, [reference], date='2026-12-13',
            min_events=1, min_login=1,
            reference_user_containment=1.0, reference_pwd_containment=1.0,
            reference_min_overlap=2,
        )
        return result

    def test_reference_cluster_and_action_fields(self):
        result = self._build()
        self.assertEqual(result['schema'], th.SCHEMA)
        self.assertEqual(len(result['clusters']), 1)
        cluster = result['clusters'][0]
        self.assertEqual(cluster['cluster_id'], 'demo-ref')
        self.assertEqual(cluster['kind'], 'reference-match')
        self.assertEqual([member['ip'] for member in cluster['members']], ['198.51.100.30'])
        self.assertEqual(cluster['block_suggestions']['addresses'], ['198.51.100.30'])
        self.assertEqual(cluster['block_suggestions']['cidrs'], ['198.51.100.30/32'])
        self.assertIn('/32', cluster['block_suggestions']['policy'])
        draft = cluster['abuse_draft']
        self.assertEqual(draft['to'], 'abuse@example.test')
        self.assertEqual(draft['cc'], ['cc@example.test'])
        self.assertFalse(draft['auto_send'])
        self.assertIn('ticket-123', draft['body'])
        # 不匹配的源不应并入参照簇
        self.assertNotIn('198.51.100.31', json.dumps(cluster, ensure_ascii=False))

    def test_similarity_cluster_when_no_reference(self):
        profiles = th.profile_sources([
            event('198.51.100.40', 'root', '123456'),
            event('198.51.100.40', 'admin', 'password'),
            event('198.51.100.41', 'root', '123456'),
            event('198.51.100.41', 'admin', 'password'),
        ])
        result = th.cluster_sources(profiles, [], min_events=1, min_login=1)
        self.assertEqual(len(result['clusters']), 1)
        self.assertEqual(result['clusters'][0]['kind'], 'same-day-similarity')
        self.assertEqual(result['clusters'][0]['member_count'], 2)

    def test_outputs_written(self):
        result = self._build()
        with tempfile.TemporaryDirectory() as tmp:
            paths = th.write_outputs(result, tmp, stem='2026-12-13')
            self.assertEqual(len(paths), 4)
            for path in paths:
                self.assertTrue(os.path.isfile(path))
            with open(paths[0], encoding='utf-8') as handle:
                self.assertEqual(json.load(handle)['clusters'][0]['cluster_id'], 'demo-ref')
            with open(paths[2], encoding='utf-8') as handle:
                actions = json.load(handle)
                self.assertEqual(actions['clusters'][0]['block_suggestions']['cidrs'], ['198.51.100.30/32'])
            with open(paths[3], encoding='utf-8') as handle:
                self.assertIn('不自动下发防火墙', handle.read())


class TestThreatCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aegis-threat-')
        self.events = os.path.join(self.tmp, 'events.jsonl')
        self.refs = os.path.join(self.tmp, 'refs.json')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_reference_cluster_returns_two(self):
        reference = th.reference_from_profile(
            ref_profile(), 'demo-ref', '示例同源字典', abuse_to='abuse@example.test')
        with open(self.refs, 'w', encoding='utf-8') as handle:
            json.dump(reference.to_dict(), handle, ensure_ascii=False)
        with open(self.events, 'w', encoding='utf-8') as handle:
            for item in [
                event('198.51.100.30', 'root', '123456'),
                event('198.51.100.30', 'admin', 'password'),
                event('198.51.100.31', 'guest', '222222'),
            ]:
                handle.write(json.dumps(item, ensure_ascii=False) + '\n')
        code, out, _ = self.run_cli([
            'threat-cluster', '--events', self.events, '--refs', self.refs,
            '--min-events', '1', '--min-login', '1', '--ref-min-overlap', '2',
            '--ref-user-containment', '1.0', '--ref-pwd-containment', '1.0', '--json',
        ])
        self.assertEqual(code, 2)
        data = json.loads(out)
        self.assertEqual(data['clusters'][0]['cluster_id'], 'demo-ref')

    def test_cli_no_clusters_returns_zero(self):
        with open(self.events, 'w', encoding='utf-8') as handle:
            handle.write(json.dumps(event('198.51.100.50', 'root', '123456')) + '\n')
        code, out, _ = self.run_cli([
            'threat-cluster', '--events', self.events,
            '--min-events', '1', '--min-login', '1',
        ])
        self.assertEqual(code, 0)
        self.assertIn('同源簇 0 个', out)

    def test_cli_missing_events_returns_one(self):
        code, _, err = self.run_cli([
            'threat-cluster', '--events', os.path.join(self.tmp, 'missing.jsonl')])
        self.assertEqual(code, 1)
        self.assertIn('无法读取蜜罐事件文件', err)


def _candidate(ip, users, pwds, *, client='SSH-2.0-Go', port=2222):
    """生成达到默认候选门槛（>=10 事件 / >=5 登录）的合成事件（字典不足时重复使用）。"""
    total = max(10, len(users))
    events = []
    for i in range(total):
        user = users[i % len(users)] if users else 'u'
        pwd = pwds[i % len(pwds)] if pwds else 'p'
        events.append(event(ip, user, pwd, port=port, client=client))
    return events


class TestThreatEventParsingDeep(unittest.TestCase):
    def test_iter_skips_non_dict_json_and_blank_lines(self):
        lines = [
            '\n',
            '   \n',
            '"just a string"\n',
            '[1, 2, 3]\n',
            '123\n',
            'not json at all\n',
            json.dumps({'src_host': '198.51.100.1', 'logtype': 4002}) + '\n',
        ]
        parsed = list(th.iter_honeypot_events(lines))
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]['logtype'], 4002)

    def test_load_reads_utf8_bom_and_ignores_bad_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'opencanary.log')
            payload = (json.dumps(event('198.51.100.2', 'root', 'pw'), ensure_ascii=False) + '\n'
                       + '{broken\n'
                       + json.dumps(event('198.51.100.2', 'admin', 'pw2')) + '\n')
            with open(path, 'w', encoding='utf-8-sig') as handle:
                handle.write(payload)
            loaded = th.load_honeypot_events(path)
            self.assertEqual([item['logdata']['USERNAME'] for item in loaded], ['root', 'admin'])

    def test_event_time_falls_back_in_priority_order(self):
        self.assertEqual(th._event_time({'local_time_adjusted': 'A', 'local_time': 'B', 'utc_time': 'C'}), 'A')
        self.assertEqual(th._event_time({'local_time_adjusted': '', 'local_time': 'B', 'utc_time': 'C'}), 'B')
        self.assertEqual(th._event_time({'utc_time': 'C'}), 'C')
        self.assertEqual(th._event_time({}), '')

    def test_profile_sources_skips_invalid_rows_and_missing_src(self):
        events = [
            'not-a-dict',
            {'logtype': 4002},
            {'src_host': '', 'logtype': 4002},
            {'src_host': '198.51.100.3', 'logtype': 4002, 'logdata': 'not-a-dict'},
        ]
        profiles = th.profile_sources(events)
        self.assertEqual(list(profiles), ['198.51.100.3'])
        self.assertEqual(profiles['198.51.100.3'].events, 1)

    def test_case_insensitive_credential_fields_and_client(self):
        events = [{
            'src_host': '198.51.100.4', 'dst_port': 2222, 'logtype': 4002,
            'local_time': '2026-12-13 10:00:00',
            'logdata': {'user': 'alice', 'PASS': 'S3cret!', 'remoteVersion': 'SSH-2.0-Go'},
        }, {
            'src_host': '198.51.100.4', 'dst_port': 2222, 'logtype': 4002,
            'utc_time': '2026-12-13 10:01:00',
            'logdata': {'USER_NAME': 'bob', 'password': 'other', 'REMOTEVERSION': 'SSH-2.0-Go'},
        }]
        profile = th.profile_sources(events)['198.51.100.4']
        self.assertEqual(profile.usernames, {'alice', 'bob'})
        self.assertEqual(profile.passwords, {'S3cret!', 'other'})
        self.assertEqual(profile.sessions, 0)
        self.assertEqual(profile.login_attempts, 2)
        self.assertEqual(profile.days, {'2026-12-13': 2})

    def test_profile_first_last_peak_and_port_signature(self):
        events = [
            event('198.51.100.5', 'u', 'p', port=22, ts='2026-12-13 10:05:00'),
            event('198.51.100.5', 'u', 'p', port=2222, ts='2026-12-13 09:59:00'),
            event('198.51.100.5', 'u', 'p', port=22, ts='2026-12-13 10:05:00'),
        ]
        profile = th.profile_sources(events)['198.51.100.5']
        self.assertEqual(profile.first, '2026-12-13 09:59:00')
        self.assertEqual(profile.last, '2026-12-13 10:05:00')
        self.assertEqual(profile.port_signature, ('22', '2222'))
        self.assertEqual(profile.peak_minute, ('2026-12-13 10:05', 2))
        self.assertEqual(profile.to_dict()['peak_minute'], {'minute': '2026-12-13 10:05', 'events': 2})

    def test_primary_client_is_most_common_then_dash(self):
        events = [event('198.51.100.6', 'u', 'p', client='A'),
                  event('198.51.100.6', 'u', 'p', client='B'),
                  event('198.51.100.6', 'u', 'p', client='B')]
        profile = th.profile_sources(events)['198.51.100.6']
        self.assertEqual(profile.primary_client, 'B')
        empty = th.SourceProfile(ip='198.51.100.7')
        self.assertEqual(empty.primary_client, '-')

    def test_set_hashes_are_order_independent_and_hide_plaintext(self):
        events = [event('198.51.100.8', 'bob', 'two'),
                  event('198.51.100.8', 'alice', 'one')]
        profile = th.profile_sources(events)['198.51.100.8']
        self.assertEqual(profile.username_sha256, th._sha256_text('alice\nbob'))
        self.assertEqual(profile.password_sha256, th._sha256_text('one\ntwo'))
        dumped = json.dumps(profile.to_dict(), ensure_ascii=False)
        for secret in ('alice', 'bob', 'one', 'two'):
            self.assertNotIn(secret, dumped)

    def test_date_filter_uses_local_time_and_is_inclusive_of_day_prefix(self):
        events = [event('198.51.100.9', 'u', 'p', ts='2026-12-13 23:59:59'),
                  event('198.51.100.9', 'u', 'p', ts='2026-12-14 00:00:00')]
        same_day = th.profile_sources(events, date='2026-12-13')
        self.assertEqual(same_day['198.51.100.9'].events, 1)
        next_day = th.profile_sources(events, date='2026-12-14')
        self.assertEqual(next_day['198.51.100.9'].events, 1)
        self.assertEqual(th.profile_sources(events, date='2026-12-15'), {})

    def test_jaccard_and_containment_edge_cases(self):
        self.assertEqual(th._jaccard(set(), {'a'}), 0.0)
        self.assertEqual(th._jaccard({'a'}, set()), 0.0)
        self.assertEqual(th._jaccard({'a', 'b'}, {'a', 'b'}), 1.0)
        self.assertAlmostEqual(th._jaccard({'a', 'b'}, {'b', 'c'}), 1 / 3)
        self.assertEqual(th._containment(set(), {'a'}), (0.0, 0))
        self.assertEqual(th._containment({'a', 'x'}, {'a', 'b'}), (0.5, 1))


class TestThreatThresholdsDeep(unittest.TestCase):
    def test_candidate_thresholds_are_inclusive(self):
        exact = _candidate('198.51.100.10', ['u%d' % i for i in range(10)], ['p'] * 10)
        below_events = [event('198.51.100.11', 'u%d' % i, 'p') for i in range(4)]
        below_events += [event('198.51.100.11', logtype=4000) for _ in range(5)]
        below_login = [event('198.51.100.12', 'u%d' % i, 'p') for i in range(4)]
        below_login += [event('198.51.100.12', logtype=4000) for _ in range(6)]

        result = th.cluster_sources(
            th.profile_sources(exact + below_events + below_login), [],
            min_events=10, min_login=5)
        self.assertEqual(result['candidate_count'], 1)
        self.assertEqual(result['profile_count'], 3)

    def test_same_day_jaccard_boundary_exactly_point_six_clusters(self):
        left = _candidate('198.51.100.20', ['a', 'b', 'c', 'd', 'e'], ['p1', 'p2', 'p3', 'p4', 'p5'])
        right = _candidate('198.51.100.21', ['a', 'b', 'c'], ['p1', 'p2', 'p3'])
        result = th.cluster_sources(th.profile_sources(left + right), [],
                                    min_events=10, min_login=5,
                                    user_jaccard=0.6, pwd_jaccard=0.6)
        self.assertEqual(len(result['clusters']), 1)
        self.assertEqual(result['clusters'][0]['member_count'], 2)

    def test_same_day_below_jaccard_threshold_does_not_cluster(self):
        left = _candidate('198.51.100.22', ['a', 'b', 'c', 'd', 'e'], ['p1', 'p2', 'p3', 'p4', 'p5'])
        right = _candidate('198.51.100.23', ['a', 'b'], ['p1', 'p2'])
        result = th.cluster_sources(th.profile_sources(left + right), [],
                                    min_events=10, min_login=5)
        self.assertEqual(result['clusters'], [])
        self.assertEqual(result['unclustered_top'][0]['events'], 10)

    def test_different_client_or_port_blocks_similarity_cluster(self):
        users = ['a', 'b', 'c', 'd', 'e']
        base = _candidate('198.51.100.30', users, ['p1', 'p2', 'p3', 'p4', 'p5'])
        other_client = _candidate('198.51.100.31', users, ['p1', 'p2', 'p3', 'p4', 'p5'],
                                  client='SSH-2.0-OpenSSH_8.9')
        other_port = _candidate('198.51.100.32', users, ['p1', 'p2', 'p3', 'p4', 'p5'], port=22)
        result = th.cluster_sources(th.profile_sources(base + other_client + other_port), [])
        self.assertEqual(result['clusters'], [])

    def test_transitive_similarity_merges_three_sources(self):
        profiles = th.profile_sources(
            _candidate('198.51.100.40', ['a', 'b', 'c', 'd', 'e'], ['p1', 'p2', 'p3', 'p4', 'p5'])
            + _candidate('198.51.100.41', ['a', 'b', 'c', 'd', 'f'], ['p1', 'p2', 'p3', 'p4', 'p6'])
            + _candidate('198.51.100.42', ['a', 'b', 'c', 'f', 'g'], ['p1', 'p2', 'p3', 'p6', 'p7'])
        )
        result = th.cluster_sources(profiles, [])
        self.assertEqual(len(result['clusters']), 1)
        cluster = result['clusters'][0]
        self.assertEqual(cluster['kind'], 'same-day-similarity')
        self.assertEqual(cluster['member_count'], 3)
        self.assertEqual({item['ip'] for item in cluster['members']},
                         {'198.51.100.40', '198.51.100.41', '198.51.100.42'})
        self.assertEqual(cluster['block_suggestions']['priority'], 'medium')

    def test_single_source_is_not_a_similarity_cluster(self):
        profile = th.profile_sources(_candidate('198.51.100.50', ['a', 'b', 'c'], ['p1', 'p2', 'p3']))
        result = th.cluster_sources(profile, [], min_events=1, min_login=1)
        self.assertEqual(result['clusters'], [])
        self.assertEqual(result['unclustered_top'][0]['ip'], '198.51.100.50')

    def test_reference_requires_minimum_overlap(self):
        users = ['u%03d' % i for i in range(60)]
        pwds = ['p%03d' % i for i in range(60)]
        reference = th.ReferenceDictionary(id='ref', usernames=set(users), passwords=set(pwds),
                                           remote_version='SSH-2.0-Go', ports=('2222',))
        small = _candidate('198.51.100.60', users[:49], pwds[:49])
        result = th.cluster_sources(th.profile_sources(small), [reference],
                                    min_events=10, min_login=5)
        self.assertEqual(result['clusters'], [])

    def test_reference_containment_boundary_and_password_failure(self):
        users = ['u%03d' % i for i in range(100)]
        pwds = ['p%03d' % i for i in range(100)]
        reference = th.ReferenceDictionary(id='ref', usernames=set(users), passwords=set(pwds),
                                           remote_version='SSH-2.0-Go', ports=('2222',))
        boundary = _candidate('198.51.100.61', users[:90] + ['extra%d' % i for i in range(10)],
                              pwds[:90] + ['extra%d' % i for i in range(10)])
        result = th.cluster_sources(th.profile_sources(boundary), [reference],
                                    min_events=10, min_login=5,
                                    reference_user_containment=0.9,
                                    reference_pwd_containment=0.9,
                                    reference_min_overlap=50)
        self.assertEqual(len(result['clusters']), 1)
        self.assertEqual(result['clusters'][0]['kind'], 'reference-match')

        bad_pwd = _candidate('198.51.100.62', users[:90] + ['extra%d' % i for i in range(10)],
                             ['bad%d' % i for i in range(100)])
        result = th.cluster_sources(th.profile_sources(bad_pwd), [reference],
                                    min_events=10, min_login=5,
                                    reference_user_containment=0.9,
                                    reference_pwd_containment=0.9,
                                    reference_min_overlap=50)
        self.assertEqual(result['clusters'], [])

    def test_reference_fingerprint_must_match_client_and_ports(self):
        users = ['u%03d' % i for i in range(60)]
        pwds = ['p%03d' % i for i in range(60)]
        reference = th.ReferenceDictionary(id='ref', usernames=set(users), passwords=set(pwds),
                                           remote_version='SSH-2.0-Go', ports=('2222',))
        wrong_client = _candidate('198.51.100.63', users, pwds, client='SSH-2.0-OpenSSH_8.9')
        wrong_port = _candidate('198.51.100.64', users, pwds, port=22)
        result = th.cluster_sources(th.profile_sources(wrong_client + wrong_port), [reference],
                                    min_events=10, min_login=5)
        self.assertEqual(result['clusters'], [])

    def test_similar_unmatched_source_joins_reference_cluster(self):
        users = ['u%03d' % i for i in range(60)]
        pwds = ['p%03d' % i for i in range(60)]
        reference = th.ReferenceDictionary(id='ref', usernames=set(users), passwords=set(pwds),
                                           remote_version='SSH-2.0-Go', ports=('2222',))
        matched = _candidate('198.51.100.70', users, pwds)
        similar = _candidate('198.51.100.71', users[:48], pwds[:48])
        result = th.cluster_sources(th.profile_sources(matched + similar), [reference],
                                    min_events=10, min_login=5,
                                    reference_min_overlap=50)
        self.assertEqual(len(result['clusters']), 1)
        cluster = result['clusters'][0]
        self.assertEqual(cluster['kind'], 'reference-match')
        self.assertEqual({item['ip'] for item in cluster['members']},
                         {'198.51.100.70', '198.51.100.71'})
        self.assertEqual(next(item['ip'] for item in cluster['members']), '198.51.100.70')

    def test_component_matching_two_references_is_split_by_reference(self):
        a_users = ['a%03d' % i for i in range(60)]
        a_pwds = ['ap%03d' % i for i in range(60)]
        b_users = a_users[:50] + ['b%03d' % i for i in range(10)]
        b_pwds = a_pwds[:50] + ['bp%03d' % i for i in range(10)]
        ref1 = th.ReferenceDictionary(id='ref-1', usernames=set(a_users), passwords=set(a_pwds),
                                      remote_version='SSH-2.0-Go', ports=('2222',))
        ref2 = th.ReferenceDictionary(id='ref-2', usernames=set(b_users), passwords=set(b_pwds),
                                      remote_version='SSH-2.0-Go', ports=('2222',))
        events = _candidate('198.51.100.80', a_users, a_pwds) + _candidate('198.51.100.81', b_users, b_pwds)
        result = th.cluster_sources(th.profile_sources(events), [ref1, ref2],
                                    min_events=10, min_login=5)
        by_id = {cluster['cluster_id']: cluster for cluster in result['clusters']}
        self.assertEqual(set(by_id), {'ref-1', 'ref-2'})
        self.assertEqual([item['ip'] for item in by_id['ref-1']['members']], ['198.51.100.80'])
        self.assertEqual([item['ip'] for item in by_id['ref-2']['members']], ['198.51.100.81'])

    def test_unclustered_top_orders_by_events(self):
        profiles = _candidate('198.51.100.90', ['x', 'y', 'z'], ['1', '2', '3'])
        heavy = _candidate('198.51.100.91', ['x', 'y', 'z'], ['1', '2', '3'],
                           client='SSH-2.0-OpenSSH_8.9')
        heavy += [event('198.51.100.91', logtype=4000, client='SSH-2.0-OpenSSH_8.9') for _ in range(20)]
        result = th.cluster_sources(th.profile_sources(profiles + heavy), [], min_events=10, min_login=5)
        self.assertEqual(result['unclustered_top'][0]['ip'], '198.51.100.91')
        self.assertLessEqual(len(result['unclustered_top']), 30)


class TestThreatReportContentDeep(unittest.TestCase):
    def test_markdown_sections_and_never_plaintext_secrets(self):
        reference = th.ReferenceDictionary(
            id='ref-secret', label='参照簇', remote_version='SSH-2.0-Go', ports=('2222',),
            usernames={'root', 'admin'}, passwords={'Sup3rSecret!', 'hunter2'},
            abuse_to='abuse@example.test', case_reference='CASE-9')
        events = _candidate('198.51.100.100', ['root', 'admin'], ['Sup3rSecret!', 'hunter2'], port=2222)
        result = th.cluster_sources(th.profile_sources(events), [reference], min_events=10, min_login=5,
                                    reference_min_overlap=1)
        cluster_md = th.render_cluster_markdown(result)
        actions_md = th.render_actions_markdown(result)
        self.assertIn('同源簇分析', cluster_md)
        self.assertIn('198.51.100.100', cluster_md)
        self.assertIn('CASE-9', actions_md)
        self.assertFalse(result['clusters'][0]['abuse_draft']['auto_send'])
        for secret in ('Sup3rSecret!', 'hunter2'):
            self.assertNotIn(secret, json.dumps(result, ensure_ascii=False))
            self.assertNotIn(secret, cluster_md)
            self.assertNotIn(secret, actions_md)

    def test_empty_cluster_markdown_and_actions(self):
        result = th.cluster_sources({}, [])
        self.assertIn('未发现达到阈值的同源簇', th.render_cluster_markdown(result))
        self.assertIn('同源簇处置建议', th.render_actions_markdown(result))

    def test_write_outputs_default_stem_and_overwrite(self):
        result = th.cluster_sources({}, [])
        with tempfile.TemporaryDirectory() as tmp:
            paths = th.write_outputs(result, tmp, stem='')
            self.assertEqual([os.path.basename(p) for p in paths],
                             ['threat-hunt.clusters.json', 'threat-hunt.clusters.md',
                              'threat-hunt.cluster_actions.json', 'threat-hunt.cluster_actions.md'])
            before = open(paths[1], encoding='utf-8').read()
            th.write_outputs(result, tmp, stem='')
            self.assertEqual(open(paths[1], encoding='utf-8').read(), before)
            actions = json.loads(open(paths[2], encoding='utf-8').read())
            self.assertEqual(actions['schema'], 'aegis-threat-actions/v1')
            self.assertFalse(actions['clusters'])

    def test_abuse_draft_missing_contact_and_followup_subject(self):
        reference = th.ReferenceDictionary(id='r', label='L', remote_version='SSH-2.0-Go',
                                           ports=('2222',), usernames={'u'}, passwords={'p'},
                                           case_reference='T-1')
        events = _candidate('198.51.100.101', ['u'], ['p'])
        result = th.cluster_sources(th.profile_sources(events), [reference], min_events=10, min_login=5,
                                    reference_min_overlap=1)
        draft = result['clusters'][0]['abuse_draft']
        self.assertEqual(draft['to'], '')
        self.assertEqual(draft['cc'], [])
        self.assertTrue(draft['subject'].startswith('SUPPLEMENT to existing abuse case'))
        self.assertIn('T-1', draft['body'])
        self.assertEqual(result['clusters'][0]['block_suggestions']['priority'], 'high')


class TestThreatCliDeep(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aegis-threat-deep-')
        self.events = os.path.join(self.tmp, 'events.jsonl')
        self.refs = os.path.join(self.tmp, 'refs.json')
        self.out = os.path.join(self.tmp, 'out')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def _write(self, path, items, raw=False):
        with open(path, 'w', encoding='utf-8') as handle:
            if raw:
                handle.write(items)
            else:
                for item in items:
                    handle.write(json.dumps(item, ensure_ascii=False) + '\n')

    def test_cli_writes_outputs_and_summary(self):
        ref = th.ReferenceDictionary(id='r', label='L', remote_version='SSH-2.0-Go',
                                     ports=('2222',), usernames={'u'}, passwords={'p'})
        with open(self.refs, 'w', encoding='utf-8') as handle:
            json.dump(ref.to_dict(), handle, ensure_ascii=False)
        self._write(self.events, _candidate('198.51.100.110', ['u'], ['p']))
        code, out, _ = self.run_cli([
            'threat-cluster', '--events', self.events, '--refs', self.refs,
            '--out', self.out, '--date', '2026-12-13', '--min-events', '10', '--min-login', '5',
            '--ref-min-overlap', '1'])
        self.assertEqual(code, 2)
        self.assertIn('同源簇 1 个', out)
        self.assertIn('已写出', out)
        self.assertEqual(sorted(os.listdir(self.out)),
                         ['2026-12-13.cluster_actions.json', '2026-12-13.cluster_actions.md',
                          '2026-12-13.clusters.json', '2026-12-13.clusters.md'])

    def test_cli_bad_refs_returns_one(self):
        self._write(self.events, _candidate('198.51.100.111', ['u'], ['p']))
        self._write(self.refs, '{not json', raw=True)
        code, _, err = self.run_cli(['threat-cluster', '--events', self.events, '--refs', self.refs])
        self.assertEqual(code, 1)
        self.assertIn('无法读取参照字典', err)

    def test_cli_empty_events_file_returns_one(self):
        self._write(self.events, '', raw=True)
        code, _, err = self.run_cli(['threat-cluster', '--events', self.events])
        self.assertEqual(code, 1)
        self.assertIn('未读到蜜罐事件', err)

    def test_cli_missing_refs_file_returns_one(self):
        self._write(self.events, _candidate('198.51.100.112', ['u'], ['p']))
        code, _, err = self.run_cli(['threat-cluster', '--events', self.events,
                                     '--refs', os.path.join(self.tmp, 'missing.json')])
        self.assertEqual(code, 1)
        self.assertIn('无法读取参照字典', err)


if __name__ == '__main__':
    unittest.main(verbosity=2)
