"""core/civ.py 与 adapters/windows/civ.py 的单元测试。

覆盖重点（都是「出错了会真伤人」的地方）：
  · 毒株归因：同一条 R8 不能把「关防护/停服务/关墙」混为一谈；
  · 分期：指数与关键资产数两条判据的边界；
  · 先抚后剿：rounds=0 时**恒不产出**剿动作（不是靠调用方自觉）；
  · 以剿为柱：证据不足 / 白名单不健康 / 禁区 / 系统目录 / 可疑路径 一律退回抚；
  · 未探测 ≠ 健康，但也 ≠ 缺口（避免假绿与假红两种错误）。
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core import civ, models  # noqa: E402
from adapters.windows import civ as wciv  # noqa: E402

TZ = timezone(timedelta(hours=8))
NOW = datetime(2026, 11, 14, 20, 0, 0, tzinfo=TZ)


def ts(minutes_ago=0):
    return (NOW - timedelta(minutes=minutes_ago)).isoformat(timespec='seconds')


def alert(rule='R8', image=r'C:\Users\u\AppData\Local\Temp\svc.exe', cmdline='',
          level='high', minutes_ago=5):
    return models.Alert(rule=rule, rule_name='测试规则', level=level, ts=ts(minutes_ago),
                        image=image, cmdline=cmdline)


def healthy_tolerance():
    """结构齐全、状态 ok 的白名单（用于验证「不被 fail-closed 拦住」的路径）。"""
    return models.Tolerance({'version': 1, 'categories': {'dev': {'processNames': ['code.exe']}}},
                            source='test', status='ok')


def posture(**broken):
    """构造姿态：键为资产 id，值 True/False/None。未给出的资产按健康处理。"""
    out = []
    for spec in civ.IMMUNE_ASSETS:
        if spec.id in broken:
            out.append(spec.with_state(broken[spec.id], '测试'))
        else:
            out.append(spec.with_state(True, '测试'))
    return out


class TestCatalog(unittest.TestCase):
    def test_assets_are_unique_and_weighted(self):
        ids = [a.id for a in civ.IMMUNE_ASSETS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(a.weight >= 1 for a in civ.IMMUNE_ASSETS))
        self.assertTrue(any(a.critical for a in civ.IMMUNE_ASSETS))

    def test_every_asset_has_a_known_strain(self):
        for a in civ.IMMUNE_ASSETS:
            self.assertIn(a.strain, civ.STRAIN_BY_ID, a.id)

    def test_every_strain_rule_exists(self):
        # 毒株只能引用本项目已有的规则号，避免「文档里的规则」和现实脱节
        known = {'R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8', 'R9', 'R10',
                 'R11', 'R12', 'R13', 'R14', 'R15', 'R16', 'R17', 'R18', 'R19'}
        for s in civ.STRAINS:
            self.assertTrue(set(s.rules) <= known, s.id)


class TestStrainAttribution(unittest.TestCase):
    """R8 同时覆盖三种手法，必须靠命令行特征区分；文本缺失才退回规则号。"""

    def test_disable_realtime_is_c1(self):
        self.assertEqual(civ.strain_ids_for_alert(
            alert(cmdline='Set-MpPreference -DisableRealtimeMonitoring $true')), ['C1'])

    def test_firewall_off_is_c4(self):
        self.assertEqual(civ.strain_ids_for_alert(
            alert(cmdline='netsh advfirewall set allprofiles state off')), ['C4'])

    def test_stop_service_is_c2(self):
        self.assertEqual(civ.strain_ids_for_alert(alert(cmdline='net stop WinDefend')), ['C2'])
        self.assertEqual(civ.strain_ids_for_alert(alert(cmdline='sc stop Sysmon64')), ['C2'])

    def test_no_text_falls_back_to_all_strains(self):
        self.assertEqual(sorted(civ.strain_ids_for_alert(alert(cmdline=''))),
                         ['C1', 'C2', 'C4'])

    def test_injection_rule_without_cmdline_still_matches(self):
        self.assertEqual(civ.strain_ids_for_alert(alert(rule='R17', cmdline='')), ['C2'])

    def test_unrelated_rule_yields_nothing(self):
        self.assertEqual(civ.strain_ids_for_alert(alert(rule='R99')), [])

    def test_log_clear_is_c3_recovery_is_c5(self):
        self.assertEqual(civ.strain_ids_for_alert(alert(rule='R9', cmdline='')), ['C3'])
        self.assertEqual(civ.strain_ids_for_alert(alert(rule='R10', cmdline='')), ['C5'])


class TestDiagnosis(unittest.TestCase):
    def test_clean_host_is_negative(self):
        d = civ.diagnose(posture(), [], now=NOW)
        self.assertEqual(d.stage, civ.STAGE_NEGATIVE)
        self.assertEqual(d.index, 100)
        self.assertFalse(d.infected)

    def test_gap_without_evidence_is_latent(self):
        d = civ.diagnose(posture(**{'av-signature': False}), [], now=NOW)
        self.assertEqual(d.stage, civ.STAGE_LATENT)
        self.assertIn('av-signature', d.broken)
        self.assertIn('C1', d.silent_strains)

    def test_small_gap_with_evidence_is_acute(self):
        d = civ.diagnose(posture(**{'av-signature': False}), [alert()], now=NOW)
        self.assertEqual(d.stage, civ.STAGE_ACUTE)
        self.assertEqual(d.viral_load, 1)

    def test_multi_layer_gap_is_immunodeficiency(self):
        d = civ.diagnose(posture(**{'av-realtime': False, 'sensor': False}), [], now=NOW)
        self.assertLess(d.index, civ.INDEX_IMMUNODEFICIENCY)
        self.assertEqual(d.stage, civ.STAGE_IMMUNODEFICIENCY)
        self.assertEqual(d.critical_broken, 2)

    def test_three_critical_assets_is_aids_even_if_index_high(self):
        # 关键资产 3 项：av-realtime(3) + sensor(3) + log(2) = 8/19 → 指数 58；
        # 判据是「关键资产 ≥3」而不是只看指数
        d = civ.diagnose(posture(**{'av-realtime': False, 'sensor': False, 'log': False}), [], now=NOW)
        self.assertGreaterEqual(d.critical_broken, civ.CRITICAL_BROKEN_AIDS)
        self.assertEqual(d.stage, civ.STAGE_AIDS)

    def test_low_index_is_aids(self):
        # 全量失效 → 指数 0，必定崩溃期
        d = civ.diagnose(posture(**{a.id: False for a in civ.IMMUNE_ASSETS}), [], now=NOW)
        self.assertEqual(d.index, 0)
        self.assertEqual(d.stage, civ.STAGE_AIDS)

    def test_index_below_threshold_alone_triggers_aids(self):
        # 关键资产只失效 2 项（未达「≥3 项」判据），但缺口权重 12/19 → 指数 37 < 40，同样判崩溃期
        d = civ.diagnose(posture(**{'av-realtime': False, 'sensor': False,
                                    'av-signature': False, 'audit': False,
                                    'recovery': False}), [], now=NOW)
        self.assertEqual(d.critical_broken, 2)
        self.assertLess(d.index, civ.INDEX_AIDS)
        self.assertEqual(d.stage, civ.STAGE_AIDS)

    def test_unknown_assets_are_not_gaps_but_are_reported(self):
        p = [a.with_state(None, '未探测') for a in civ.IMMUNE_ASSETS]
        d = civ.diagnose(p, [], now=NOW)
        self.assertEqual(d.index, 100)          # 未探测不扣分（否则离线=假红）
        self.assertEqual(d.broken, [])
        self.assertEqual(len(d.unknown), len(civ.IMMUNE_ASSETS))
        self.assertTrue(any('未探测' in n for n in d.notes))

    def test_old_alert_outside_window_ignored(self):
        old = alert(minutes_ago=civ.DEFAULT_WINDOW_HOURS * 60 + 30)
        d = civ.diagnose(posture(), [old], now=NOW)
        self.assertEqual(d.viral_load, 0)
        self.assertEqual(d.stage, civ.STAGE_NEGATIVE)

    def test_unparsable_timestamp_counts_as_in_window(self):
        a = alert()
        a.ts = 'not-a-timestamp'
        d = civ.diagnose(posture(), [a], now=NOW)
        self.assertEqual(d.viral_load, 1)

    def test_opportunistic_is_recorded(self):
        d = civ.diagnose(posture(**{'av-realtime': False}),
                         [alert(rule='R3', image=r'C:\t\dl.exe')], now=NOW)
        self.assertEqual(len(d.opportunistic), 1)
        self.assertEqual(d.opportunistic[0]['rule'], 'R3')

    def test_to_dict_is_json_serialisable(self):
        d = civ.diagnose(posture(**{'sensor': False}), [alert()], now=NOW)
        blob = json.dumps(d.to_dict(), ensure_ascii=False)
        self.assertIn(civ.SCHEMA_DIAGNOSIS, blob)


class TestEradicationGates(unittest.TestCase):
    """以剿为柱：四道门槛逐一验证。"""

    IMG = r'C:\Users\u\AppData\Local\Temp\svc.exe'

    def test_requires_pacify_round(self):
        ok, why = civ.eradication_verdict(self.IMG, 5, rounds=0,
                                          tolerance=healthy_tolerance())
        self.assertFalse(ok)
        self.assertIn('先抚后剿', why)

    def test_requires_two_pieces_of_evidence(self):
        ok, why = civ.eradication_verdict(self.IMG, 1, rounds=1,
                                          tolerance=healthy_tolerance())
        self.assertFalse(ok)
        self.assertIn('证据不足', why)

    def test_missing_tolerance_is_fail_closed(self):
        ok, why = civ.eradication_verdict(self.IMG, 5, rounds=1, tolerance=None)
        self.assertFalse(ok)
        self.assertIn('fail-closed', why)

    def test_degraded_tolerance_is_fail_closed(self):
        bad = models.Tolerance({}, source='computer/immune-tolerance.json', status='error')
        ok, why = civ.eradication_verdict(self.IMG, 5, rounds=1, tolerance=bad)
        self.assertFalse(ok)
        self.assertIn('白名单不可信', why)

    def test_forbidden_process_rejected(self):
        ok, why = civ.eradication_verdict(r'C:\Windows\System32\lsass.exe', 5,
                                          rounds=1, tolerance=healthy_tolerance())
        self.assertFalse(ok)
        self.assertIn('禁区', why)

    def test_system_directory_rejected(self):
        ok, why = civ.eradication_verdict(r'C:\Windows\Temp\x.exe', 5,
                                          rounds=1, tolerance=healthy_tolerance())
        self.assertFalse(ok)
        self.assertIn('系统目录', why)

    def test_unsafe_path_rejected(self):
        ok, why = civ.eradication_verdict(r'C:\Temp\a".exe', 5,
                                          rounds=1, tolerance=healthy_tolerance())
        self.assertFalse(ok)
        self.assertIn('命令注入', why)

    def test_all_gates_pass(self):
        ok, why = civ.eradication_verdict(self.IMG, 2, rounds=1,
                                          tolerance=healthy_tolerance())
        self.assertTrue(ok, why)


class TestPlan(unittest.TestCase):
    IMG = r'C:\Users\u\AppData\Local\Temp\svc.exe'

    def _diag(self, broken=None, alerts=None):
        return civ.diagnose(posture(**(broken or {'av-realtime': False})),
                            alerts if alerts is not None else [alert(), alert(rule='R9')],
                            now=NOW)

    def test_first_round_never_eradicates(self):
        p = civ.plan(self._diag(), tolerance=healthy_tolerance(), rounds=0)
        self.assertEqual(p.eradicate, [])
        self.assertTrue(p.pacify)
        self.assertTrue(any('先抚后剿' in n for n in p.notes))
        self.assertTrue(p.blocked)

    def test_second_round_eradicates_when_evidence_repeats(self):
        p = civ.plan(self._diag(), tolerance=healthy_tolerance(), rounds=1)
        keys = [a.key for a in p.eradicate]
        self.assertIn('strike:' + self.IMG, keys)
        self.assertIn('pursue:' + self.IMG, keys)
        self.assertTrue(p.has_eradication)

    def test_critical_assets_repaired_first(self):
        p = civ.plan(self._diag({'av-realtime': False, 'av-signature': False}),
                     tolerance=healthy_tolerance(), rounds=0)
        repair = [a for a in p.pacify if a.key.startswith('repair:')]
        self.assertEqual(repair[0].key, 'repair:av-realtime')   # 权重 3 且关键
        self.assertEqual(repair[0].ladder, civ.LADDER_RETREAT)

    def test_low_severity_gap_uses_harass(self):
        p = civ.plan(self._diag({'av-signature': False}), tolerance=healthy_tolerance(), rounds=0)
        repair = [a for a in p.pacify if a.key == 'repair:av-signature'][0]
        self.assertEqual(repair.ladder, civ.LADDER_HARASS)

    def test_opportunistic_target_is_frozen_not_killed(self):
        d = self._diag(alerts=[alert(rule='R3', image=r'C:\t\dl.exe')])
        p = civ.plan(d, tolerance=healthy_tolerance(), rounds=1)
        freeze = [a for a in p.pacify if a.key.startswith('freeze:')]
        self.assertEqual(len(freeze), 1)
        self.assertFalse(freeze[0].destructive)

    def test_dedup_same_image_in_freeze(self):
        d = self._diag(alerts=[alert(rule='R3', image=r'C:\t\dl.exe'),
                               alert(rule='R2', image=r'C:\t\dl.exe')])
        p = civ.plan(d, tolerance=healthy_tolerance(), rounds=1)
        self.assertEqual(len([a for a in p.pacify if a.key.startswith('freeze:')]), 1)

    def test_unsafe_image_is_blocked_not_frozen(self):
        d = self._diag(alerts=[alert(rule='R3', image='C:\\t\\a".exe')])
        p = civ.plan(d, tolerance=healthy_tolerance(), rounds=1)
        self.assertEqual([a for a in p.pacify if a.key.startswith('freeze:')], [])
        self.assertTrue(any('可疑字符' in b['reason'] for b in p.blocked))

    def test_degraded_tolerance_blocks_all_eradication(self):
        bad = models.Tolerance({}, source='x', status='missing')
        p = civ.plan(self._diag(), tolerance=bad, rounds=3)
        self.assertEqual(p.eradicate, [])
        self.assertTrue(all('fail-closed' in b['reason'] for b in p.blocked))

    def test_render_has_three_sections(self):
        # 两个镜像：一个 2 条证据（可剿）、一个 1 条（不剿），三段齐全
        d = self._diag(alerts=[alert(), alert(rule='R9'),
                               alert(rule='R2', image=r'C:\t\only-once.exe')])
        p = civ.plan(d, tolerance=healthy_tolerance(), rounds=1)
        text = p.render()
        self.assertIn('【抚', text)
        self.assertIn('【剿', text)
        self.assertIn('【不剿', text)

    def test_to_dict_serialisable(self):
        p = civ.plan(self._diag(), tolerance=healthy_tolerance(), rounds=1)
        blob = json.dumps(p.to_dict(), ensure_ascii=False)
        self.assertIn(civ.SCHEMA_PLAN, blob)


class TestMemory(unittest.TestCase):
    def test_record_shape(self):
        d = civ.diagnose(posture(**{'sensor': False}), [alert(), alert(rule='R9')], now=NOW)
        p = civ.plan(d, tolerance=healthy_tolerance(), rounds=1)
        rec = civ.memory_record(d, p, host='PC-01', operator='test')
        self.assertEqual(rec['schema'], civ.SCHEMA_MEMORY)
        self.assertEqual(rec['host'], 'PC-01')
        self.assertIn('strike:' + TestPlan.IMG, [e['key'] for e in rec['eradicated']])
        # 只记标识，不把样本内容写进记忆
        self.assertNotIn('bytes', json.dumps(rec))


class TestWindowsAdapter(unittest.TestCase):
    def test_every_action_key_maps_to_commands(self):
        keys = ['repair:av-realtime', 'repair:av-signature', 'repair:sensor', 'repair:firewall',
                'repair:audit', 'repair:log', 'repair:recovery', 'repair:integrity',
                'contain:C1', 'contain:C2', 'contain:C3', 'contain:C4', 'contain:C5', 'contain:C6',
                'freeze:C:\\t\\x.exe', 'strike:C:\\t\\x.exe', 'pursue:C:\\t\\x.exe']
        for k in keys:
            cmds = wciv.to_commands(civ.Action(kind='pacify', ladder='x', key=k, reason=''))
            self.assertTrue(cmds, k)
            self.assertFalse(any(c.startswith('#') for c in cmds), k)

    def test_unknown_key_is_reported_not_silently_dropped(self):
        cmds = wciv.to_commands(civ.Action(kind='pacify', ladder='x', key='nope:x', reason=''))
        self.assertTrue(cmds[0].startswith('#'))

    def test_strike_contains_hash_and_quarantine(self):
        cmds = ' '.join(wciv.to_commands(
            civ.Action(kind='eradicate', ladder='strike', key=r'strike:C:\t\x.exe',
                       reason='', destructive=True)))
        self.assertIn('Get-FileHash', cmds)
        self.assertIn('Move-Item', cmds)
        self.assertIn('taskkill', cmds)

    def test_collect_posture_from_offline_snapshot(self):
        tmp = tempfile.mkdtemp(prefix='aegis-civ-')
        try:
            path = os.path.join(tmp, 'posture.json')
            with open(path, 'w', encoding='utf-8') as f:
                json.dump({'assets': {'av-realtime': {'healthy': False, 'evidence': 'off'},
                                      'sensor': {'healthy': True}}}, f)
            assets = wciv.collect_posture(json_path=path)
            got = {a.id: a.healthy for a in assets}
            self.assertFalse(got['av-realtime'])
            self.assertTrue(got['sensor'])
            self.assertIsNone(got['firewall'])      # 快照里没有 → 未探测，不当成健康
            self.assertEqual(len(assets), len(civ.IMMUNE_ASSETS))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_probe_failure_is_unknown_not_healthy(self):
        class Boom:
            def __call__(self, args, timeout=0):
                raise OSError('no such command')

        assets = wciv.collect_posture(runner=Boom())
        self.assertTrue(all(a.healthy is None for a in assets))
        self.assertTrue(all('探测失败' in a.evidence for a in assets))

    def test_render_plan_mentions_reason(self):
        a = civ.Action(kind='pacify', ladder=civ.LADDER_RETREAT, key='repair:sensor',
                       reason='Sysmon 停了')
        text = wciv.render_plan([a])
        self.assertIn('Sysmon 停了', text)
        self.assertIn('repair:sensor', text)



class TestPersistenceExtraction(unittest.TestCase):
    """受控根除：只从告警里提取**白名单内**的持久化目标。"""

    def test_registry_run_key_accepted(self):
        a = models.Alert(rule='R16', rule_name='x', image=r'C:\Users\u\evil.exe',
                         target=r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Evil')
        got = civ.extract_persistence_targets([a])
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]['kind'], 'registry')
        self.assertEqual(got[0]['path'], a.target)
        self.assertEqual(got[0]['hits'], 1)

    def test_registry_runonce_and_hklm_accepted(self):
        a = models.Alert(rule='R16', rule_name='x',
                         target=r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\Boot')
        got = civ.extract_persistence_targets([a])
        self.assertEqual(got[0]['kind'], 'registry')

    def test_registry_outside_whitelist_rejected_with_reason(self):
        rejected = []
        a = models.Alert(rule='R16', rule_name='x',
                         target=r'HKLM\SOFTWARE\Contoso\Settings\Theme')
        got = civ.extract_persistence_targets([a], rejected=rejected)
        self.assertEqual(got, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn('持久化位置', rejected[0]['reason'])

    def test_registry_services_key_rejected(self):
        rejected = []
        a = models.Alert(rule='R16', rule_name='x',
                         target=r'HKLM\SYSTEM\CurrentControlSet\Services\evil')
        got = civ.extract_persistence_targets([a], rejected=rejected)
        self.assertEqual(got, [])
        self.assertTrue(rejected)

    def test_registry_unsafe_chars_rejected(self):
        a = models.Alert(rule='R16', rule_name='x',
                         target=r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Evil" & calc')
        self.assertEqual(civ.extract_persistence_targets([a]), [])

    def test_task_tn_accepted(self):
        a = models.Alert(rule='R4', rule_name='x',
                         cmdline=r'schtasks /create /tn AegisCIVTest\Bad /tr c:\x.exe')
        got = civ.extract_persistence_targets([a])
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]['kind'], 'task')
        self.assertEqual(got[0]['name'], r'AegisCIVTest\Bad')

    def test_task_register_taskname_accepted(self):
        a = models.Alert(rule='R4', rule_name='x',
                         cmdline=r'Register-ScheduledTask -TaskName "EvilTask" -Action $a')
        got = civ.extract_persistence_targets([a])
        self.assertEqual(got[0]['name'], 'EvilTask')

    def test_task_system_folder_rejected(self):
        rejected = []
        a = models.Alert(rule='R4', rule_name='x',
                         cmdline=r'schtasks /create /tn \Microsoft\Windows\Bad /tr c:\x.exe')
        got = civ.extract_persistence_targets([a], rejected=rejected)
        self.assertEqual(got, [])
        self.assertTrue(rejected)

    def test_task_wildcard_or_quote_rejected(self):
        for name in ('Bad*Task', 'Bad"Task'):
            a = models.Alert(rule='R4', rule_name='x',
                             cmdline='schtasks /create /tn "%s" /tr c:\\x.exe' % name)
            self.assertEqual(civ.extract_persistence_targets([a]), [])

    def test_service_sc_delete_and_stop_service_accepted(self):
        for cmd, expected in ((r'sc delete EvilSvc', 'EvilSvc'),
                              (r'Stop-Service -Name EvilSvc', 'EvilSvc'),
                              (r'net stop EvilSvc', 'EvilSvc')):
            got = civ.extract_persistence_targets([
                models.Alert(rule='R8', rule_name='x', cmdline=cmd)])
            self.assertEqual(len(got), 1, cmd)
            self.assertEqual(got[0]['kind'], 'service', cmd)
            self.assertEqual(got[0]['name'], expected, cmd)

    def test_system_service_rejected(self):
        rejected = []
        for cmd in (r'sc delete WinDefend', r'sc stop Sysmon64'):
            got = civ.extract_persistence_targets([
                models.Alert(rule='R8', rule_name='x', cmdline=cmd)], rejected=rejected)
            self.assertEqual(got, [], cmd)
        self.assertEqual(len(rejected), 2)

    def test_unrelated_rules_and_malformed_alerts_ignored(self):
        got = civ.extract_persistence_targets([
            models.Alert(rule='R2', rule_name='x', cmdline='powershell -enc AAAA'),
            {'rule': 'R4'},                    # 缺字段的 dict 也不崩
            'not-an-alert',
        ])
        self.assertEqual(got, [])

    def test_same_target_grouped_with_evidence(self):
        a1 = models.Alert(rule='R16', rule_name='x', image=r'C:\a.exe',
                          target=r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Evil')
        a2 = models.Alert(rule='R16', rule_name='x', image=r'C:\b.exe',
                          target=a1.target)
        got = civ.extract_persistence_targets([a1, a2])
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]['hits'], 2)
        self.assertEqual(len(got[0]['evidence']), 2)
        self.assertEqual(got[0]['evidence'][0]['rule'], 'R16')

    def test_registry_cmdline_fallback(self):
        a = models.Alert(rule='R16', rule_name='x',
                         cmdline=r'reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run\x" /v y /d z')
        got = civ.extract_persistence_targets([a])
        self.assertEqual(len(got), 1)
        self.assertTrue(got[0]['path'].startswith('HKCU'))

    def test_return_structure_has_required_keys(self):
        a = models.Alert(rule='R4', rule_name='x',
                         cmdline=r'schtasks /create /tn AegisCIVTest\Bad /tr c:\x.exe')
        item = civ.extract_persistence_targets([a])[0]
        for key in ('kind', 'name', 'path', 'evidence', 'hits'):
            self.assertIn(key, item)


if __name__ == '__main__':
    unittest.main(verbosity=2)
