# -*- coding: utf-8 -*-
"""adapters/windows 契约测试（内置样例，**不依赖本机真实 Sysmon 日志**）。

覆盖：
  · EventID→event_type 映射（1/3/8/10/11/13/22 与 other）；
  · Sysmon 字段→Event 字段映射（image/parent/cmdline/pid/target/timestamp）；
  · JSONL / XML / 嵌套 JSON 三种输入形态；
  · 畸形行跳过、缺字段与坏 pid 容错；
  · WindowsAdapter：available/collect/verify/act（act 必须干跑且不执行）。
运行：python -m unittest discover -s tests -p "test_*.py"
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from adapters.windows import WindowsAdapter, sysmon
from core import models, rules

OFFICE_WINWORD = r'C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE'
POWERSHELL = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
ENCODED_CMD = 'powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQ=='


def _flat(event_id, **fields):
    """构造一条“摊平格式”的 Sysmon JSON 事件。"""
    event = {
        'EventID': event_id,
        'UtcTime': '2026-11-07 10:00:00.123',
        'Computer': 'HOST1',
        'EventRecordID': '100',
    }
    event.update(fields)
    return event


def _process_create(**overrides):
    fields = {
        'Image': POWERSHELL,
        'ParentImage': OFFICE_WINWORD,
        'CommandLine': ENCODED_CMD,
        'ProcessId': '4321',
        'ParentProcessId': '1111',
        'ParentCommandLine': 'WINWORD.EXE /n',
    }
    fields.update(overrides)
    return _flat(1, **fields)


def _xml_event(event_id, record_id='900', host='HOST-REG',
               system_time='2026-11-07T02:00:00.1234567Z', **fields):
    """构造一条 Sysmon 事件 XML（注册表事件 12/13/14 用，字段来自 EventData）。"""
    data = ''.join(
        '    <Data Name="%s">%s</Data>\n' % (name, value)
        for name, value in fields.items())
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        '  <System>\n'
        '    <Provider Name="Microsoft-Windows-Sysmon"/>\n'
        '    <EventID>%s</EventID>\n'
        '    <TimeCreated SystemTime="%s"/>\n'
        '    <EventRecordID>%s</EventRecordID>\n'
        '    <Computer>%s</Computer>\n'
        '  </System>\n'
        '  <EventData>\n%s  </EventData>\n'
        '</Event>' % (event_id, system_time, record_id, host, data))


XML_ONE = '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>
    <EventID>11</EventID>
    <Version>2</Version>
    <Level>4</Level>
    <Task>11</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8000000000000000</Keywords>
    <TimeCreated SystemTime="2026-11-07T02:00:00.1234567Z"/>
    <EventRecordID>777</EventRecordID>
    <Correlation/>
    <Execution ProcessID="1234" ThreadID="5678"/>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Computer>HOST-XML</Computer>
    <Security UserID="S-1-5-18"/>
  </System>
  <EventData>
    <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
    <Data Name="CommandLine">cmd.exe /c whoami</Data>
    <Data Name="ProcessId">4321</Data>
    <Data Name="ParentProcessId">1000</Data>
    <Data Name="ParentImage">C:\\Windows\\explorer.exe</Data>
    <Data Name="TargetFilename">C:\\Users\\u\\Downloads\\evil.exe</Data>
    <Data Name="UtcTime">2026-11-07 02:00:00.123</Data>
  </EventData>
</Event>'''


class _RecordingRunner:
    """假 runner：记录命令，返回预设结果（不触发真实子进程）。"""

    def __init__(self, stdout='', returncode=0, stderr=''):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr
        self.calls = []

    def __call__(self, command, timeout):
        self.calls.append(list(command))
        return SimpleNamespace(returncode=self.returncode, stdout=self.stdout, stderr=self.stderr)


class _ExplodingRunner:
    """被调用即失败：用于证明 act() 干跑阶段绝不会执行命令。"""

    def __init__(self):
        self.calls = 0

    def __call__(self, command, timeout):
        self.calls += 1
        raise AssertionError('干跑不应执行任何命令: %r' % (command,))


# ---------------------------------------------------------------- EventID 映射
class TestSysmonEventMapping(unittest.TestCase):
    def test_event_id_map_covers_required_ids(self):
        self.assertEqual(sysmon.EVENT_ID_MAP[1], models.EVENT_PROCESS_CREATE)
        self.assertEqual(sysmon.EVENT_ID_MAP[3], models.EVENT_NETWORK_CONNECT)
        self.assertEqual(sysmon.EVENT_ID_MAP[11], models.EVENT_FILE_CREATE)
        self.assertEqual(sysmon.EVENT_ID_MAP[13], models.EVENT_REGISTRY_WRITE)
        self.assertEqual(sysmon.EVENT_ID_MAP[22], models.EVENT_NETWORK_CONNECT)
        self.assertEqual(sysmon.EVENT_ID_MAP[10], models.EVENT_PROCESS_ACCESS)
        self.assertEqual(sysmon.EVENT_ID_MAP[8], models.EVENT_REMOTE_THREAD)

    def test_unknown_event_id_falls_back_to_other(self):
        event = sysmon.event_from_dict(_flat(99, Image=POWERSHELL))
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, models.EVENT_OTHER)

    def test_process_create_full_mapping(self):
        event = sysmon.event_from_dict(_process_create())
        self.assertEqual(event.event_type, models.EVENT_PROCESS_CREATE)
        self.assertEqual(event.os, 'windows')
        self.assertEqual(event.host, 'HOST1')
        self.assertEqual(event.raw_source, 'sysmon')
        self.assertEqual(event.raw_id, '100')
        self.assertEqual(event.process.path, POWERSHELL)
        self.assertEqual(event.process.name, 'powershell.exe')
        self.assertEqual(event.process.pid, 4321)
        self.assertEqual(event.process.ppid, 1111)
        self.assertIn('-enc', event.process.command_line)
        self.assertEqual(event.parent.path, OFFICE_WINWORD)
        self.assertEqual(event.parent.name, 'WINWORD.EXE')
        self.assertEqual(event.parent.command_line, 'WINWORD.EXE /n')
        self.assertEqual(event.target, {})
        self.assertEqual(event.ts, '2026-11-07T10:00:00.123000+00:00')

    def test_network_connect_mapping(self):
        event = sysmon.event_from_dict(_flat(
            3, Image=r'C:\Users\u\nc.exe',
            DestinationIp='1.2.3.4', DestinationPort='4444', Protocol='tcp'))
        self.assertEqual(event.event_type, models.EVENT_NETWORK_CONNECT)
        self.assertEqual(event.process.name, 'nc.exe')
        self.assertEqual(event.target, {'host': '1.2.3.4', 'protocol': 'tcp', 'port': 4444})
        self.assertIsInstance(event.target['port'], int)

    def test_dns_maps_to_network_connect_with_query(self):
        event = sysmon.event_from_dict(_flat(
            22, Image=r'C:\Windows\System32\svchost.exe', QueryName='evil.example.com'))
        self.assertEqual(event.event_type, models.EVENT_NETWORK_CONNECT)
        self.assertEqual(event.target, {'query': 'evil.example.com'})
        self.assertNotIn('port', event.target)

    def test_file_create_mapping(self):
        event = sysmon.event_from_dict(_flat(
            11, Image=r'C:\Windows\System32\cmd.exe',
            TargetFilename=r'C:\Users\u\Startup\a.exe'))
        self.assertEqual(event.event_type, models.EVENT_FILE_CREATE)
        self.assertEqual(event.target['path'], r'C:\Users\u\Startup\a.exe')
        self.assertEqual(event.process.name, 'cmd.exe')

    def test_registry_write_mapping(self):
        target = r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater'
        event = sysmon.event_from_dict(_flat(
            13, Image=r'C:\Windows\reg.exe', TargetObject=target, Details='evil.exe'))
        self.assertEqual(event.event_type, models.EVENT_REGISTRY_WRITE)
        self.assertEqual(event.target['path'], target)
        self.assertEqual(event.target['details'], 'evil.exe')

    def test_process_access_uses_source_image(self):
        event = sysmon.event_from_dict(_flat(
            10, SourceImage=r'C:\tools\mimikatz.exe',
            TargetImage=r'C:\Windows\System32\lsass.exe',
            GrantedAccess='0x1010', CallTrace=r'C:\a.dll+0x1'))
        self.assertEqual(event.event_type, models.EVENT_PROCESS_ACCESS)
        self.assertEqual(event.process.name, 'mimikatz.exe')
        self.assertEqual(event.target['image'], r'C:\Windows\System32\lsass.exe')
        self.assertEqual(event.target['granted_access'], '0x1010')
        self.assertEqual(event.target['call_trace'], r'C:\a.dll+0x1')

    def test_remote_thread_uses_source_image(self):
        event = sysmon.event_from_dict(_flat(
            8, SourceImage=r'C:\tools\inject.exe',
            TargetImage=r'C:\Windows\System32\notepad.exe',
            StartAddress='0x7FFE0010', StartModule=r'C:\tools\inject.exe'))
        self.assertEqual(event.event_type, models.EVENT_REMOTE_THREAD)
        self.assertEqual(event.process.name, 'inject.exe')
        self.assertEqual(event.target['image'], r'C:\Windows\System32\notepad.exe')
        self.assertEqual(event.target['start_address'], '0x7FFE0010')
        self.assertEqual(event.target['start_module'], r'C:\tools\inject.exe')


# ---------------------------------------------------------------- 解析容错
class TestSysmonParsing(unittest.TestCase):
    def test_malformed_json_line_returns_none(self):
        self.assertIsNone(sysmon.event_from_json_line('{not json'))
        self.assertIsNone(sysmon.event_from_json_line(''))

    def test_non_object_json_line_returns_none(self):
        self.assertIsNone(sysmon.event_from_json_line('[1, 2, 3]'))
        self.assertIsNone(sysmon.event_from_json_line('42'))
        self.assertIsNone(sysmon.event_from_json_line('"text"'))

    def test_missing_event_id_returns_none(self):
        self.assertIsNone(sysmon.event_from_dict({'Image': 'C:\\x.exe'}))
        self.assertIsNone(sysmon.event_from_dict({}))
        self.assertIsNone(sysmon.event_from_dict(None))

    def test_non_numeric_event_id_returns_none(self):
        self.assertIsNone(sysmon.event_from_dict({'EventID': 'abc', 'Image': 'C:\\x.exe'}))

    def test_missing_fields_tolerated(self):
        event = sysmon.event_from_dict({'EventID': 1})
        self.assertIsNotNone(event)
        self.assertEqual(event.process.path, '')
        self.assertEqual(event.process.name, '')
        self.assertIsNone(event.process.pid)
        self.assertEqual(event.target, {})
        self.assertTrue(event.ts)

    def test_invalid_pid_and_ppid_tolerated(self):
        event = sysmon.event_from_dict(_flat(
            1, Image='C:\\x.exe', ProcessId='N/A', ParentProcessId=''))
        self.assertIsNone(event.process.pid)
        self.assertIsNone(event.process.ppid)

    def test_basename_handles_both_separators(self):
        event = sysmon.event_from_dict(_flat(1, Image='D:/tools/a.exe'))
        self.assertEqual(event.process.name, 'a.exe')
        event2 = sysmon.event_from_dict(_flat(1, Image=r'C:\tools\b.exe'))
        self.assertEqual(event2.process.name, 'b.exe')

    def test_utc_time_normalized_to_iso(self):
        self.assertEqual(sysmon._normalize_ts('2026-11-07 10:00:00'),
                         '2026-11-07T10:00:00+00:00')
        # 带毫秒与 Z 的 SystemTime 也应按 UTC 解析
        event = sysmon.event_from_dict(_flat(1, UtcTime='2026-11-07T02:00:00.1234567Z'))
        self.assertTrue(event.ts.startswith('2026-11-07T02:00:00.123456'))

    def test_invalid_timestamp_falls_back(self):
        event = sysmon.event_from_dict(_flat(1, UtcTime='yesterday'))
        self.assertNotEqual(event.ts, 'yesterday')
        self.assertTrue(event.ts)

    def test_event_data_dict_form(self):
        event = sysmon.event_from_dict({
            'EventID': '3',
            'EventData': {'DestinationIp': '9.9.9.9', 'DestinationPort': 443,
                          'Image': 'C:\\a.exe'},
        })
        self.assertEqual(event.event_type, models.EVENT_NETWORK_CONNECT)
        self.assertEqual(event.target['host'], '9.9.9.9')
        self.assertEqual(event.target['port'], 443)
        self.assertEqual(event.process.name, 'a.exe')

    def test_event_data_name_value_list_form(self):
        event = sysmon.event_from_dict({
            'EventID': 22,
            'EventData': [
                {'Name': 'QueryName', 'Value': 'x.example'},
                {'Name': 'Image', 'Value': 'C:\\b.exe'},
            ],
        })
        self.assertEqual(event.target['query'], 'x.example')
        self.assertEqual(event.process.name, 'b.exe')

    def test_nested_system_event_form(self):
        event = sysmon.event_from_dict({
            'Event': {
                'System': {
                    'EventID': {'#text': '1'},
                    'TimeCreated': {'#attributes': {'SystemTime': '2026-11-07T02:00:00.000Z'}},
                    'Computer': {'#text': 'HOST-N'},
                    'EventRecordID': {'#text': '9'},
                },
                'EventData': {'Data': [
                    {'#attributes': {'Name': 'Image'}, '#text': 'C:\\x\\a.exe'},
                    {'Name': 'CommandLine', 'Value': 'a.exe -x'},
                ]},
            },
        })
        self.assertEqual(event.event_type, models.EVENT_PROCESS_CREATE)
        self.assertEqual(event.host, 'HOST-N')
        self.assertEqual(event.raw_id, '9')
        self.assertEqual(event.process.name, 'a.exe')
        self.assertEqual(event.process.command_line, 'a.exe -x')
        self.assertTrue(event.ts.startswith('2026-11-07T02:00:00'))

    def test_xml_single_event(self):
        event = sysmon.parse_xml(XML_ONE)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, models.EVENT_FILE_CREATE)
        self.assertEqual(event.host, 'HOST-XML')
        self.assertEqual(event.raw_id, '777')
        self.assertEqual(event.target['path'], r'C:\Users\u\Downloads\evil.exe')
        self.assertEqual(event.process.name, 'cmd.exe')
        self.assertEqual(event.process.pid, 4321)
        self.assertEqual(event.process.ppid, 1000)
        self.assertEqual(event.parent.name, 'explorer.exe')
        self.assertEqual(event.ts, '2026-11-07T02:00:00.123000+00:00')

    def test_xml_batch_events(self):
        batch = XML_ONE + '\n' + XML_ONE.replace('>777<', '>778<')
        events = sysmon.parse_xml_events(batch)
        self.assertEqual(len(events), 2)
        self.assertEqual([e.raw_id for e in events], ['777', '778'])

    def test_xml_malformed_returns_none(self):
        self.assertIsNone(sysmon.parse_xml('<Event><System>'))
        self.assertEqual(sysmon.parse_xml_events('not xml at all'), [])

    def test_iter_jsonl_skips_bad_lines(self):
        tmp = tempfile.mkdtemp(prefix='aegis-sysmon-jsonl-')
        try:
            path = os.path.join(tmp, 'events.jsonl')
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write(json.dumps(_flat(1, Image='C:\\a.exe')) + '\n')
                handle.write('BROKEN LINE\n')
                handle.write(json.dumps([1, 2]) + '\n')
                handle.write('\n')
                handle.write(json.dumps(_flat(3, DestinationIp='1.2.3.4')) + '\n')
            events = list(sysmon.iter_jsonl(path))
            self.assertEqual(len(events), 2)
            self.assertEqual([e.event_type for e in events],
                             [models.EVENT_PROCESS_CREATE, models.EVENT_NETWORK_CONNECT])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_iter_jsonl_missing_file_returns_empty(self):
        self.assertEqual(
            list(sysmon.iter_jsonl(os.path.join(tempfile.gettempdir(), '__no_such__.jsonl'))), [])


# ---------------------------------------------------------------- WindowsAdapter
class TestWindowsAdapter(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aegis-win-adapter-')
        self.events_path = os.path.join(self.tmp, 'sysmon-events.jsonl')
        lines = [
            json.dumps(_flat(1, UtcTime='2026-11-07 08:00:00', Image=r'C:\Windows\System32\cmd.exe',
                             ParentImage=r'C:\Windows\explorer.exe')),
            'BROKEN',
            json.dumps(_flat(3, UtcTime='2026-11-07 10:00:00', Image=r'C:\Users\u\nc.exe',
                             DestinationIp='1.2.3.4', DestinationPort='4444')),
        ]
        with open(self.events_path, 'w', encoding='utf-8') as handle:
            handle.write('\n'.join(lines) + '\n')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _adapter(self, **kwargs):
        kwargs.setdefault('platform_name', 'Windows')
        return WindowsAdapter(events_file=self.events_path, **kwargs)

    def test_contract_attributes(self):
        adapter = self._adapter()
        self.assertEqual(adapter.name, 'windows')
        self.assertEqual(adapter.tier, 1)
        for method in ('available', 'collect', 'act', 'verify'):
            self.assertTrue(callable(getattr(adapter, method)))

    def test_available_windows_with_file(self):
        self.assertTrue(self._adapter().available())

    def test_available_windows_missing_file(self):
        adapter = WindowsAdapter(events_file=os.path.join(self.tmp, 'nope.jsonl'),
                                 platform_name='Windows')
        self.assertFalse(adapter.available())

    def test_available_non_windows(self):
        adapter = WindowsAdapter(events_file=self.events_path, platform_name='Linux')
        self.assertFalse(adapter.available())

    def test_collect_reads_jsonl_and_skips_bad(self):
        adapter = self._adapter()
        events = adapter.collect()
        self.assertEqual(len(events), 2)
        self.assertIsInstance(events[0], models.Event)
        self.assertEqual(events[0].event_type, models.EVENT_PROCESS_CREATE)
        self.assertEqual(events[1].event_type, models.EVENT_NETWORK_CONNECT)
        # 时间升序
        self.assertLess(events[0].ts, events[1].ts)

    def test_collect_limit_returns_latest(self):
        events = self._adapter().collect(limit=1)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, models.EVENT_NETWORK_CONNECT)

    def test_collect_since_filters(self):
        since = datetime(2026, 11, 7, 9, 0, tzinfo=timezone.utc)
        events = self._adapter().collect(since=since)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, models.EVENT_NETWORK_CONNECT)

    def test_collect_live_via_runner(self):
        runner = _RecordingRunner(stdout=XML_ONE)
        adapter = WindowsAdapter(platform_name='Windows', runner=runner)
        events = adapter.collect()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, models.EVENT_FILE_CREATE)
        self.assertEqual(len(runner.calls), 1)
        command = runner.calls[0]
        self.assertEqual(command[:3], ['wevtutil', 'qe', 'Microsoft-Windows-Sysmon/Operational'])
        self.assertIn('/f:xml', command)
        self.assertIn('/rd:true', command)

    def test_collect_live_with_since_builds_query(self):
        runner = _RecordingRunner(stdout=XML_ONE)
        adapter = WindowsAdapter(platform_name='Windows', runner=runner)
        adapters_events = adapter.collect(
            since=datetime(2026, 11, 7, 0, 0, tzinfo=timezone.utc))
        self.assertEqual(len(adapters_events), 1)
        self.assertTrue(any('/q:*[System[' in arg for arg in runner.calls[0]))
        self.assertTrue(any('2026-11-07T00:00:00.000Z' in arg for arg in runner.calls[0]))

    def test_collect_live_failure_raises(self):
        runner = _RecordingRunner(returncode=1, stderr='Access is denied.')
        adapter = WindowsAdapter(platform_name='Windows', runner=runner)
        with self.assertRaises(RuntimeError):
            adapter.collect()

    def test_collect_non_windows_without_file_returns_empty(self):
        runner = _ExplodingRunner()
        adapter = WindowsAdapter(platform_name='Linux', runner=runner)
        self.assertEqual(adapter.collect(), [])
        self.assertEqual(runner.calls, 0)

    def test_verify_structure_with_file(self):
        result = self._adapter().verify()
        self.assertEqual(result['adapter'], 'windows')
        self.assertEqual(result['tier'], 1)
        self.assertTrue(result['ok'])
        self.assertTrue(result['source_exists'])
        self.assertEqual(result['os'], 'Windows')
        self.assertIn('os', [check['name'] for check in result['checks']])
        self.assertIn('source', [check['name'] for check in result['checks']])
        self.assertTrue(result['limitations'])

    def test_verify_not_ok_on_non_windows(self):
        result = WindowsAdapter(events_file=self.events_path,
                                platform_name='Linux').verify()
        self.assertFalse(result['ok'])
        self.assertEqual(result['os'], 'Linux')

    def test_act_kill_process_dry_run_never_executes(self):
        runner = _ExplodingRunner()
        adapter = self._adapter(runner=runner)
        result = adapter.act('kill_process', {'pid': 4321})
        self.assertEqual(result['action'], 'kill_process')
        self.assertTrue(result['dry_run'])
        self.assertTrue(result['requires_admin'])
        self.assertIn('taskkill /PID 4321 /T /F', result['commands'])
        self.assertEqual(runner.calls, 0)

    def test_act_quarantine_file_dry_run(self):
        result = self._adapter().act('quarantine_file', {'path': r'C:\Users\u\evil.exe'})
        self.assertTrue(result['dry_run'])
        command = result['commands'][0]
        self.assertIn('Move-Item', command)
        self.assertIn('evil.exe', command)
        self.assertIn('C:\\Ops\\quarantine', command)

    def test_act_add_tolerance_dry_run(self):
        result = self._adapter().act('add_tolerance', {'name': 'myapp'})
        self.assertTrue(result['dry_run'])
        command = result['commands'][0]
        self.assertIn('Add-ImmuneTolerance.ps1', command)
        self.assertIn("'myapp'", command)

    def test_act_unknown_action_raises(self):
        with self.assertRaises(ValueError):
            self._adapter().act('format_disk', {})

    def test_act_missing_params_raise(self):
        adapter = self._adapter()
        with self.assertRaises(ValueError):
            adapter.act('kill_process', {})
        with self.assertRaises(ValueError):
            adapter.act('kill_process', {'pid': 'not-a-number'})
        with self.assertRaises(ValueError):
            adapter.act('quarantine_file', {})
        with self.assertRaises(ValueError):
            adapter.act('add_tolerance', {})

    def test_act_real_execution_refused(self):
        runner = _ExplodingRunner()
        adapter = self._adapter(runner=runner)
        with self.assertRaises(NotImplementedError):
            adapter.act('kill_process', {'pid': 1}, dry_run=False)
        self.assertEqual(runner.calls, 0)


# ---------------------------------------------------------------- 与 core 规则联动
class TestAdapterCoreIntegration(unittest.TestCase):
    def test_process_create_sample_hits_portable_rules(self):
        event = sysmon.event_from_dict(_process_create())
        hits = {alert.rule for alert in rules.evaluate(event)}
        self.assertIn('R1', hits)   # 办公软件派生脚本解释器
        self.assertIn('R2', hits)   # 编码命令行

    def test_registry_sample_hits_r16(self):
        event = sysmon.event_from_dict(_flat(
            13, Image=r'C:\Windows\reg.exe',
            TargetObject=r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Evil'))
        self.assertIn('R16', {alert.rule for alert in rules.evaluate(event)})

    def test_network_sample_hits_r6(self):
        event = sysmon.event_from_dict(_flat(
            3, Image=r'C:\Users\u\evil.exe',
            DestinationIp='1.2.3.4', DestinationPort='4444'))
        alerts = rules.evaluate(event)
        self.assertIn('R6', {alert.rule for alert in alerts})
        self.assertEqual(alerts[0].os, 'windows')

    def test_dns_sample_does_not_hit_r6(self):
        event = sysmon.event_from_dict(_flat(
            22, Image=r'C:\Windows\System32\svchost.exe', QueryName='example.com'))
        self.assertNotIn('R6', {alert.rule for alert in rules.evaluate(event)})

    def test_event_to_dict_schema(self):
        event = sysmon.event_from_dict(_process_create())
        data = event.to_dict()
        self.assertEqual(data['schema'], 'aegis-event/v1')
        self.assertEqual(data['event_type'], 'process_create')
        self.assertEqual(data['os'], 'windows')
        self.assertEqual(data['process']['name'], 'powershell.exe')


# ---------------------------------------------------------------- 注册表事件边界（12/13/14）
class TestSysmonRegistryWriteBoundary(unittest.TestCase):
    """覆盖 EventID 12/13/14 → ``registry_write`` 的字段边界（近期新增分支）。

    分支来源：``sysmon._build_target`` 的 ``elif event_id in (12, 13, 14)``。
    关注点：
      · 12 只有 TargetObject 时仅写 ``target.path``，不得凭空生成 details；
      · 14 带 Details 时写入 ``target.details``（值重命名场景）；
      · TargetObject 为空/空白时 ``put()`` 跳过，target 不含空的 path；
      · 12/13/14 的 event_type 必须一致（registry_write）；
      · raw_id 语义：Event.raw_id 取 Sysmon EventRecordID，EventID 没有对应字段。
    """

    REG_TARGET = r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\AegisTest'

    def test_event_12_has_path_without_details(self):
        """12（键创建/删除）：有 TargetObject、无 Details → 只有 path，没有 details。"""
        event = sysmon.event_from_dict(_flat(
            12, Image=r'C:\Windows\reg.exe', TargetObject=self.REG_TARGET))
        self.assertEqual(event.event_type, models.EVENT_REGISTRY_WRITE)
        self.assertEqual(event.target['path'], self.REG_TARGET)
        self.assertNotIn('details', event.target)
        # 未提供 EventType 时也不应写入空的 event_type
        self.assertNotIn('event_type', event.target)

    def test_event_14_includes_details(self):
        """14（值重命名）：Details 原文写入 target['details']，同时保留 path。"""
        event = sysmon.event_from_dict(_flat(
            14, Image=r'C:\Windows\reg.exe', TargetObject=self.REG_TARGET,
            Details=r'C:\Users\u\evil.exe', EventType='RenameValue'))
        self.assertEqual(event.event_type, models.EVENT_REGISTRY_WRITE)
        self.assertEqual(event.target['path'], self.REG_TARGET)
        self.assertEqual(event.target['details'], r'C:\Users\u\evil.exe')
        self.assertEqual(event.target['event_type'], 'RenameValue')

    def test_empty_target_object_omits_path(self):
        """TargetObject 为空串或纯空白：put() 不写空值，target 不应含 path。"""
        for empty in ('', '   '):
            event = sysmon.event_from_dict(_flat(
                12, Image=r'C:\Windows\reg.exe', TargetObject=empty))
            self.assertEqual(event.event_type, models.EVENT_REGISTRY_WRITE)
            self.assertNotIn('path', event.target, repr(empty))
            self.assertEqual(event.target, {}, repr(empty))

    def test_empty_details_omitted(self):
        """14 的 Details 为空串时不应产生空的 details 键。"""
        event = sysmon.event_from_dict(_flat(
            14, Image=r'C:\Windows\reg.exe',
            TargetObject=self.REG_TARGET, Details=''))
        self.assertEqual(event.event_type, models.EVENT_REGISTRY_WRITE)
        self.assertNotIn('details', event.target)

    def test_event_ids_12_13_14_share_registry_write_type(self):
        """12/13/14 三个 EventID 必须映射到同一个 registry_write 事件类型。"""
        for event_id in (12, 13, 14):
            event = sysmon.event_from_dict(_flat(
                event_id, Image=r'C:\Windows\reg.exe',
                TargetObject=self.REG_TARGET))
            self.assertEqual(sysmon.EVENT_ID_MAP[event_id],
                             models.EVENT_REGISTRY_WRITE)
            self.assertEqual(event.event_type, models.EVENT_REGISTRY_WRITE)
            self.assertEqual(event.os, 'windows')
            self.assertEqual(event.raw_source, 'sysmon')

    def test_raw_id_holds_event_record_id_not_event_id(self):
        """raw_id 语义：Event.raw_id 来自 Sysmon EventRecordID，EventID 不单独落字段。"""
        event = sysmon.event_from_dict(_flat(
            12, Image=r'C:\Windows\reg.exe', TargetObject=self.REG_TARGET))
        self.assertEqual(event.raw_id, '100')          # _flat 的 EventRecordID
        self.assertNotEqual(event.raw_id, '12')        # 不是 EventID
        self.assertFalse(hasattr(event, 'event_id'))
        payload = event.to_dict()
        self.assertEqual(payload['raw_id'], '100')
        self.assertNotIn('event_id', payload)

    def test_raw_id_empty_when_record_id_missing(self):
        """无 EventRecordID 时 raw_id 为空串，不得拿 EventID 顶替。"""
        event = sysmon.event_from_dict({
            'EventID': 12, 'TargetObject': self.REG_TARGET})
        self.assertEqual(event.event_type, models.EVENT_REGISTRY_WRITE)
        self.assertEqual(event.raw_id, '')
        self.assertEqual(event.target['path'], self.REG_TARGET)

    def test_xml_event_12_maps_registry_write(self):
        """XML 输入同样走 12→registry_write，path 取自 TargetObject。"""
        xml = _xml_event(12, TargetObject=self.REG_TARGET,
                         Image=r'C:\Windows\reg.exe', EventType='CreateKey')
        event = sysmon.parse_xml(xml)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, models.EVENT_REGISTRY_WRITE)
        self.assertEqual(event.target['path'], self.REG_TARGET)
        self.assertEqual(event.target['event_type'], 'CreateKey')
        self.assertNotIn('details', event.target)

    def test_xml_event_14_details_and_record_id(self):
        """XML 输入 14 带 Details：details 保留原文，raw_id 来自 EventRecordID。"""
        xml = _xml_event(14, record_id='901', TargetObject=self.REG_TARGET,
                         Details=r'C:\Users\u\evil.exe')
        event = sysmon.parse_xml(xml)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, models.EVENT_REGISTRY_WRITE)
        self.assertEqual(event.target['path'], self.REG_TARGET)
        self.assertEqual(event.target['details'], r'C:\Users\u\evil.exe')
        self.assertEqual(event.raw_id, '901')


if __name__ == '__main__':
    unittest.main(verbosity=2)
