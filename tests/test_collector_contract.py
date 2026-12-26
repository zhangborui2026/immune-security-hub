# -*- coding: utf-8 -*-
"""collector 采集层契约测试（S2 的输入契约 + 8 类事件覆盖 + PS 逐字段等价）。

覆盖四类断言：

1. **字段契约**：字段名、顺序、类型与 ``computer/Sysmon-Collector.ps1`` 的
   ``ConvertFrom-SysmonEventData`` 完全一致（26 个字段，时间格式
   ``yyyy-MM-ddTHH:mm:ss``）。
2. **规范化语义**：命令行 600 字符截断 + ``CmdScan`` 保留全文、``Type``→``TamperType``、
   缺失字段为 ``''``。
3. **8 类事件覆盖**：``REQUIRED_EVENT_IDS``（1/3/7/8/10/11/13/25）全部进入查询；
   历史坑（``-Once`` 漏订 8/10/25）用常量与 XPath 查询双向断言防回归。
4. **PowerShell 等价**：用仓库内 41 条回放 fixture 的 **PS 实测输出**作为黄金样本，
   逐字段核对 1/7/8/10/25 五类事件；另有可选的实时 PS 对比测试。

运行：
    python -m pytest tests/test_collector_contract.py -q
    python -m unittest tests.test_collector_contract
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collector import (
    CORE_EVENT_IDS,
    IMAGE_LOAD_EVENT_ID,
    INJECTION_EVENT_IDS,
    PS_FIELD_ORDER,
    REQUIRED_EVENT_IDS,
    TIMESTAMP_FORMAT,
    CollectorParseError,
    NormalizedEvent,
    Watermark,
    WatermarkError,
    build_xpath_query,
    event_ids,
)
from collector.models import (
    COMMANDLINE_STORE_LIMIT,
    COMMANDLINE_TRUNCATION_MARKER,
)
from collector.normalize import (
    normalize_event_data,
    parse_event_xml,
    truncate_command_line,
)

FIXTURE = ROOT / 'tests' / 'fixtures' / 'sysmon-evasion-cases.xml'

#: ``ConvertFrom-SysmonEventData`` 的字段序列（契约的“唯一事实来源”硬编码副本，
#: 若源码字段增删，本断言必须先失败）。
EXPECTED_PS_FIELD_ORDER = (
    'TimeCreated', 'EventId', 'Image', 'CommandLine', 'CmdScan', 'ParentImage',
    'ParentCommandLine', 'User', 'IntegrityLevel', 'ProcessId', 'ParentProcessId',
    'TargetFilename', 'TargetObject', 'SourceImage', 'TargetImage', 'GrantedAccess',
    'CallTrace', 'TamperType', 'ImageLoaded', 'DestinationIp', 'DestinationPort',
    'QueryName', 'Hashes', 'Signed', 'Signature', 'SignatureStatus',
)

#: PS 侧对回放 fixture 的实测规范化输出（黄金样本，取自
#: ``ConvertFrom-SysmonEventData``；2026-11-28 本机 PowerShell 5.1 运行所得）。
#: 只放字段值，Index 不参与契约比较。
PS_GOLDEN_SAMPLES = {
    1: {
        'TimeCreated': '2026-11-27T20:00:00',
        'EventId': 1,
        'Image': r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
        'CommandLine': 'powershell -enc SQBFAFgA',
        'CmdScan': 'powershell -enc SQBFAFgA',
        'ParentImage': r'C:\Windows\System32\cmd.exe',
    },
    7: {
        'TimeCreated': '2026-11-27T20:00:00',
        'EventId': 7,
        'Image': r'C:\Users\Public\a.exe',
        'ImageLoaded': r'C:\Users\u\AppData\Local\Temp\evil.dll',
    },
    8: {
        'TimeCreated': '2026-11-27T20:00:00',
        'EventId': 8,
        'SourceImage': r'C:\Users\Public\inj.exe',
        'TargetImage': r'C:\Windows\explorer.exe',
    },
    10: {
        'TimeCreated': '2026-11-27T20:00:00',
        'EventId': 10,
        'SourceImage': r'C:\Users\Public\dumper.exe',
        'TargetImage': r'C:\Windows\System32\lsass.exe',
        'GrantedAccess': '0x143a',
    },
    25: {
        'TimeCreated': '2026-11-27T20:00:00',
        'EventId': 25,
        'Image': r'C:\Users\Public\a.exe',
        'TamperType': 'Image is replaced',
    },
}

#: 这些字段在黄金样本中除列出的键外必须全部是空串（与 PS 一致）。
_EMPTY_IN_GOLDEN = (
    'ParentCommandLine', 'User', 'IntegrityLevel', 'ProcessId', 'ParentProcessId',
    'TargetFilename', 'TargetObject', 'CallTrace', 'DestinationIp', 'DestinationPort',
    'QueryName', 'Hashes', 'Signed', 'Signature', 'SignatureStatus',
)


def _fixture_events() -> list:
    """按文档顺序解析回放 fixture 的全部事件（不要求 EventRecordID）。"""
    root = ET.fromstring(FIXTURE.read_text(encoding='utf-8-sig'))
    events = []
    for node in root:
        if str(node.tag).rsplit('}', 1)[-1] != 'Event':
            continue
        raw = parse_event_xml(ET.tostring(node, encoding='unicode'), require_record_id=False)
        events.append(normalize_event_data(raw.data, raw.time_created, raw.event_id))
    return events


def _synthetic_event_xml(system_time: str = '2026-11-27T12:00:00.1234567Z',
                         record_id: str = '4242',
                         event_id: str = '25') -> str:
    """构造一条带 Windows 事件命名空间的 Sysmon XML（模拟 EvtRender 输出）。"""
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        '<System>'
        "<Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f-c22a-43e0-bf4c-06f5698ffbd9}'/>"
        '<EventID>%s</EventID><Version>2</Version><Level>4</Level><Task>25</Task>'
        '<Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords>'
        '<TimeCreated SystemTime="%s"/>'
        '<EventRecordID>%s</EventRecordID>'
        '<Correlation/><Execution ProcessID="1234" ThreadID="5678"/>'
        '<Channel>Microsoft-Windows-Sysmon/Operational</Channel>'
        '<Computer>TESTHOST</Computer><Security UserID="S-1-5-18"/>'
        '</System>'
        '<EventData>'
        '<Data Name="RuleName">-</Data>'
        '<Data Name="Image">C:\\Windows\\explorer.exe</Data>'
        '<Data Name="Type">Image is replaced</Data>'
        '<Data Name="User"/>'
        '<Data Name="Hashes">SHA256=ABC</Data>'
        '<Data Name="Image">C:\\Windows\\svchost.exe</Data>'
        '</EventData>'
        '</Event>'
    ) % (event_id, system_time, record_id)


class TestFieldContract(unittest.TestCase):
    """字段集合 / 顺序 / 类型契约（S2 的输入契约）。"""

    def test_ps_field_order_matches_source_of_truth(self) -> None:
        self.assertEqual(PS_FIELD_ORDER, EXPECTED_PS_FIELD_ORDER)
        self.assertEqual(len(PS_FIELD_ORDER), 26)
        self.assertEqual(NormalizedEvent.PS_FIELDS, EXPECTED_PS_FIELD_ORDER)

    def test_field_types(self) -> None:
        expected = {name: str for name in EXPECTED_PS_FIELD_ORDER}
        expected['TimeCreated'] = datetime
        expected['EventId'] = int
        self.assertEqual(NormalizedEvent.field_types(), expected)

    def test_to_ps_dict_keys_order_and_types(self) -> None:
        moment = datetime(2026, 11, 27, 20, 0, 5)
        event = normalize_event_data({'Image': 'a.exe', 'CommandLine': 'a.exe -x'},
                                     moment, 1)
        dumped = event.to_ps_dict()
        self.assertEqual(list(dumped.keys()), list(EXPECTED_PS_FIELD_ORDER))
        self.assertEqual(dumped['TimeCreated'], moment.strftime(TIMESTAMP_FORMAT))
        self.assertRegex(dumped['TimeCreated'], r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$')
        self.assertIsInstance(dumped['EventId'], int)
        for name in EXPECTED_PS_FIELD_ORDER:
            if name in ('TimeCreated', 'EventId'):
                continue
            self.assertIsInstance(dumped[name], str, '%s 必须是 str' % name)

    def test_get_by_ps_field_name(self) -> None:
        event = normalize_event_data({'Type': 'Image is replaced'}, datetime.now(), 25)
        self.assertEqual(event.get('TamperType'), 'Image is replaced')
        self.assertEqual(event.get('EventId'), 25)
        with self.assertRaises(KeyError):
            event.get('NoSuchField')

    def test_timestamp_format_has_no_microseconds(self) -> None:
        moment = datetime(2026, 1, 2, 3, 4, 5, 678901)
        event = normalize_event_data({}, moment, 1)
        self.assertEqual(event.to_ps_dict()['TimeCreated'], '2026-01-02T03:04:05')
        self.assertEqual(event.time_created.microsecond, 678901)  # 内部保留精度


class TestNormalizeSemantics(unittest.TestCase):
    """``ConvertFrom-SysmonEventData`` 的逐条语义。"""

    def test_field_projection_and_rename(self) -> None:
        data = {
            'Image': 'C:\\a.exe',
            'CommandLine': 'a.exe -x',
            'ParentImage': 'C:\\b.exe',
            'ParentCommandLine': 'b.exe',
            'User': 'HOST\\u',
            'IntegrityLevel': 'High',
            'ProcessId': '1234',
            'ParentProcessId': '5678',
            'TargetFilename': 'C:\\t.dll',
            'TargetObject': 'HKLM\\Run\\X',
            'SourceImage': 'C:\\s.exe',
            'TargetImage': 'C:\\t.exe',
            'GrantedAccess': '0x1410',
            'CallTrace': 'C:\\x.dll+0x1',
            'Type': 'Image is replaced',          # 重命名为 TamperType
            'ImageLoaded': 'C:\\l.dll',
            'DestinationIp': '1.2.3.4',
            'DestinationPort': '4444',
            'QueryName': 'evil.example',
            'Hashes': 'SHA256=ABC',
            'Signed': 'false',
            'Signature': '-',
            'SignatureStatus': 'Unavailable',
        }
        event = normalize_event_data(data, datetime(2026, 1, 1), 10)
        self.assertEqual(event.tamper_type, 'Image is replaced')
        for ps_name, raw_name in (('Image', 'Image'), ('ImageLoaded', 'ImageLoaded')):
            self.assertEqual(event.get(ps_name), data[raw_name])
        self.assertEqual(event.get('ProcessId'), '1234')
        self.assertEqual(event.get('GrantedAccess'), '0x1410')
        self.assertEqual(event.get('Signed'), 'false')
        self.assertEqual(event.get('SignatureStatus'), 'Unavailable')

    def test_commandline_truncation_boundary(self) -> None:
        exact = 'a' * COMMANDLINE_STORE_LIMIT
        longer = 'b' * (COMMANDLINE_STORE_LIMIT + 1)
        event_exact = normalize_event_data({'CommandLine': exact}, datetime.now(), 1)
        self.assertEqual(event_exact.command_line, exact)
        self.assertNotIn(COMMANDLINE_TRUNCATION_MARKER, event_exact.command_line)
        self.assertEqual(event_exact.cmd_scan, exact)

        event_longer = normalize_event_data({'CommandLine': longer}, datetime.now(), 1)
        self.assertEqual(len(event_longer.command_line), COMMANDLINE_STORE_LIMIT + len(
            COMMANDLINE_TRUNCATION_MARKER))
        self.assertEqual(event_longer.command_line,
                         longer[:COMMANDLINE_STORE_LIMIT] + COMMANDLINE_TRUNCATION_MARKER)
        # 规则判定用的 CmdScan 必须是完整命令行（防止填充绕过 R2）
        self.assertEqual(event_longer.cmd_scan, longer)

    def test_truncate_helper(self) -> None:
        self.assertEqual(truncate_command_line('x' * 600), 'x' * 600)
        self.assertEqual(truncate_command_line('x' * 601), 'x' * 600 + COMMANDLINE_TRUNCATION_MARKER)

    def test_missing_fields_are_empty_strings(self) -> None:
        event = normalize_event_data({}, datetime.now(), 11)
        dumped = event.to_ps_dict()
        for name in EXPECTED_PS_FIELD_ORDER:
            if name in ('TimeCreated', 'EventId'):
                continue
            self.assertEqual(dumped[name], '', '%s 缺失时应为空串' % name)

    def test_none_value_treated_as_empty(self) -> None:
        event = normalize_event_data({'Image': None}, datetime.now(), 1)  # type: ignore[dict-item]
        self.assertEqual(event.image, '')


class TestEventXmlParsing(unittest.TestCase):
    """事件 XML → RawEvent（命名空间、时间、空元素、重复字段）。"""

    def test_parse_synthetic_event(self) -> None:
        raw = parse_event_xml(_synthetic_event_xml())
        self.assertEqual(raw.record_id, 4242)
        self.assertEqual(raw.event_id, 25)
        expected_local = datetime(2026, 11, 27, 12, 0, 0, 123456,
                                  tzinfo=timezone.utc).astimezone().replace(tzinfo=None)
        self.assertEqual(raw.time_created, expected_local)
        self.assertEqual(raw.data['Image'], r'C:\Windows\svchost.exe')  # 重复 Name 后者覆盖
        self.assertEqual(raw.data['Type'], 'Image is replaced')
        self.assertEqual(raw.data['User'], '')                            # 空元素
        self.assertEqual(raw.data['RuleName'], '-')                      # 规则名是普通字段
        self.assertEqual(raw.data['Hashes'], 'SHA256=ABC')

    def test_parse_without_record_id_when_not_required(self) -> None:
        xml_text = _synthetic_event_xml().replace('<EventRecordID>4242</EventRecordID>', '')
        raw = parse_event_xml(xml_text, require_record_id=False)
        self.assertEqual(raw.record_id, 0)
        with self.assertRaises(CollectorParseError):
            parse_event_xml(xml_text)

    def test_parse_rejects_bad_inputs(self) -> None:
        with self.assertRaises(CollectorParseError):
            parse_event_xml('')
        with self.assertRaises(CollectorParseError):
            parse_event_xml('<not-an-event/>')
        with self.assertRaises(CollectorParseError):
            parse_event_xml('<Event><System></System></Event>')
        with self.assertRaises(CollectorParseError):
            parse_event_xml('<Event><System><EventID>abc</EventID></System></Event>')

    def test_parse_timezone_offset(self) -> None:
        raw = parse_event_xml(_synthetic_event_xml(system_time='2026-11-27T20:00:00+08:00'))
        expected = datetime(2026, 11, 27, 20, 0, 0,
                            tzinfo=timezone(timedelta(hours=8))).astimezone().replace(tzinfo=None)
        self.assertEqual(raw.time_created, expected)


class TestEventIdCoverage(unittest.TestCase):
    """8 类事件必须全部进入采集范围（防 -Once 漏订 8/10/25 的历史回归）。"""

    def test_required_ids_exact(self) -> None:
        self.assertEqual(set(REQUIRED_EVENT_IDS), {1, 3, 7, 8, 10, 11, 13, 25})

    def test_default_event_ids_exclude_image_load_only(self) -> None:
        ids = set(event_ids(include_image_load=False))
        self.assertEqual(ids, (set(REQUIRED_EVENT_IDS) | {22}) - {7})
        self.assertNotIn(7, ids)

    def test_image_load_switch_adds_event_7(self) -> None:
        ids = set(event_ids(include_image_load=True))
        self.assertTrue(set(REQUIRED_EVENT_IDS).issubset(ids))
        self.assertIn(IMAGE_LOAD_EVENT_ID, ids)
        self.assertTrue(set(CORE_EVENT_IDS).issubset(ids))
        self.assertTrue(set(INJECTION_EVENT_IDS).issubset(ids))

    def test_core_and_injection_disjoint(self) -> None:
        self.assertFalse(set(CORE_EVENT_IDS) & set(INJECTION_EVENT_IDS))

    def test_xpath_query_lists_every_required_id(self) -> None:
        query = build_xpath_query(event_ids(include_image_load=True))
        for event_id in REQUIRED_EVENT_IDS:
            self.assertIn('EventID=%d' % event_id, query)
        self.assertIn('EventRecordID>', build_xpath_query(event_ids(), after_record_id=100))

    def test_xpath_time_clause(self) -> None:
        since = datetime(2026, 11, 28, 13, 0, 0)
        query = build_xpath_query((1,), since=since)
        self.assertIn("TimeCreated[@SystemTime>='", query)
        self.assertTrue(query.startswith('*[System['))
        with self.assertRaises(ValueError):
            build_xpath_query([])


class TestWatermark(unittest.TestCase):
    """水位落盘 / 断点续读的持久化契约。"""

    def test_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / 'sub' / 'watermark.json'
            mark = Watermark.load(path)
            self.assertEqual(mark.last_record_id, 0)
            mark.last_record_id = 12345
            mark.save()
            reloaded = Watermark.load(path)
            self.assertEqual(reloaded.last_record_id, 12345)
            self.assertEqual(reloaded.channel, mark.channel)
            payload = json.loads(path.read_text(encoding='utf-8'))
            self.assertEqual(payload['last_record_id'], 12345)
            self.assertIn('updated_at', payload)

    def test_corrupt_watermark_raises(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / 'watermark.json'
            path.write_text('{not json', encoding='utf-8')
            with self.assertRaises(WatermarkError):
                Watermark.load(path)

    def test_negative_watermark_raises(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / 'watermark.json'
            path.write_text(json.dumps({'last_record_id': -1}), encoding='utf-8')
            with self.assertRaises(WatermarkError):
                Watermark.load(path)


class TestFixtureAllEventTypes(unittest.TestCase):
    """41 条回放 fixture：8 类事件全覆盖，且每条都满足字段/类型契约。"""

    def test_fixture_covers_required_event_ids(self) -> None:
        events = _fixture_events()
        self.assertEqual(len(events), 41)
        seen = {event.event_id for event in events}
        self.assertEqual(seen, set(REQUIRED_EVENT_IDS))

    def test_every_fixture_event_satisfies_contract(self) -> None:
        for event in _fixture_events():
            dumped = event.to_ps_dict()
            self.assertEqual(list(dumped.keys()), list(EXPECTED_PS_FIELD_ORDER))
            self.assertIsInstance(dumped['EventId'], int)
            self.assertIsInstance(dumped['TimeCreated'], str)
            self.assertRegex(dumped['TimeCreated'], r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$')
            for name in EXPECTED_PS_FIELD_ORDER:
                if name in ('TimeCreated', 'EventId'):
                    continue
                self.assertIsInstance(dumped[name], str)
            for name in EXPECTED_PS_FIELD_ORDER:
                self.assertIn(name, event.to_ps_dict())

    def test_golden_samples_match_powershell_output(self) -> None:
        """用 PS 实测输出核对 1/7/8/10/25 五类事件（逐字段，含空字段）。"""
        events = _fixture_events()
        seen = {}
        for event in events:
            seen.setdefault(event.event_id, event)
        for event_id, expected_fields in PS_GOLDEN_SAMPLES.items():
            self.assertIn(event_id, seen, 'fixture 缺少事件 %d' % event_id)
            dumped = seen[event_id].to_ps_dict()
            for field, expected in expected_fields.items():
                self.assertEqual(dumped[field], expected,
                                 'EventID=%d 字段 %s 与 PS 不一致' % (event_id, field))
            # 黄金样本未声明的字段：除上面已声明的之外必须为空串
            for field in _EMPTY_IN_GOLDEN:
                if field in expected_fields:
                    continue
                self.assertEqual(dumped[field], '',
                                 'EventID=%d 字段 %s 应为空串' % (event_id, field))


class TestPowerShellParity(unittest.TestCase):
    """可选：直接调用 PS ``ConvertFrom-SysmonEventData`` 做全量 41 条逐字段核对。"""

    def test_fixture_parity_with_powershell_collector(self) -> None:
        import importlib.util
        import platform
        import shutil as shutil_module

        if platform.system() != 'Windows':
            self.skipTest('需要 Windows + PowerShell 5.1（当前平台：%s）' % platform.system())
        if shutil_module.which('powershell') is None:
            self.skipTest('PATH 上找不到 powershell.exe')
        spec = importlib.util.spec_from_file_location(
            'aegis_compare_collectors', str(ROOT / 'tools' / 'compare-collectors.py'))
        assert spec is not None and spec.loader is not None
        compare_tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compare_tool)

        python_events = compare_tool.read_fixture_events(FIXTURE)
        python_records = []
        for index, event in enumerate(python_events, start=1):
            item = {'Index': index}
            item.update(event.to_ps_dict())
            python_records.append(item)
        try:
            ps_records, used = compare_tool.dump_ps_fixture(FIXTURE)
        except RuntimeError as exc:
            if 'AMSI' in str(exc) or 'malicious content' in str(exc):
                self.skipTest('PS 采集器被本机 AMSI 拦截且无哈希一致的回退副本：%s' % exc)
            raise
        self.assertEqual(len(ps_records), len(python_records))
        self.assertTrue(used.is_file())
        import contextlib
        import io

        with contextlib.redirect_stdout(io.StringIO()):
            diffs = compare_tool.compare_records(
                python_records, ps_records, identity_key='Index',
                label='contract-test parity', max_details=50)
        self.assertEqual(diffs, 0, 'Python 与 PowerShell 规范化结果存在差异')


if __name__ == '__main__':
    unittest.main(verbosity=2)
