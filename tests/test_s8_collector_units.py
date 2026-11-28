# -*- coding: utf-8 -*-
"""S8.1 覆盖率补齐 · ``collector/`` 纯单元层（无标记，不依赖真实 Sysmon）。

真实通道读取由 L2（``tests/test_s8_l2_admin.py``）负责；本文件用假 win32evtlog
把 ``_iter_query`` / ``subscribe`` / ``read_events`` / ``Watermark`` / ``follow`` /
``main`` 的全部分支跑一遍，**不触碰真实事件通道**。
"""
from __future__ import annotations

import json
import runpy
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collector import sysmon  # noqa: E402
from collector.models import NormalizedEvent  # noqa: E402
from collector.normalize import RawEvent  # noqa: E402
from collector.sysmon import CollectedEvent  # noqa: E402

CHANNEL = 'Microsoft-Windows-Sysmon/Operational'
NO_MORE = 259
INVALID_OPERATION = 4317

EVENT_XML = (
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
    '<System><EventID>1</EventID><EventRecordID>42</EventRecordID>'
    '<TimeCreated SystemTime="2026-11-28T04:00:00.0000000Z"/></System>'
    '<EventData><Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>'
    '<Data Name="CommandLine">cmd.exe /c whoami</Data></EventData></Event>'
)


class FakeWinError(Exception):
    def __init__(self, winerror: int = -1, message: str = 'fake win32 error') -> None:
        self.winerror = winerror
        super().__init__(message)


class FakeHandle:
    def __init__(self, xml: str = EVENT_XML, render_error: Optional[FakeWinError] = None) -> None:
        self.xml = xml
        self.render_error = render_error
        self.closed = False

    def Close(self) -> None:  # noqa: N802 - 镜像 pywin32 接口
        self.closed = True


class FakeQuery:
    def __init__(self, batches: List[Any], next_error: Optional[FakeWinError] = None) -> None:
        self.batches = list(batches)
        self.next_error = next_error
        self.closed = False
        self.queries: List[Any] = []

    def Close(self) -> None:  # noqa: N802 - 镜像 pywin32 接口
        self.closed = True


class FakeSignal:
    def __init__(self) -> None:
        self.closed = False

    def Close(self) -> None:  # noqa: N802
        self.closed = True


class FakeWin32EvtLog:
    EvtQueryChannelPath = 1
    EvtQueryReverseDirection = 2
    EvtRenderEventXml = 4
    EvtSubscribeToFutureEvents = 8

    def __init__(self, batches: Optional[List[Any]] = None,
                 query_error: Optional[FakeWinError] = None,
                 next_error: Optional[FakeWinError] = None,
                 subscribe_error: Optional[FakeWinError] = None) -> None:
        self.batches = list(batches or [])
        self.query_error = query_error
        self.next_error = next_error
        self.subscribe_error = subscribe_error
        self.query: Optional[FakeQuery] = None
        self.subscriptions: List[FakeQuery] = []
        self.render_calls = 0
        self.query_args: List[Any] = []
        self.subscribe_kwargs: Dict[str, Any] = {}

    def EvtQuery(self, channel: str, flags: int, xpath: str) -> FakeQuery:  # noqa: N802
        self.query_args = [channel, flags, xpath]
        if self.query_error is not None:
            raise self.query_error
        self.query = FakeQuery(self.batches, self.next_error)
        return self.query

    def EvtNext(self, query: FakeQuery, want: int, flags: int) -> List[FakeHandle]:  # noqa: N802
        if self.batches:
            item = self.batches.pop(0)
            if isinstance(item, FakeWinError):
                raise item
            return list(item)[:want]
        if self.next_error is not None:
            raise self.next_error
        return []

    def EvtRender(self, handle: FakeHandle, flag: int) -> str:  # noqa: N802
        self.render_calls += 1
        if handle.render_error is not None:
            raise handle.render_error
        return handle.xml

    def EvtSubscribe(self, **kwargs: Any) -> FakeQuery:  # noqa: N802
        self.subscribe_kwargs = kwargs
        if self.subscribe_error is not None:
            raise self.subscribe_error
        subscription = FakeQuery(self.batches, self.next_error)
        self.subscriptions.append(subscription)
        return subscription


class FakeWin32Event:
    def __init__(self) -> None:
        self.signals: List[FakeSignal] = []

    def CreateEvent(self, *args: Any, **kwargs: Any) -> FakeSignal:  # noqa: N802
        signal = FakeSignal()
        self.signals.append(signal)
        return signal


class StopAfterOne:
    """第一次 is_set()=False 进入循环，第二次=True 退出（不 sleep、不等待）。"""

    def __init__(self) -> None:
        self.calls = 0

    def is_set(self) -> bool:
        self.calls += 1
        return self.calls > 1

    def wait(self, _timeout: float) -> None:
        return None

    def set(self) -> None:
        self.calls = 1_000


@pytest.fixture()
def fake_win32(monkeypatch: pytest.MonkeyPatch) -> Any:
    evtlog = FakeWin32EvtLog()
    event = FakeWin32Event()
    monkeypatch.setattr(sysmon, 'win32evtlog', evtlog)
    monkeypatch.setattr(sysmon, 'win32event', event)
    monkeypatch.setattr(sysmon, 'winerror', type('W', (), {
        'ERROR_NO_MORE_ITEMS': NO_MORE,
        'ERROR_INVALID_OPERATION': INVALID_OPERATION,
    }))
    monkeypatch.setattr(sysmon, 'pywintypes', type('P', (), {'error': FakeWinError}))
    monkeypatch.setattr(sysmon, '_WIN32_IMPORT_ERROR', None)
    evtlog.event = event  # type: ignore[attr-defined]
    return evtlog


def _raw(record_id: int, event_id: int = 1,
         minutes: int = 0) -> RawEvent:
    return RawEvent(
        record_id=record_id,
        event_id=event_id,
        time_created=datetime(2026, 11, 28, 12, 0, 0) + timedelta(minutes=minutes),
        data={'Image': r'C:\Windows\System32\cmd.exe',
              'CommandLine': 'cmd.exe /c whoami'},
    )


def _collected(record_id: int, event_id: int = 1) -> CollectedEvent:
    return CollectedEvent(
        record_id=record_id,
        event=NormalizedEvent(
            time_created=datetime(2026, 11, 28, 12, 0, 0),
            event_id=event_id,
            image=r'C:\Windows\System32\cmd.exe',
            command_line='cmd.exe /c whoami',
            cmd_scan='cmd.exe /c whoami',
        ),
    )


# ---------------------------------------------------------------- 基础契约

def test_event_ids_and_xpath_building() -> None:
    assert sysmon.event_ids() == (1, 3, 8, 10, 11, 13, 22, 25)
    assert sysmon.event_ids(include_image_load=True) == (1, 3, 7, 8, 10, 11, 13, 22, 25)

    naive = datetime(2026, 11, 28, 12, 0, 0)
    aware = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone(timedelta(hours=8)))
    assert sysmon._utc_xpath(naive).endswith('Z')
    assert sysmon._utc_xpath(aware) == '2026-11-28T04:00:00.000Z'

    query = sysmon.build_xpath_query([3, 1], since=aware, after_record_id=7)
    assert 'EventID=1' in query and 'EventID=3' in query
    assert "TimeCreated[@SystemTime>='2026-11-28T04:00:00.000Z']" in query
    assert 'EventRecordID>7' in query
    assert sysmon.build_xpath_query([1]) == '*[System[(EventID=1)]]'
    with pytest.raises(ValueError):
        sysmon.build_xpath_query([])


def test_require_win32_raises_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sysmon, '_WIN32_IMPORT_ERROR', ImportError('no pywin32'))
    with pytest.raises(sysmon.CollectorError, match='pywin32'):
        sysmon._require_win32()


def test_to_collected_bridges_raw_event() -> None:
    collected = sysmon._to_collected(_raw(9))
    assert collected.record_id == 9
    assert collected.event.event_id == 1
    assert collected.event.cmd_scan == 'cmd.exe /c whoami'


def test_normalize_xml_error_paths() -> None:
    from collector import normalize

    assert normalize._find(None, 'System') is None
    assert normalize._find_all(None, 'Data') == []

    base = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            '<System><EventID>1</EventID>{record}{time}</System></Event>')
    bad_cases = (
        base.format(record='<EventRecordID>7</EventRecordID>',
                    time='<TimeCreated SystemTime=""/>'),
        base.format(record='<EventRecordID>7</EventRecordID>',
                    time='<TimeCreated SystemTime="not-a-time"/>'),
        base.format(record='<EventRecordID>abc</EventRecordID>',
                    time='<TimeCreated SystemTime="2026-11-28T00:00:00Z"/>'),
        base.format(record='', time=''),
    )
    for xml in bad_cases:
        with pytest.raises(normalize.CollectorParseError):
            normalize.parse_event_xml(xml)


# ---------------------------------------------------------------- _iter_query

def test_iter_query_reads_all_batches_and_closes(fake_win32: FakeWin32EvtLog) -> None:
    handle1, handle2, handle3 = FakeHandle(), FakeHandle(), FakeHandle()
    fake_win32.batches = [[handle1, handle2], [handle3], []]
    raws = list(sysmon._iter_query('*'))
    assert [raw.record_id for raw in raws] == [42, 42, 42]
    assert all(handle.closed for handle in (handle1, handle2, handle3))
    assert fake_win32.query is not None and fake_win32.query.closed
    assert fake_win32.query_args[0] == CHANNEL
    assert fake_win32.query_args[1] == FakeWin32EvtLog.EvtQueryChannelPath


def test_iter_query_reverse_flag_and_limit(fake_win32: FakeWin32EvtLog) -> None:
    handle1, handle2, handle3 = FakeHandle(), FakeHandle(), FakeHandle()
    fake_win32.batches = [[handle1, handle2, handle3]]
    raws = list(sysmon._iter_query('*', reverse=True, limit=2))
    assert len(raws) == 2
    assert handle1.closed and handle2.closed and not handle3.closed
    assert fake_win32.query_args[1] & FakeWin32EvtLog.EvtQueryReverseDirection


def test_iter_query_stops_on_no_more_items(fake_win32: FakeWin32EvtLog) -> None:
    fake_win32.batches = [FakeWinError(NO_MORE)]
    assert list(sysmon._iter_query('*')) == []
    assert fake_win32.query is not None and fake_win32.query.closed


def test_iter_query_other_next_error_is_subscription_error(
        fake_win32: FakeWin32EvtLog) -> None:
    fake_win32.batches = [FakeWinError(5)]
    with pytest.raises(sysmon.SubscriptionError, match='EvtNext'):
        list(sysmon._iter_query('*'))
    assert fake_win32.query is not None and fake_win32.query.closed


def test_iter_query_render_error_is_subscription_error_and_closes_handle(
        fake_win32: FakeWin32EvtLog) -> None:
    handle = FakeHandle(render_error=FakeWinError(13))
    fake_win32.batches = [[handle]]
    with pytest.raises(sysmon.SubscriptionError, match='EvtRender'):
        list(sysmon._iter_query('*'))
    assert handle.closed


def test_iter_query_skips_bad_xml_and_continues(fake_win32: FakeWin32EvtLog) -> None:
    bad, good = FakeHandle(xml='<Event><System>'), FakeHandle()
    fake_win32.batches = [[bad, good]]
    raws = list(sysmon._iter_query('*'))
    assert len(raws) == 1
    assert bad.closed and good.closed


def test_iter_query_channel_error_becomes_channel_unavailable(
        fake_win32: FakeWin32EvtLog) -> None:
    fake_win32.query_error = FakeWinError(15007)
    with pytest.raises(sysmon.ChannelUnavailableError, match='EvtQuery'):
        list(sysmon._iter_query('*'))


# ---------------------------------------------------------------- _read_batch

def test_read_batch_zero_cap_returns_empty() -> None:
    assert sysmon._read_batch([1], since=None, until=None,
                              after_record_id=0, cap=0) == {}


def test_read_batch_filters_and_dedupes(monkeypatch: pytest.MonkeyPatch) -> None:
    raws = [
        _raw(5, minutes=0),
        _raw(6, minutes=1),
        _raw(6, minutes=1),    # 同 record id 只保留一条
        _raw(4, minutes=0),    # <= after_record_id 被过滤
        _raw(7, minutes=10),   # 超过 until 被过滤
    ]
    seen = {}

    def fake_iter(xpath: str, **kwargs: Any) -> Iterator[RawEvent]:
        seen.update({'xpath': xpath, **kwargs})
        for raw in raws:
            yield raw

    monkeypatch.setattr(sysmon, '_iter_query', fake_iter)
    selected = sysmon._read_batch(
        [1], since=datetime(2026, 11, 28, 12, 0, 0),
        until=datetime(2026, 11, 28, 12, 5, 0),
        after_record_id=4, cap=10)
    assert sorted(selected) == [5, 6]
    assert selected[6].record_id == 6
    assert seen['reverse'] is True and seen['limit'] == 10
    assert 'EventID=1' in seen['xpath']


# ---------------------------------------------------------------- read_incremental

def test_read_incremental_validates_arguments() -> None:
    with pytest.raises(ValueError):
        sysmon.read_incremental(-1)
    with pytest.raises(ValueError):
        sysmon.read_incremental(0, max_records=0)


def test_read_incremental_sorts_and_pushes_watermark(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = {}

    def fake_iter(xpath: str, **kwargs: Any) -> Iterator[RawEvent]:
        captured.update({'xpath': xpath, **kwargs})
        yield _raw(9)
        yield _raw(8)

    monkeypatch.setattr(sysmon, '_iter_query', fake_iter)
    records = sysmon.read_incremental(7, include_image_load=True, max_records=5)
    assert [item.record_id for item in records] == [8, 9]
    assert 'EventRecordID>7' in captured['xpath']
    assert 'EventID=7' in captured['xpath']
    assert captured['reverse'] is False and captured['limit'] == 5


def test_current_max_record_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sysmon, '_iter_query', lambda *a, **k: iter([_raw(123)]))
    assert sysmon.current_max_record_id() == 123
    monkeypatch.setattr(sysmon, '_iter_query', lambda *a, **k: iter([]))
    assert sysmon.current_max_record_id() == 0


# ---------------------------------------------------------------- read_events

def test_read_events_batches_caps_and_merges(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: List[Dict[str, Any]] = []

    def fake_batch(ids: Any, **kwargs: Any) -> Dict[int, CollectedEvent]:
        calls.append({'ids': tuple(ids), **kwargs})
        if 11 in ids:
            return {3: _collected(3), 1: _collected(1)}
        return {2: _collected(2), 3: _collected(3, 10)}

    monkeypatch.setattr(sysmon, '_read_batch', fake_batch)
    result = sysmon.read_events(
        since=datetime(2026, 11, 28, 12, 0, 0),
        max_events=100, injection_max_events=10,
        include_image_load=False)
    assert [item.record_id for item in result] == [1, 2, 3]
    assert calls[0]['ids'] == sysmon.CORE_EVENT_IDS
    assert calls[0]['cap'] == 100
    assert calls[1]['ids'] == sysmon.INJECTION_EVENT_IDS
    assert calls[1]['cap'] == 10

    calls.clear()
    sysmon.read_events(include_image_load=True, incremental_max_events=50)
    assert calls[0]['cap'] == 50 and calls[1]['cap'] == 50
    assert 7 in calls[1]['ids']


# ---------------------------------------------------------------- subscribe

def test_subscribe_yields_event_then_closes(fake_win32: FakeWin32EvtLog) -> None:
    fake_win32.batches = [[FakeHandle()], []]
    events = list(sysmon.subscribe(stop_event=StopAfterOne(),
                                   poll_interval=0.001))
    assert len(events) == 1
    assert events[0].event.event_id == 1
    assert fake_win32.subscriptions[0].closed
    assert fake_win32.event.signals[0].closed  # type: ignore[attr-defined]
    assert fake_win32.subscribe_kwargs['ChannelPath'] == CHANNEL


def test_subscribe_validates_arguments() -> None:
    with pytest.raises(ValueError):
        list(sysmon.subscribe(batch_size=0))
    with pytest.raises(ValueError):
        list(sysmon.subscribe(poll_interval=0))


def test_subscribe_channel_error(fake_win32: FakeWin32EvtLog) -> None:
    fake_win32.subscribe_error = FakeWinError(15007)
    with pytest.raises(sysmon.ChannelUnavailableError, match='EvtSubscribe'):
        list(sysmon.subscribe(stop_event=StopAfterOne()))
    assert fake_win32.event.signals[0].closed  # type: ignore[attr-defined]


def test_subscribe_ignores_queue_drained_errors(fake_win32: FakeWin32EvtLog) -> None:
    fake_win32.batches = [FakeWinError(NO_MORE)]
    assert list(sysmon.subscribe(stop_event=StopAfterOne(), poll_interval=0.001)) == []
    fake_win32.batches = [FakeWinError(INVALID_OPERATION)]
    assert list(sysmon.subscribe(stop_event=StopAfterOne(), poll_interval=0.001)) == []


def test_subscribe_next_error_is_subscription_error(fake_win32: FakeWin32EvtLog) -> None:
    fake_win32.batches = [FakeWinError(5)]
    with pytest.raises(sysmon.SubscriptionError, match='EvtNext'):
        list(sysmon.subscribe(stop_event=StopAfterOne(), poll_interval=0.001))


def test_subscribe_render_error_and_bad_xml(fake_win32: FakeWin32EvtLog) -> None:
    fake_win32.batches = [[FakeHandle(render_error=FakeWinError(13))]]
    with pytest.raises(sysmon.SubscriptionError, match='EvtRender'):
        list(sysmon.subscribe(stop_event=StopAfterOne(), poll_interval=0.001))

    bad, good = FakeHandle(xml='<Event><System>'), FakeHandle()
    fake_win32.batches = [[bad, good], []]
    events = list(sysmon.subscribe(stop_event=StopAfterOne(), poll_interval=0.001))
    assert len(events) == 1


# ---------------------------------------------------------------- Watermark

def test_watermark_load_missing_file_returns_zero(tmp_path: Path) -> None:
    mark = sysmon.Watermark.load(tmp_path / 'nope.json')
    assert mark.last_record_id == 0
    assert mark.channel == CHANNEL


def test_watermark_load_valid(tmp_path: Path) -> None:
    path = tmp_path / 'wm.json'
    path.write_text(json.dumps({
        'channel': 'custom', 'last_record_id': 88,
        'updated_at': '2026-11-28T12:00:00'}), encoding='utf-8')
    mark = sysmon.Watermark.load(path)
    assert mark.channel == 'custom'
    assert mark.last_record_id == 88
    assert mark.updated_at == '2026-11-28T12:00:00'


@pytest.mark.parametrize('payload', [
    '{not json',
    '[]',
    '{"last_record_id": "abc"}',
    '{"last_record_id": -1}',
])
def test_watermark_load_corrupt_raises(tmp_path: Path, payload: str) -> None:
    path = tmp_path / 'wm.json'
    path.write_text(payload, encoding='utf-8')
    with pytest.raises(sysmon.WatermarkError):
        sysmon.Watermark.load(path)


def test_watermark_save_round_trip(tmp_path: Path) -> None:
    path = tmp_path / 'sub' / 'wm.json'
    mark = sysmon.Watermark(path=path, last_record_id=7)
    mark.save()
    assert path.is_file()
    loaded = sysmon.Watermark.load(path)
    assert loaded.last_record_id == 7
    assert mark.updated_at


def test_watermark_save_failure_raises(tmp_path: Path) -> None:
    directory = tmp_path / 'as-dir'
    directory.mkdir()
    mark = sysmon.Watermark(path=directory, last_record_id=1)
    with pytest.raises(sysmon.WatermarkError):
        mark.save()


# ---------------------------------------------------------------- follow

def test_follow_initialises_watermark_and_yields(monkeypatch: pytest.MonkeyPatch,
                                                 tmp_path: Path) -> None:
    saved: List[int] = []

    class FakeMark:
        def __init__(self) -> None:
            self.last_record_id = 0

        def save(self) -> None:
            saved.append(self.last_record_id)

    fake_mark = FakeMark()
    monkeypatch.setattr(sysmon.Watermark, 'load', classmethod(
        lambda cls, path: fake_mark))
    monkeypatch.setattr(sysmon, 'current_max_record_id', lambda: 50)
    calls = {'n': 0}

    def fake_incremental(after: int, **kwargs: Any) -> List[CollectedEvent]:
        calls['n'] += 1
        if calls['n'] == 1:
            return [_collected(51), _collected(52)]
        return []

    monkeypatch.setattr(sysmon, 'read_incremental', fake_incremental)
    events = list(sysmon.follow(stop_event=StopAfterOne(), poll_seconds=0.001,
                                watermark_path=tmp_path / 'wm.json'))
    assert [item.record_id for item in events] == [51, 52]
    assert fake_mark.last_record_id == 52
    assert saved[0] == 50 and saved[-1] == 52


def test_follow_rejects_bad_poll_interval() -> None:
    with pytest.raises(ValueError):
        list(sysmon.follow(poll_seconds=0))


# ---------------------------------------------------------------- CLI

def test_probe_required_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sysmon, '_iter_query',
                        lambda xpath, **kwargs: iter([_raw(1), _raw(2)]))
    result = sysmon._probe_required_ids(10)
    assert result['required_event_ids'] == list(sysmon.REQUIRED_EVENT_IDS)
    assert set(result['counts'].values()) == {2}
    with pytest.raises(ValueError):
        sysmon._probe_required_ids(0)


def test_main_probe(capsys: pytest.CaptureFixture[str],
                    monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sysmon, '_probe_required_ids',
                        lambda limit: {'required_event_ids': [1], 'counts': {'1': 3}})
    assert sysmon.main(['--probe', '--probe-limit', '5']) == 0
    printed = json.loads(capsys.readouterr().out.strip())
    assert printed['counts'] == {'1': 3}


def test_main_once_writes_jsonl_and_stats(tmp_path: Path,
                                          capsys: pytest.CaptureFixture[str],
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sysmon, 'read_events',
                        lambda **kwargs: [_collected(1, 1), _collected(2, 10)])
    sink = tmp_path / 'out' / 'events.jsonl'
    assert sysmon.main(['--once', '--stats', '--jsonl', str(sink),
                        '--minutes', '1']) == 0
    lines = sink.read_text(encoding='utf-8').splitlines()
    assert len(lines) == 2
    summary = json.loads(capsys.readouterr().out.strip())
    assert summary['collected'] == 2
    assert summary['by_event_id'] == {'1': 1, '10': 1}
    assert 7 in summary['missing_required_event_ids']


def test_main_subscribe_and_follow_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_subscribe(**kwargs: Any) -> Iterator[CollectedEvent]:
        yield _collected(1, 1)

    def fake_follow(**kwargs: Any) -> Iterator[CollectedEvent]:
        yield _collected(2, 3)

    monkeypatch.setattr(sysmon, 'subscribe', fake_subscribe)
    monkeypatch.setattr(sysmon, 'follow', fake_follow)
    assert sysmon.main(['--subscribe', '--seconds', '5']) == 0
    assert sysmon.main(['--follow', '--seconds', '5']) == 0


def test_main_collector_error_returns_2(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(**kwargs: Any) -> List[CollectedEvent]:
        raise sysmon.ChannelUnavailableError('channel down')

    monkeypatch.setattr(sysmon, 'read_events', boom)
    assert sysmon.main(['--once']) == 2


def test_package_entrypoint_delegates_to_main(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sysmon, 'main', lambda argv=None: 7)
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module('collector.__main__', run_name='__main__')
    assert excinfo.value.code == 7
