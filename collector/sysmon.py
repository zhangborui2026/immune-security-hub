# -*- coding: utf-8 -*-
"""Sysmon 事件通道采集器：实时订阅 + 按 ``EventRecordID`` 增量读取。

设计约束（与 PowerShell 版 ``Sysmon-Collector.ps1`` 对齐）：

  · **事件 ID 单一来源**：核心 ``CORE_EVENT_IDS``（1/3/11/13/22）与注入类
    ``INJECTION_EVENT_IDS``（8/10/25）分两批查询、各自限额，避免高频
    ProcessAccess(10) 挤占进程/网络事件配额——PS 版 ``Get-AegisEventBatch``
    的同一理由。历史坑：``-Once`` 曾漏订 8/10/25，导致 R17–R19 永久不可达；
    本模块在 ``REQUIRED_EVENT_IDS`` 中固化“必须能读到的 8 类事件”，
    契约测试会断言查询覆盖全部 8 类。
  · **ImageLoad(7)** 默认关闭，``include_image_load=True`` 才订阅；与 PS
    ``-IncludeImageLoad`` 一致。
  · **Session 0**：实时订阅用 ``EvtSubscribe`` 的**拉取式**句柄（``Callback=None``，
    不依赖窗口消息循环），以短间隔 ``EvtNext`` 排空订阅队列，因此可在
    Windows 服务（Session 0）上下文运行。
  · **异常**：通道缺失/无权限抛 :class:`ChannelUnavailableError`；订阅或查询
    运行期错误抛 :class:`SubscriptionError`；单条坏事件记 WARNING 后跳过；
    水位文件损坏抛 :class:`WatermarkError`（不静默回退到 0，避免重复消费或漏读）。
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Generator, Iterator, List, NoReturn, Optional, Sequence, Tuple

from .models import TIMESTAMP_FORMAT, NormalizedEvent
from .normalize import CollectorParseError, RawEvent, normalize_event_data, parse_event_xml

LOGGER = logging.getLogger('collector.sysmon')

#: Sysmon 操作通道（与 PS ``$script:Channel`` 一致）。
CHANNEL = 'Microsoft-Windows-Sysmon/Operational'

#: 核心事件（PS ``$script:CoreEventIds``）：进程 / 网络 / 落盘 / 注册表 / DNS。
CORE_EVENT_IDS: Tuple[int, ...] = (1, 3, 11, 13, 22)
#: 注入类事件（PS ``$script:InjectionEventIds``）：CreateRemoteThread / ProcessAccess / ProcessTampering。
INJECTION_EVENT_IDS: Tuple[int, ...] = (8, 10, 25)
#: ImageLoad（PS ``$script:ImageLoadEventId``），事件量极大，默认不采集。
IMAGE_LOAD_EVENT_ID = 7

#: 采集层必须能读到的 8 类事件（验收项；22 属核心批次，不在此列）。
REQUIRED_EVENT_IDS: Tuple[int, ...] = (1, 3, 7, 8, 10, 11, 13, 25)

#: PS ``Get-AegisEventBatch`` 的默认限额。
DEFAULT_MAX_EVENTS = 2000
DEFAULT_INJECTION_MAX_EVENTS = 500
DEFAULT_INCREMENTAL_MAX_EVENTS = 200

#: 水位文件默认路径（可用环境变量覆盖；运行时状态，不属于仓库内容）。
DEFAULT_WATERMARK_PATH = Path(
    os.environ.get('AEGIS_COLLECTOR_WATERMARK', r'C:\Logs\aegis-collector-watermark.json')
)

_WIN32_IMPORT_ERROR: Optional[BaseException] = None
try:  # pywin32 只在 Windows 上可用；缺失时给出明确错误而不是 ImportError 栈。
    import pywintypes  # type: ignore[import-untyped]  # pywin32 无官方类型存根
    import win32event  # type: ignore[import-untyped]  # pywin32 无官方类型存根
    import win32evtlog  # type: ignore[import-untyped]  # pywin32 无官方类型存根
    import winerror  # type: ignore[import-untyped]  # pywin32 无官方类型存根
except ImportError as exc:  # pragma: no cover - 非 Windows 平台
    winerror = None  # type: ignore[assignment]
    pywintypes = None  # type: ignore[assignment]
    win32event = None  # type: ignore[assignment]
    win32evtlog = None  # type: ignore[assignment]
    _WIN32_IMPORT_ERROR = exc


class CollectorError(RuntimeError):
    """采集层错误的基类。"""


class ChannelUnavailableError(CollectorError):
    """Sysmon 通道不存在、不可读或无权限。"""


class SubscriptionError(CollectorError):
    """订阅 / 查询 / 拉取事件过程中的运行期错误。"""


class WatermarkError(CollectorError):
    """水位文件损坏或不可写。"""


@dataclass(frozen=True)
class CollectedEvent:
    """带采集元数据的规范化事件。

    ``record_id`` 是事件日志的 ``EventRecordID``（PS ``$rec.RecordId``），
    属于采集层元数据，**不属于** ``ConvertFrom-SysmonEventData`` 的字段契约，
    因此不出现在 :meth:`NormalizedEvent.to_ps_dict` 的键集合里。
    """

    record_id: int
    event: NormalizedEvent


# ---------------------------------------------------------------- 内部工具
def _require_win32() -> None:
    """确认 pywin32 可用，否则抛 :class:`CollectorError`。"""
    if _WIN32_IMPORT_ERROR is not None:
        raise CollectorError(
            'pywin32 不可用（%s）；请安装：python -m pip install pywin32' % _WIN32_IMPORT_ERROR
        )


def _winerror_of(exc: BaseException) -> int:
    """从 ``pywintypes.error`` 提取 Windows 错误码（拿不到时返回 -1）。"""
    return int(getattr(exc, 'winerror', -1))


def _raise_channel_error(action: str, exc: BaseException) -> NoReturn:
    """把通道层异常转成带排查提示的 :class:`ChannelUnavailableError`。"""
    code = _winerror_of(exc)
    raise ChannelUnavailableError(
        '%s 失败（%s，winerror=%s）。排查：1) Get-Service Sysmon64 是否 Running；'
        '2) wevtutil gl "%s" 是否存在；3) 进程是否有管理员权限或 Event Log Readers 组权限。'
        % (action, exc, code, CHANNEL)
    ) from exc


def event_ids(include_image_load: bool = False) -> Tuple[int, ...]:
    """返回本采集器会读取的全部事件 ID（升序）。

    :param include_image_load: 是否包含 ImageLoad(7)。
    """
    ids: Tuple[int, ...] = CORE_EVENT_IDS + INJECTION_EVENT_IDS
    if include_image_load:
        ids = (*ids, IMAGE_LOAD_EVENT_ID)
    return tuple(sorted(set(ids)))


def _utc_xpath(moment: datetime) -> str:
    """把时间转成事件日志 XPath 使用的 UTC 文本（``YYYY-MM-DDTHH:MM:SS.mmmZ``）。"""
    if moment.tzinfo is None:
        aware = moment.astimezone()
    else:
        aware = moment
    return aware.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')


def build_xpath_query(
    ids: Sequence[int],
    since: Optional[datetime] = None,
    after_record_id: int = 0,
) -> str:
    """构造事件日志 XPath 查询。

    :param ids: 事件 ID 集合（空集合会抛 ``ValueError``）
    :param since: 起始时间（含）；``None`` 表示不限
    :param after_record_id: ``EventRecordID`` 下限（**不含**）；仅增量查询使用，
        与 PS ``Get-AegisEventBatch`` 的“取完再过滤”语义不同（见 :func:`read_events`）
    """
    id_list = sorted({int(i) for i in ids})
    if not id_list:
        raise ValueError('事件 ID 集合为空，无法构造查询')
    clauses = ['(%s)' % ' or '.join('EventID=%d' % i for i in id_list)]
    if since is not None:
        clauses.append("TimeCreated[@SystemTime>='%s']" % _utc_xpath(since))
    if after_record_id > 0:
        clauses.append('EventRecordID>%d' % int(after_record_id))
    return '*[System[%s]]' % ' and '.join(clauses)


def _to_collected(raw: RawEvent) -> CollectedEvent:
    """``RawEvent`` → 规范化 + 采集元数据。"""
    return CollectedEvent(
        record_id=raw.record_id,
        event=normalize_event_data(raw.data, raw.time_created, raw.event_id),
    )


def _iter_query(
    xpath: str,
    *,
    reverse: bool = False,
    limit: Optional[int] = None,
    batch_size: int = 200,
) -> Iterator[RawEvent]:
    """执行 ``EvtQuery`` 并按需读取事件，逐条解析为 :class:`RawEvent`。

    :param reverse: ``True`` 时按记录号**从新到旧**读取（对齐 ``Get-WinEvent -MaxEvents``）
    :param limit: 最多读取多少条（``None`` 不限）
    """
    _require_win32()
    flags = win32evtlog.EvtQueryChannelPath
    if reverse:
        flags |= win32evtlog.EvtQueryReverseDirection
    try:
        query = win32evtlog.EvtQuery(CHANNEL, flags, xpath)
    except pywintypes.error as exc:
        _raise_channel_error('EvtQuery(%s)' % CHANNEL, exc)

    read = 0
    try:
        while limit is None or read < limit:
            want = batch_size if limit is None else min(batch_size, limit - read)
            if want <= 0:
                break
            try:
                handles = win32evtlog.EvtNext(query, want, 0)
            except pywintypes.error as exc:
                if _winerror_of(exc) == winerror.ERROR_NO_MORE_ITEMS:
                    break
                raise SubscriptionError(
                    'EvtNext 读取失败（winerror=%s）：%s' % (_winerror_of(exc), exc)
                ) from exc
            if not handles:
                break
            for handle in handles:
                try:
                    try:
                        xml_text = win32evtlog.EvtRender(handle, win32evtlog.EvtRenderEventXml)
                    except pywintypes.error as exc:
                        raise SubscriptionError(
                            'EvtRender 失败（winerror=%s）：%s' % (_winerror_of(exc), exc)
                        ) from exc
                finally:
                    handle.Close()
                read += 1
                try:
                    yield parse_event_xml(xml_text)
                except CollectorParseError as exc:
                    LOGGER.warning('跳过无法解析的事件记录：%s', exc)
    finally:
        query.Close()


def _read_batch(
    ids: Sequence[int],
    *,
    since: Optional[datetime],
    until: Optional[datetime],
    after_record_id: int,
    cap: int,
) -> Dict[int, CollectedEvent]:
    """读取一个批次（对应 PS ``Get-AegisEventBatch`` 内的一次 ``Get-WinEvent``）。

    ``until`` 在**取完最新 cap 条之后**过滤，与 PS 侧“先取后按时间过滤”的口径一致。
    """
    if cap <= 0:
        return {}
    xpath = build_xpath_query(ids, since=since)
    selected: Dict[int, CollectedEvent] = {}
    for raw in _iter_query(xpath, reverse=True, limit=cap):
        if after_record_id > 0 and raw.record_id <= after_record_id:
            continue
        if until is not None and raw.time_created > until:
            continue
        selected.setdefault(raw.record_id, _to_collected(raw))
    return selected


# ---------------------------------------------------------------- 增量读取
def read_incremental(
    after_record_id: int,
    *,
    include_image_load: bool = False,
    max_records: int = 5000,
    batch_size: int = 200,
) -> List[CollectedEvent]:
    """按 ``EventRecordID`` **断点续读**：返回记录号严格大于水位的全部匹配事件。

    与 :func:`read_events` 的区别：这里把 ``EventRecordID > 水位`` 下推到 XPath，
    且按从旧到新读取，因此不会因限额而丢事件（除非超过 ``max_records``，
    调用方应据返回值继续轮询）。返回列表按记录号升序。

    :raises ChannelUnavailableError: 通道不可读
    :raises ValueError: ``after_record_id`` 为负或 ``max_records`` 非正
    """
    if after_record_id < 0:
        raise ValueError('after_record_id 不能为负：%d' % after_record_id)
    if max_records <= 0:
        raise ValueError('max_records 必须为正：%d' % max_records)
    xpath = build_xpath_query(event_ids(include_image_load), after_record_id=after_record_id)
    records = [_to_collected(raw) for raw in _iter_query(xpath, reverse=False, limit=max_records,
                                                         batch_size=batch_size)]
    records.sort(key=lambda item: item.record_id)
    return records


def current_max_record_id() -> int:
    """返回通道当前最大 ``EventRecordID``；通道为空或无事件时返回 0。"""
    for raw in _iter_query('*', reverse=True, limit=1):
        return raw.record_id
    return 0


# ---------------------------------------------------------------- PS 兼容批量读取
def read_events(
    *,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    after_record_id: int = 0,
    include_image_load: bool = False,
    max_events: int = DEFAULT_MAX_EVENTS,
    injection_max_events: int = DEFAULT_INJECTION_MAX_EVENTS,
    incremental_max_events: int = DEFAULT_INCREMENTAL_MAX_EVENTS,
) -> List[CollectedEvent]:
    """按 PS ``Get-AegisEventBatch`` 的口径批量读取事件（供双跑对比使用）。

    语义逐项对齐 PS：

    · 核心批次（1/3/11/13/22）与注入批次（8/10/25[+7]）**分两次查询、各自限额**；
    · 每批取**最新的** ``cap`` 条（等价 ``Get-WinEvent -MaxEvents``），再执行
      ``RecordId <= after_record_id`` / ``time_created > until`` 过滤（PS 也是**先取后过滤**，
      因此水位落后过多时会跳事件——这是 PS 现有语义，本函数如实复刻）；
    · 合并后按 ``RecordId`` 升序去重。

    :param since: 时间窗起点（含）；``None`` 表示不按时间过滤
    :param until: 时间窗终点（含，**取完 cap 条之后再过滤**，用于双跑固定闭区间；
        ``None`` 表示不限）
    :param after_record_id: 增量水位（不含）；0 表示不按记录号过滤
    :param include_image_load: 是否采集 ImageLoad(7)
    """
    core_cap = max_events if since is not None else incremental_max_events
    injection_cap = injection_max_events if since is not None else incremental_max_events
    injection_ids: Tuple[int, ...] = INJECTION_EVENT_IDS
    if include_image_load:
        injection_ids = (*injection_ids, IMAGE_LOAD_EVENT_ID)

    merged: Dict[int, CollectedEvent] = {}
    batches: Tuple[Tuple[Sequence[int], int], ...] = (
        (CORE_EVENT_IDS, core_cap),
        (injection_ids, injection_cap),
    )
    for ids, cap in batches:
        merged.update(
            _read_batch(
                ids,
                since=since,
                until=until,
                after_record_id=after_record_id,
                cap=cap,
            )
        )
    return [merged[record_id] for record_id in sorted(merged)]


# ---------------------------------------------------------------- 实时订阅
def subscribe(
    *,
    include_image_load: bool = False,
    stop_event: Optional[threading.Event] = None,
    batch_size: int = 64,
    poll_interval: float = 0.25,
) -> Generator[CollectedEvent, None, None]:
    """实时订阅通道中的**新事件**（``EvtSubscribeToFutureEvents``）。

    实现要点：``EvtSubscribe`` 采用 ``Callback=None`` 的拉取式订阅句柄，自建
    Windows 信号事件后以短间隔 ``EvtNext`` 排空队列；不创建窗口/消息循环，
    因此可在 Session 0（服务）下运行。

    :param include_image_load: 是否订阅 ImageLoad(7)
    :param stop_event: 置位后优雅结束；``None`` 时只能通过 generator ``close()`` 停止
    :param batch_size: 单次 ``EvtNext`` 最多取多少条
    :param poll_interval: 排空队列的间隔（秒），决定最大投递延迟
    :raises ChannelUnavailableError: 通道不存在或无权限
    :raises SubscriptionError: 订阅句柄读写异常
    """
    _require_win32()
    if batch_size <= 0:
        raise ValueError('batch_size 必须为正：%d' % batch_size)
    if poll_interval <= 0:
        raise ValueError('poll_interval 必须为正：%r' % poll_interval)

    stop = stop_event or threading.Event()
    ids = event_ids(include_image_load)
    xpath = build_xpath_query(ids)
    signal_event = win32event.CreateEvent(None, 0, 0, None)
    subscription = None
    try:
        try:
            subscription = win32evtlog.EvtSubscribe(
                ChannelPath=CHANNEL,
                Flags=win32evtlog.EvtSubscribeToFutureEvents,
                SignalEvent=signal_event,
                Query=xpath,
            )
        except pywintypes.error as exc:
            _raise_channel_error('EvtSubscribe(%s)' % CHANNEL, exc)

        while not stop.is_set():
            # 轮询订阅队列：pywin32 的 EvtSubscribe 在本机实测不会点亮 SignalEvent
            # （等待超时后 EvtNext 仍能取到事件），因此以短间隔主动排空队列；
            # 数据源仍是 EvtSubscribe 的实时订阅句柄，不是重新查询事件日志。
            stop.wait(poll_interval)
            while True:
                try:
                    handles = win32evtlog.EvtNext(subscription, batch_size, 0)
                except pywintypes.error as exc:
                    code = _winerror_of(exc)
                    # 队列排空时的正常返回：NO_MORE_ITEMS，以及订阅句柄空队列偶发的
                    # ERROR_INVALID_OPERATION(4317)；仅记 debug，不当作故障。
                    if code in (winerror.ERROR_NO_MORE_ITEMS, winerror.ERROR_INVALID_OPERATION):
                        LOGGER.debug('订阅排空（winerror=%s）', code)
                        break
                    raise SubscriptionError(
                        'EvtNext(订阅) 读取失败（winerror=%s）：%s' % (code, exc)
                    ) from exc
                if not handles:
                    break
                for handle in handles:
                    try:
                        try:
                            xml_text = win32evtlog.EvtRender(
                                handle, win32evtlog.EvtRenderEventXml
                            )
                        except pywintypes.error as exc:
                            raise SubscriptionError(
                                'EvtRender(订阅) 失败（winerror=%s）：%s'
                                % (_winerror_of(exc), exc)
                            ) from exc
                    finally:
                        handle.Close()
                    try:
                        raw = parse_event_xml(xml_text)
                    except CollectorParseError as exc:
                        LOGGER.warning('跳过无法解析的订阅事件：%s', exc)
                        continue
                    yield _to_collected(raw)
    finally:
        if subscription is not None:
            subscription.Close()
        signal_event.Close()


# ---------------------------------------------------------------- 断点水位
@dataclass
class Watermark:
    """增量水位（落盘为 JSON），用于 ``follow`` 的断点续读。

    文件结构::

        {"channel": "Microsoft-Windows-Sysmon/Operational",
         "last_record_id": 123456, "updated_at": "2026-11-28T13:20:00"}
    """

    path: Path
    channel: str = CHANNEL
    last_record_id: int = 0
    updated_at: str = ''

    @classmethod
    def load(cls, path: Path | str) -> Watermark:
        """读取水位文件；文件不存在返回水位 0，损坏抛 :class:`WatermarkError`。"""
        watermark_path = Path(path)
        if not watermark_path.exists():
            LOGGER.info('水位文件不存在，从 0 开始：%s', watermark_path)
            return cls(path=watermark_path)
        try:
            raw = json.loads(watermark_path.read_text(encoding='utf-8-sig'))
        except (OSError, ValueError) as exc:
            raise WatermarkError('水位文件不可读或 JSON 损坏：%s（%s）' % (watermark_path, exc)) from exc
        if not isinstance(raw, dict):
            raise WatermarkError('水位文件根节点不是对象：%s' % watermark_path)
        try:
            last_record_id = int(raw.get('last_record_id', 0))
        except (TypeError, ValueError) as exc:
            raise WatermarkError(
                '水位文件 last_record_id 非法：%r（%s）' % (raw.get('last_record_id'), watermark_path)
            ) from exc
        if last_record_id < 0:
            raise WatermarkError('水位文件 last_record_id 为负数：%d' % last_record_id)
        return cls(
            path=watermark_path,
            channel=str(raw.get('channel') or CHANNEL),
            last_record_id=last_record_id,
            updated_at=str(raw.get('updated_at') or ''),
        )

    def save(self) -> None:
        """原子写入水位文件（同目录临时文件 + ``os.replace``）。

        :raises WatermarkError: 目录或文件不可写
        """
        payload: Dict[str, Any] = {
            'channel': self.channel,
            'last_record_id': int(self.last_record_id),
            'updated_at': datetime.now().strftime(TIMESTAMP_FORMAT),
        }
        self.updated_at = payload['updated_at']
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temp_path = self.path.with_name(self.path.name + '.tmp')
            temp_path.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8'
            )
            os.replace(str(temp_path), str(self.path))
        except OSError as exc:
            raise WatermarkError('水位文件写入失败：%s（%s）' % (self.path, exc)) from exc


# ---------------------------------------------------------------- 增量跟随
def follow(
    *,
    include_image_load: bool = False,
    stop_event: Optional[threading.Event] = None,
    poll_seconds: float = 2.0,
    watermark_path: Path | str = DEFAULT_WATERMARK_PATH,
    max_records: int = 5000,
) -> Generator[CollectedEvent, None, None]:
    """增量跟随：按 ``EventRecordID`` 水位轮询 + 水位落盘，断点续读。

    与 PS ``Invoke-Follow`` 一致：水位文件不存在时以通道当前最大记录号初始化
    （跳过历史积压），之后每轮读取水位之后的新事件并推进水位。

    :param include_image_load: 是否采集 ImageLoad(7)
    :param stop_event: 置位后优雅结束
    :param poll_seconds: 轮询间隔（秒）
    :param watermark_path: 水位文件路径
    :param max_records: 单轮最多读取的记录数（超出时水位只推进到已读位置，下轮继续）
    """
    if poll_seconds <= 0:
        raise ValueError('poll_seconds 必须为正：%r' % poll_seconds)
    stop = stop_event or threading.Event()
    mark = Watermark.load(watermark_path)
    if mark.last_record_id <= 0:
        mark.last_record_id = current_max_record_id()
        mark.save()
        LOGGER.info('初始化增量水位：%d（跳过历史积压，与 PS -Follow 一致）', mark.last_record_id)

    while not stop.is_set():
        records = read_incremental(
            mark.last_record_id,
            include_image_load=include_image_load,
            max_records=max_records,
        )
        if records:
            for collected in records:
                mark.last_record_id = max(mark.last_record_id, collected.record_id)
                yield collected
            mark.save()
        stop.wait(poll_seconds)


# ---------------------------------------------------------------- CLI
def _build_arg_parser() -> argparse.ArgumentParser:
    """构造命令行参数解析器（供服务/计划任务直接调用）。"""
    parser = argparse.ArgumentParser(
        prog='python -m collector.sysmon',
        description='Sysmon 采集层：实时订阅 / 按 EventRecordID 增量读取',
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--once', action='store_true', help='按时间窗读取一次后退出（默认）')
    mode.add_argument('--follow', action='store_true', help='按水位增量跟随（断点续读）')
    mode.add_argument('--subscribe', action='store_true', help='实时订阅新事件')
    parser.add_argument('--minutes', type=float, default=5.0, help='--once 的时间窗分钟数（默认 5）')
    parser.add_argument('--include-image-load', action='store_true', help='采集 ImageLoad(7)')
    parser.add_argument('--watermark', default=str(DEFAULT_WATERMARK_PATH), help='水位文件路径')
    parser.add_argument('--max-events', type=int, default=DEFAULT_MAX_EVENTS, help='核心批次限额')
    parser.add_argument('--injection-max-events', type=int, default=DEFAULT_INJECTION_MAX_EVENTS,
                        help='注入批次限额')
    parser.add_argument('--seconds', type=float, default=0.0,
                        help='--follow/--subscribe 的运行秒数（0 表示直到 Ctrl+C）')
    parser.add_argument('--jsonl', default='', help='把规范化事件写入 JSONL 文件')
    parser.add_argument('--stats', action='store_true', help='向 stdout 输出 JSON 统计')
    parser.add_argument('--probe', action='store_true',
                        help='逐 ID 探测通道可读量（整段通道，每 ID 最多 --probe-limit 条）后退出')
    parser.add_argument('--probe-limit', type=int, default=100000,
                        help='--probe 时每个事件 ID 最多读取多少条（默认 100000）')
    return parser


def _probe_required_ids(limit: int) -> Dict[str, Any]:
    """逐个 ``REQUIRED_EVENT_IDS`` 查询整段通道，返回每个 ID 实际读到的条数。"""
    if limit <= 0:
        raise ValueError('probe limit 必须为正：%d' % limit)
    counts: Dict[str, int] = {}
    for event_id in REQUIRED_EVENT_IDS:
        counts[str(event_id)] = sum(
            1 for _ in _iter_query(build_xpath_query([event_id]), limit=limit)
        )
    return {'required_event_ids': list(REQUIRED_EVENT_IDS), 'counts': counts}


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI 入口，返回退出码。"""
    args = _build_arg_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    stop = threading.Event()
    collected_count = 0
    by_event_id: Dict[int, int] = {}
    sink = None
    timer: Optional[threading.Timer] = None

    try:
        if args.probe:
            print(json.dumps(_probe_required_ids(args.probe_limit), ensure_ascii=False))
            return 0
        if args.jsonl:
            sink_path = Path(args.jsonl)
            sink_path.parent.mkdir(parents=True, exist_ok=True)
            sink = sink_path.open('a', encoding='utf-8')

        if args.subscribe or args.follow:
            stream: Generator[CollectedEvent, None, None]
            if args.subscribe:
                stream = subscribe(include_image_load=args.include_image_load, stop_event=stop)
            else:
                stream = follow(include_image_load=args.include_image_load, stop_event=stop,
                                watermark_path=args.watermark)
            if args.seconds > 0:
                # 用定时器置位 stop：即使窗口内没有任何事件，--seconds 也能按时结束。
                timer = threading.Timer(args.seconds, stop.set)
                timer.daemon = True
                timer.start()
            try:
                for collected in stream:
                    collected_count += 1
                    by_event_id[collected.event.event_id] = (
                        by_event_id.get(collected.event.event_id, 0) + 1
                    )
                    if sink is not None:
                        sink.write(json.dumps(collected.event.to_ps_dict(), ensure_ascii=False) + '\n')
            finally:
                stream.close()
        else:
            since = datetime.now() - timedelta(minutes=args.minutes)
            records = read_events(
                since=since,
                include_image_load=args.include_image_load,
                max_events=args.max_events,
                injection_max_events=args.injection_max_events,
            )
            for collected in records:
                collected_count += 1
                by_event_id[collected.event.event_id] = by_event_id.get(collected.event.event_id, 0) + 1
                if sink is not None:
                    sink.write(json.dumps(collected.event.to_ps_dict(), ensure_ascii=False) + '\n')

        missing = [event_id for event_id in REQUIRED_EVENT_IDS if event_id not in by_event_id]
        summary = {
            'collected': collected_count,
            'by_event_id': {str(key): value for key, value in sorted(by_event_id.items())},
            'required_event_ids': list(REQUIRED_EVENT_IDS),
            'missing_required_event_ids': missing,
            'include_image_load': bool(args.include_image_load),
        }
        if args.stats:
            print(json.dumps(summary, ensure_ascii=False))
        else:
            LOGGER.info('采集完成：%s', json.dumps(summary, ensure_ascii=False))
        return 0
    except CollectorError as exc:
        LOGGER.error('采集失败：%s', exc)
        return 2
    finally:
        if timer is not None:
            timer.cancel()
        if sink is not None:
            sink.close()


if __name__ == '__main__':  # pragma: no cover - CLI
    sys.exit(main())
