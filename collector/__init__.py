# -*- coding: utf-8 -*-
"""Aegis-Immune v2 采集层（S1）：Sysmon 事件 → 规范化事件。

模块划分：
  · :mod:`collector.models`    —— 规范化事件契约（与 PS 版 ``ConvertFrom-SysmonEventData`` 逐字段对齐）
  · :mod:`collector.normalize` —— Sysmon 事件 XML → 规范化事件（纯函数，无 I/O）
  · :mod:`collector.sysmon`    —— 通道 I/O：实时订阅、按 EventRecordID 增量读取、水位落盘

用法（服务 / Session 0 同样适用）::

    from collector.sysmon import read_events, subscribe, follow

    for collected in read_events(since=datetime.now() - timedelta(minutes=5)):
        print(collected.event.to_ps_dict())
"""
from __future__ import annotations

from .models import (
    COMMANDLINE_STORE_LIMIT,
    COMMANDLINE_TRUNCATION_MARKER,
    PS_FIELD_ORDER,
    TIMESTAMP_FORMAT,
    NormalizedEvent,
)
from .normalize import (
    CollectorParseError,
    RawEvent,
    normalize_event_data,
    parse_event_xml,
)
from .sysmon import (
    CHANNEL,
    CORE_EVENT_IDS,
    IMAGE_LOAD_EVENT_ID,
    INJECTION_EVENT_IDS,
    REQUIRED_EVENT_IDS,
    ChannelUnavailableError,
    CollectedEvent,
    CollectorError,
    SubscriptionError,
    Watermark,
    WatermarkError,
    build_xpath_query,
    current_max_record_id,
    event_ids,
    follow,
    read_events,
    read_incremental,
    subscribe,
)

__all__ = [
    'CHANNEL',
    'CORE_EVENT_IDS',
    'COMMANDLINE_STORE_LIMIT',
    'COMMANDLINE_TRUNCATION_MARKER',
    'IMAGE_LOAD_EVENT_ID',
    'INJECTION_EVENT_IDS',
    'PS_FIELD_ORDER',
    'REQUIRED_EVENT_IDS',
    'TIMESTAMP_FORMAT',
    'ChannelUnavailableError',
    'CollectedEvent',
    'CollectorError',
    'CollectorParseError',
    'NormalizedEvent',
    'RawEvent',
    'SubscriptionError',
    'Watermark',
    'WatermarkError',
    'build_xpath_query',
    'current_max_record_id',
    'event_ids',
    'follow',
    'normalize_event_data',
    'parse_event_xml',
    'read_events',
    'read_incremental',
    'subscribe',
]
