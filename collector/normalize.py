# -*- coding: utf-8 -*-
"""Sysmon 事件 XML → :class:`collector.models.NormalizedEvent`（纯函数，无 I/O）。

对标 ``computer/Sysmon-Collector.ps1``：

  · ``ConvertFrom-SysmonEvent``（第 475 行）—— 从 ``EventRecord`` 取 XML、把
    ``EventData/Data`` 拍平成 ``@{ Name = '#text' }``，再交给纯函数；
  · ``ConvertFrom-SysmonEventData``（第 536 行）—— 纯函数，本模块的输出契约。

**时间**：事件 XML 的 ``System/TimeCreated@SystemTime`` 是 UTC；PS 侧经
``EventRecord.TimeCreated`` 得到本地时间。这里解析 UTC 后转本地 naive
``datetime``，格式化后与 PS ``ToString('yyyy-MM-ddTHH:mm:ss')`` 一致。

**异常**：任何结构性问题抛 :class:`CollectorParseError`（带上下文），
绝不静默返回半成品；调用方（:mod:`collector.sysmon`）对单条坏记录记日志后跳过。
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Mapping, Optional

from .models import (
    COMMANDLINE_STORE_LIMIT,
    COMMANDLINE_TRUNCATION_MARKER,
    NormalizedEvent,
)

#: Windows 事件 XML 的命名空间；解析时用 ``{*}`` 通配，兼容不带命名空间的输入。
WINDOWS_EVENT_NS = 'http://schemas.microsoft.com/win/2004/08/events/event'

_SYSTEM_TIME_RE = re.compile(
    r'^(?P<date>\d{4}-\d{2}-\d{2})T(?P<time>\d{2}:\d{2}:\d{2})'
    r'(?:\.(?P<frac>\d+))?(?P<tz>Z|[+-]\d{2}:\d{2})?$'
)


class CollectorParseError(ValueError):
    """事件 XML 结构不合法 / 关键字段缺失。"""


@dataclass(frozen=True)
class RawEvent:
    """一条事件日志记录的 XML 层要素（尚未做 PS 字段投影）。

    ``record_id`` 在实时/增量日志记录中必然存在；离线回放 XML（如
    ``tests/fixtures/sysmon-evasion-cases.xml``）可能不带，此时为 0。
    """

    record_id: int
    event_id: int
    time_created: datetime
    data: Mapping[str, str]


def _local_name(tag: str) -> str:
    """去掉命名空间，返回本地标签名。"""
    return str(tag or '').rsplit('}', 1)[-1]


def _find(parent: Optional[ET.Element], name: str) -> Optional[ET.Element]:
    """按本地名查找第一个直接子元素（忽略并兼容任意命名空间）。"""
    if parent is None:
        return None
    for child in parent:
        if _local_name(child.tag) == name:
            return child
    return None


def _find_all(parent: Optional[ET.Element], name: str) -> List[ET.Element]:
    """按本地名查找全部直接子元素。"""
    if parent is None:
        return []
    return [child for child in parent if _local_name(child.tag) == name]


def parse_system_time(text: str) -> datetime:
    """把事件 XML 的 ``SystemTime``（UTC）转成本地 naive ``datetime``。

    :raises CollectorParseError: 文本为空或格式不认识。
    """
    raw = str(text or '').strip()
    if not raw:
        raise CollectorParseError('System/TimeCreated@SystemTime 为空')
    match = _SYSTEM_TIME_RE.match(raw)
    if match is None:
        raise CollectorParseError('无法解析 SystemTime：%r' % raw)
    base = datetime.strptime(
        '%sT%s' % (match.group('date'), match.group('time')), '%Y-%m-%dT%H:%M:%S'
    )
    fraction = match.group('frac') or ''
    microsecond = int((fraction + '000000')[:6]) if fraction else 0
    tz_text = match.group('tz') or 'Z'
    if tz_text == 'Z':
        tzinfo = timezone.utc
    else:
        sign = 1 if tz_text[0] == '+' else -1
        hours, minutes = int(tz_text[1:3]), int(tz_text[4:6])
        tzinfo = timezone(sign * timedelta(hours=hours, minutes=minutes))
    utc_dt = base.replace(microsecond=microsecond, tzinfo=tzinfo).astimezone(timezone.utc)
    return utc_dt.astimezone().replace(tzinfo=None)


def parse_event_xml(xml_text: str, *, require_record_id: bool = True) -> RawEvent:
    """解析单条事件 XML，返回 :class:`RawEvent`。

    等价于 PS ``ConvertFrom-SysmonEvent`` 的前半段：把 ``EventData/Data`` 拍平成
    ``{Name: '#text'}``，同时取 ``EventID`` / ``TimeCreated`` / ``EventRecordID``。

    :param require_record_id: 实时读取时应为 ``True``；离线回放 XML 可能无
        ``EventRecordID``，置 ``False`` 时缺失记为 0
    :raises CollectorParseError: XML 非法、缺 ``System``/``EventID``/``TimeCreated``、
        或 ``EventRecordID`` 无法转整数
    """
    if not isinstance(xml_text, str) or not xml_text.strip():
        raise CollectorParseError('事件 XML 为空')
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise CollectorParseError('事件 XML 解析失败：%s' % exc) from exc
    if _local_name(root.tag) != 'Event':
        raise CollectorParseError('根元素不是 Event：%r' % root.tag)

    system = _find(root, 'System')
    if system is None:
        raise CollectorParseError('缺少 System 段')
    event_id_node = _find(system, 'EventID')
    if event_id_node is None or event_id_node.text is None:
        raise CollectorParseError('缺少 System/EventID')
    try:
        event_id = int(event_id_node.text.strip())
    except ValueError as exc:
        raise CollectorParseError('EventID 不是整数：%r' % event_id_node.text) from exc

    record_id_node = _find(system, 'EventRecordID')
    if record_id_node is None or record_id_node.text is None:
        if require_record_id:
            raise CollectorParseError('缺少 System/EventRecordID')
        record_id = 0
    else:
        try:
            record_id = int(record_id_node.text.strip())
        except ValueError as exc:
            raise CollectorParseError('EventRecordID 不是整数：%r' % record_id_node.text) from exc

    time_node = _find(system, 'TimeCreated')
    if time_node is None:
        raise CollectorParseError('缺少 System/TimeCreated')
    time_created = parse_system_time(time_node.get('SystemTime') or '')

    data: Dict[str, str] = {}
    event_data = _find(root, 'EventData')
    for node in _find_all(event_data, 'Data'):
        # PS: $h[[string]$d.Name] = [string]$d.'#text'
        # 直接文本；空元素 → ''，重复 Name 后者覆盖（与 PS 哈希表语义一致）。
        name = node.get('Name') or ''
        data[name] = node.text if node.text is not None else ''

    return RawEvent(
        record_id=record_id,
        event_id=event_id,
        time_created=time_created,
        data=data,
    )


def truncate_command_line(command_line: str) -> str:
    """按 PS 口径截断命令行：长度 **> 600** 时取前 600 字符并追加标记。"""
    if len(command_line) > COMMANDLINE_STORE_LIMIT:
        return command_line[:COMMANDLINE_STORE_LIMIT] + COMMANDLINE_TRUNCATION_MARKER
    return command_line


def _text(data: Mapping[str, str], *names: str) -> str:
    """按字段名取文本；缺失 / ``None`` → ``''``（对应 PS 的 ``[string]$null``）。"""
    for name in names:
        if name in data:
            value = data[name]
            if value is None:
                return ''
            return value if isinstance(value, str) else str(value)
    return ''


def normalize_event_data(
    data: Mapping[str, str],
    time_created: datetime,
    event_id: int,
) -> NormalizedEvent:
    """把 ``EventData`` 字段表规范化为 :class:`NormalizedEvent`。

    与 PS ``ConvertFrom-SysmonEventData`` 逐字段等价：

    · ``CommandLine`` 截断到 600 字符 + ``...[truncated]``；
    · ``CmdScan`` 保留完整命令行（规则判定用）；
    · ``Type`` 重命名为 ``TamperType``；
    · 未出现的字段一律 ``''``。

    :param data: ``{Data/@Name: 文本}``，例如 ``{'Image': 'C:\\Windows\\explorer.exe'}``
    :param time_created: 本地 naive ``datetime``（PS ``EventRecord.TimeCreated``）
    :param event_id: 事件 ID（PS ``EventRecord.Id``）
    """
    command_line = _text(data, 'CommandLine')
    cmd_store = truncate_command_line(command_line)
    cmd_scan = command_line

    return NormalizedEvent(
        time_created=time_created,
        event_id=int(event_id),
        image=_text(data, 'Image'),
        command_line=cmd_store,
        cmd_scan=cmd_scan,
        parent_image=_text(data, 'ParentImage'),
        parent_command_line=_text(data, 'ParentCommandLine'),
        user=_text(data, 'User'),
        integrity_level=_text(data, 'IntegrityLevel'),
        process_id=_text(data, 'ProcessId'),
        parent_process_id=_text(data, 'ParentProcessId'),
        target_filename=_text(data, 'TargetFilename'),
        target_object=_text(data, 'TargetObject'),
        source_image=_text(data, 'SourceImage'),
        target_image=_text(data, 'TargetImage'),
        granted_access=_text(data, 'GrantedAccess'),
        call_trace=_text(data, 'CallTrace'),
        tamper_type=_text(data, 'Type'),
        image_loaded=_text(data, 'ImageLoaded'),
        destination_ip=_text(data, 'DestinationIp'),
        destination_port=_text(data, 'DestinationPort'),
        query_name=_text(data, 'QueryName'),
        hashes=_text(data, 'Hashes'),
        signed=_text(data, 'Signed'),
        signature=_text(data, 'Signature'),
        signature_status=_text(data, 'SignatureStatus'),
    )
