"""Sysmon 事件 → `core.models.Event`（Windows 适配器的纯数据层）。

输入格式（均为只读，本模块只做解析，不做 I/O、不执行命令）：

1. **事件 XML**：`wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml` 或
   `Get-WinEvent ... | ForEach-Object { $_.ToXml() }` 的输出；支持单个 `<Event>`，
   也支持多个 `<Event>` 直接拼接的批输出。
2. **JSONL**：每行一个 Sysmon 事件对象。支持三种常见形态：
   · Sysmon EventData 摊平在顶层：``{"EventID": 1, "Image": ..., "CommandLine": ...}``
   · ``{"EventID": 1, "EventData": {"Image": ...}}``
   · ``{"EventID": 1, "EventData": [{"Name": "Image", "Value": "..."}]}``
   · 嵌套 ``{"Event": {"System": {...}, "EventData": {"Data": [...]}}}``（XML→JSON 导出）

映射约定（详见 `docs/platforms/windows.md`）：
  · EventID 1→process_create、3→network_connect、11→file_create、
    12/13/14→registry_write（注册表修改）、10→process_access、8→remote_thread、
    22→network_connect（DNS 查询，core 无 dns 类型，折叠为网络事件并放 target["query"]）；
  · 未收录的 EventID → ``other``（保留事件，不假装识别）；
  · 无法解析 / 没有 EventID / 非对象 → 返回 None（批量解析时跳过，不中断）。
"""
from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Union

from core.models import (
    EVENT_FILE_CREATE,
    EVENT_NETWORK_CONNECT,
    EVENT_OTHER,
    EVENT_PROCESS_ACCESS,
    EVENT_PROCESS_CREATE,
    EVENT_REGISTRY_WRITE,
    EVENT_REMOTE_THREAD,
    Event,
    Process,
)

SOURCE_NAME = 'sysmon'

#: Sysmon EventID → 标准事件类型。22（DNS）映射为 network_connect，见模块 docstring。
EVENT_ID_MAP: Dict[int, str] = {
    1: EVENT_PROCESS_CREATE,
    3: EVENT_NETWORK_CONNECT,
    8: EVENT_REMOTE_THREAD,
    10: EVENT_PROCESS_ACCESS,
    11: EVENT_FILE_CREATE,
    12: EVENT_REGISTRY_WRITE,
    13: EVENT_REGISTRY_WRITE,
    14: EVENT_REGISTRY_WRITE,
    22: EVENT_NETWORK_CONNECT,
}

_TS_RE = re.compile(r'^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(\.\d+)?$')
_XML_DECL_RE = re.compile(r'<\?xml[^>]*\?>', re.IGNORECASE)

#: 这些 JSON 顶层键属于“事件包装/系统字段”，不当作 EventData 平铺字段。
_RESERVED_JSON_KEYS = frozenset({
    'event', 'system', 'eventdata', 'eventid', 'eventrecordid', 'timecreated',
    'computer', 'channel', 'provider', 'version', 'level', 'task', 'opcode',
    'keywords', 'correlation', 'execution', 'security', 'userdata',
    'renderinginfo', 'xml', 'sourcename',
})

#: Sysmon 事件 8/10 里“发起动作的进程”字段不是 Image 而是 SourceImage。
_SOURCE_IMAGE_EVENT_IDS = (8, 10)


# ---------------------------------------------------------------- 小工具
def _local(tag: str) -> str:
    """去掉 XML 命名空间，返回本地标签名。"""
    return str(tag or '').rsplit('}', 1)[-1]


def _scalar(value: Any) -> str:
    """把 XML→JSON 常见的标量包装（{'#text': ...} / {'Value': ...}）压平成字符串。"""
    if value is None:
        return ''
    if isinstance(value, Mapping):
        for key in ('#text', 'Value', 'value', 'Name', 'name'):
            if key in value:
                return _scalar(value[key])
        for key in ('#attributes', '@attributes', 'attributes'):
            attrs = value.get(key)
            if isinstance(attrs, Mapping):
                for inner in ('#text', 'Value', 'value'):
                    if inner in attrs:
                        return _scalar(attrs[inner])
        return ''
    if isinstance(value, (list, tuple, set)):
        return ''
    return str(value).strip()


def _ci_get(data: Mapping[str, Any], *names: str) -> str:
    """大小写不敏感地取第一个非空字段（Sysmon 字段是 PascalCase，但不假设大小写）。"""
    if not isinstance(data, Mapping):
        return ''
    lowered = {str(k).lower(): v for k, v in data.items()}
    for name in names:
        text = _scalar(lowered.get(name.lower()))
        if text:
            return text
    return ''


def _to_int(value: Any) -> Optional[int]:
    try:
        if value is None or value == '':
            return None
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _basename(path: str) -> str:
    """同时兼容 Windows 反斜杠与 POSIX 斜杠的取文件名（适配器会被跨平台测试）。"""
    if not path:
        return ''
    return re.split(r'[\\/]', str(path).rstrip('\\/'))[-1] or ''


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec='seconds')


def _normalize_ts(raw: str) -> str:
    """把 Sysmon 的 UtcTime / SystemTime 规范成带时区的 ISO 8601。

    Sysmon XML 的 `UtcTime` 形如 ``2026-11-07 10:00:00.123``（UTC，空格分隔、无时区）；
    SystemTime 形如 ``2026-11-07T10:00:00.1234567Z``。无法解析时退化为当前时间（不抛异常）。
    """
    text = (raw or '').strip()
    if not text:
        return _now_iso()
    # Python 3.10 的 fromisoformat 只接受 3/6 位小数，先把 7 位以上截断，保证 3.10+ 一致。
    candidate = re.sub(r'(\.\d{6})\d+', r'\1', text.replace(',', '.'))
    match = _TS_RE.match(candidate)
    if match:
        try:
            dt = datetime.fromisoformat(
                match.group(1) + 'T' + match.group(2) + (match.group(3) or ''))
            return dt.replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            return _now_iso()
    try:
        dt = datetime.fromisoformat(candidate.replace('Z', '+00:00'))
    except ValueError:
        return _now_iso()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _time_created_text(value: Any) -> str:
    """从 TimeCreated 的多种 JSON 包装里取 SystemTime。"""
    if not isinstance(value, Mapping):
        return _scalar(value)
    for key in ('SystemTime', 'systemTime'):
        if key in value:
            return _scalar(value[key])
    for key in ('#attributes', '@attributes', 'attributes'):
        attrs = value.get(key)
        if isinstance(attrs, Mapping):
            for inner in ('SystemTime', 'systemTime'):
                if inner in attrs:
                    return _scalar(attrs[inner])
    return _scalar(value)


# ---------------------------------------------------------------- JSON 输入
def _data_items_to_dict(raw: Any) -> Dict[str, str]:
    """把 EventData 的各种 JSON 形态统一成 {字段名: 文本}。"""
    out: Dict[str, str] = {}
    if raw is None:
        return out
    if isinstance(raw, Mapping):
        if 'Data' in raw:
            return _data_items_to_dict(raw.get('Data'))
        for key, value in raw.items():
            text = _scalar(value)
            if text:
                out[str(key)] = text
        return out
    if isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, Mapping):
                name = _scalar(item.get('Name') or item.get('name'))
                if not name:
                    for attrs_key in ('#attributes', '@attributes', 'attributes'):
                        attrs = item.get(attrs_key)
                        if isinstance(attrs, Mapping):
                            name = _scalar(attrs.get('Name') or attrs.get('name'))
                            if name:
                                break
                if not name:
                    continue
                text = _scalar(item.get('Value') if 'Value' in item else item.get('#text'))
                out[name] = text
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                out[str(item[0])] = _scalar(item[1])
    return out


def _flat_json_fields(obj: Mapping[str, Any]) -> Dict[str, str]:
    """摊平事件 JSON 的顶层字段，再合并 EventData（EventData 优先）。"""
    flat: Dict[str, str] = {}
    for key, value in obj.items():
        if str(key).lower() in _RESERVED_JSON_KEYS:
            continue
        if isinstance(value, (Mapping, list, tuple)):
            continue
        text = _scalar(value)
        if text:
            flat[str(key)] = text
    flat.update(_data_items_to_dict(obj.get('EventData')))
    return flat


def event_from_dict(obj: Any) -> Optional[Event]:
    """一个 Sysmon 事件对象（dict / Mapping）→ Event；畸形输入返回 None。"""
    if not isinstance(obj, Mapping):
        return None
    while isinstance(obj.get('Event'), Mapping):
        obj = obj['Event']
    system = obj.get('System') if isinstance(obj.get('System'), Mapping) else {}
    flat = _flat_json_fields(obj)

    event_id = _to_int(_scalar(obj.get('EventID') if 'EventID' in obj else obj.get('EventId')))
    if event_id is None and system:
        event_id = _to_int(_scalar(system.get('EventID') or system.get('EventId')))
    if event_id is None:
        return None

    ts_raw = ''
    if 'TimeCreated' in obj:
        ts_raw = _time_created_text(obj.get('TimeCreated'))
    if not ts_raw and system:
        ts_raw = _time_created_text(system.get('TimeCreated'))

    host = (_scalar(obj.get('Computer')) or _scalar(system.get('Computer'))
            or _ci_get(flat, 'Computer', 'Hostname'))
    raw_id = (_scalar(obj.get('EventRecordID')) or _scalar(system.get('EventRecordID'))
              or _ci_get(flat, 'EventRecordID', 'RecordID'))
    return _build_event(event_id, flat, ts_raw=ts_raw, host=host, raw_id=raw_id)


def event_from_json_line(line: str) -> Optional[Event]:
    """一行 JSONL → Event；空行 / 坏 JSON / 非对象均返回 None（调用方可跳过）。"""
    text = (line or '').strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return None
    return event_from_dict(obj)


def _iter_jsonl_lines(lines: Iterable[str]) -> Iterator[Event]:
    for line in lines:
        event = event_from_json_line(line)
        if event is not None:
            yield event


def iter_jsonl(source: Union[str, os.PathLike, Iterable[str]]) -> Iterator[Event]:
    """批量解析 JSONL。

    `source` 可以是文件路径（不存在时静默返回空）或任意按行迭代对象（文件句柄/列表）。
    坏行跳过，不抛异常——采集侧不应因为一行脏数据整体失败。
    """
    if isinstance(source, (str, os.PathLike)):
        path = os.fspath(source)
        if not os.path.isfile(path):
            return
        with open(path, 'r', encoding='utf-8-sig', errors='replace') as handle:
            for event in _iter_jsonl_lines(handle):
                yield event
        return
    yield from _iter_jsonl_lines(source)


# ---------------------------------------------------------------- XML 输入
def _parse_xml_root(xml_text: str) -> Optional[ET.Element]:
    text = (xml_text or '').strip().lstrip('\ufeff')
    if not text:
        return None
    text = _XML_DECL_RE.sub('', text).strip()
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        # wevtutil 批量输出是多个 <Event> 直接拼接，没有共同根节点，补一个容器再解析。
        try:
            return ET.fromstring('<Events>' + text + '</Events>')
        except ET.ParseError:
            return None


def _xml_event_element(element: ET.Element) -> Optional[ET.Element]:
    if _local(element.tag) == 'Event':
        return element
    for child in element:
        if _local(child.tag) == 'Event':
            return child
    return None


def event_from_xml_element(element: ET.Element) -> Optional[Event]:
    """一个 `<Event>` 元素 → Event；非 Event 元素返回 None。"""
    if element is None:
        return None
    event_element = _xml_event_element(element)
    if event_element is None:
        return None

    flat: Dict[str, str] = {}
    system: Optional[ET.Element] = None
    for child in event_element:
        name = _local(child.tag)
        if name == 'System':
            system = child
        elif name == 'EventData':
            for data in child:
                if _local(data.tag) != 'Data':
                    continue
                key = data.attrib.get('Name') or data.attrib.get('name') or ''
                if key:
                    flat[key] = (data.text or '').strip()

    event_id: Optional[int] = None
    ts_raw = ''
    host = ''
    raw_id = ''
    if system is not None:
        for node in system:
            name = _local(node.tag)
            if name == 'EventID':
                event_id = _to_int(_scalar(node.text))
            elif name == 'TimeCreated':
                ts_raw = node.attrib.get('SystemTime', '') or ''
            elif name == 'Computer':
                host = (node.text or '').strip()
            elif name == 'EventRecordID':
                raw_id = (node.text or '').strip()
    if event_id is None:
        return None
    return _build_event(event_id, flat, ts_raw=ts_raw, host=host, raw_id=raw_id)


def parse_xml(xml_text: str) -> Optional[Event]:
    """单个 Sysmon 事件 XML 字符串 → Event；无法解析返回 None。"""
    root = _parse_xml_root(xml_text)
    if root is None:
        return None
    return event_from_xml_element(root)


def parse_xml_events(xml_text: str) -> List[Event]:
    """批量 XML（多个 `<Event>` 拼接）→ Event 列表；坏片段跳过。"""
    root = _parse_xml_root(xml_text)
    if root is None:
        return []
    if _local(root.tag) == 'Event':
        event = event_from_xml_element(root)
        return [event] if event is not None else []
    events: List[Event] = []
    for child in root:
        if _local(child.tag) != 'Event':
            continue
        event = event_from_xml_element(child)
        if event is not None:
            events.append(event)
    return events


# ---------------------------------------------------------------- 构建 Event
def _image_for(event_id: int, data: Mapping[str, Any]) -> str:
    image = _ci_get(data, 'Image')
    if image:
        return image
    if event_id in _SOURCE_IMAGE_EVENT_IDS:
        return _ci_get(data, 'SourceImage')
    return ''


def _build_target(event_id: int, data: Mapping[str, Any]) -> Dict[str, Any]:
    """按事件类型构造 target（规则引擎与下游只依赖这些稳定键）。"""
    target: Dict[str, Any] = {}

    def put(key: str, *names: str) -> None:
        text = _ci_get(data, *names)
        if text:
            target[key] = text

    if event_id == 3:                      # 网络连接
        put('host', 'DestinationIp')
        put('protocol', 'Protocol')
        put('source_ip', 'SourceIp')
        port = _to_int(_ci_get(data, 'DestinationPort'))
        if port is not None:
            target['port'] = port
    elif event_id == 22:                   # DNS 查询：折叠为 network_connect
        put('query', 'QueryName')
        put('protocol', 'Protocol')
    elif event_id == 11:                   # 文件创建
        put('path', 'TargetFilename')
    elif event_id in (12, 13, 14):         # 注册表修改（12=键创建/删除，13=值写入，14=重命名）
        put('path', 'TargetObject')
        put('details', 'Details')
        put('event_type', 'EventType')
    elif event_id == 10:                   # 进程访问（如 lsass）
        put('image', 'TargetImage')
        put('granted_access', 'GrantedAccess')
        put('call_trace', 'CallTrace')
        put('source_image', 'SourceImage')
    elif event_id == 8:                    # 远程线程
        put('image', 'TargetImage')
        put('start_address', 'StartAddress')
        put('start_module', 'StartModule')
    return target


def _build_event(event_id: int, data: Mapping[str, Any], ts_raw: str = '',
                 host: str = '', raw_id: str = '') -> Event:
    image = _image_for(event_id, data)
    parent_image = _ci_get(data, 'ParentImage')
    process = Process(
        name=_basename(image),
        path=image,
        pid=_to_int(_ci_get(data, 'ProcessId')),
        ppid=_to_int(_ci_get(data, 'ParentProcessId')),
        command_line=_ci_get(data, 'CommandLine'),
    )
    parent = Process(
        name=_basename(parent_image),
        path=parent_image,
        command_line=_ci_get(data, 'ParentCommandLine'),
    )
    return Event(
        event_type=EVENT_ID_MAP.get(event_id, EVENT_OTHER),
        ts=_normalize_ts(_ci_get(data, 'UtcTime') or ts_raw),
        host=host or _ci_get(data, 'Computer'),
        os='windows',
        process=process,
        parent=parent,
        target=_build_target(event_id, data),
        raw_source=SOURCE_NAME,
        raw_id=raw_id or _ci_get(data, 'EventRecordID', 'RecordID'),
    )
