"""Sysmon 回放工具：XML fixture → ``core.rules_win`` 19 条规则 → JSON。

输出格式与 PowerShell 侧 ``Sysmon-Collector.ps1 -ReplayXml`` 保持一致
（字段 ``events`` / ``by_rule`` / ``matches``），唯一区别是判定使用完整
``CmdScan``（P0-4，不再截断 400 字符）。

用法::

    python tools/replay.py --xml tests/fixtures/sysmon-evasion-cases.xml \\
        --out docs/v2/replay-v2.json

只读：不执行任何系统命令，不读取真实事件日志。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core import rules_win  # noqa: E402
from core.rules_win import SysmonEvent  # noqa: E402

#: 与 PS ``[string]$norm.TimeCreated``（en-US 当前区域性）一致的输出格式
_TS_FORMAT = '%m/%d/%Y %H:%M:%S'

_TIME_RE = re.compile(
    r'^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})?$')


def _local(tag: str) -> str:
    """去掉 XML 命名空间，返回本地标签名。"""
    return str(tag or '').rsplit('}', 1)[-1]


def parse_system_time(text: str) -> Optional[datetime]:
    """解析 ``TimeCreated/@SystemTime``（支持 7 位小数与 ``Z``）。"""
    raw = (text or '').strip()
    if not raw:
        return None
    match = _TIME_RE.match(raw)
    if not match:
        return None
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    fraction = match.group(7) or ''
    micro = int((fraction + '000000')[:6]) if fraction else 0
    zone = match.group(8)
    tzinfo = None
    if zone == 'Z':
        tzinfo = timezone.utc
    elif zone:
        sign = 1 if zone[0] == '+' else -1
        hours, minutes = int(zone[1:3]), int(zone[4:6])
        tzinfo = timezone(sign * timedelta(hours=hours, minutes=minutes))
    value = datetime(year, month, day, hour, minute, second, micro, tzinfo=tzinfo)
    # PS ``[datetime]::Parse(..., RoundtripKind)``：带偏移的字符串会转成本地时间
    if tzinfo is not None and tzinfo is not timezone.utc:
        return value.astimezone()
    return value


def format_ts(value: Optional[datetime]) -> str:
    """把 ``datetime`` 转成与 PS 基线相同的 ``MM/DD/YYYY HH:MM:SS``。"""
    if value is None:
        return ''
    return value.strftime(_TS_FORMAT)


def _event_data(node: ET.Element) -> Dict[str, str]:
    """收集 ``EventData/Data[@Name]`` 字段（镜像 PS 第 843-847 行）。"""
    data: Dict[str, str] = {}
    for child in node.iter():
        if _local(child.tag) != 'Data':
            continue
        # 只取 EventData 下的 Data，忽略其他同名节点
        name = child.get('Name') or ''
        if not name:
            name = _local(child.tag)
        data[name] = child.text or ''
    return data


def _event_id(node: ET.Element) -> Optional[int]:
    """取 ``System/EventID``；缺失返回 ``None``。"""
    for child in node.iter():
        if _local(child.tag) == 'EventID':
            try:
                return int((child.text or '').strip())
            except (TypeError, ValueError):
                return None
    return None


def _time_created_text(node: ET.Element) -> str:
    """取 ``System/TimeCreated/@SystemTime``。"""
    for child in node.iter():
        if _local(child.tag) == 'TimeCreated':
            return child.get('SystemTime') or ''
    return ''


def load_xml_events(path: str) -> List[SysmonEvent]:
    """解析回放 XML，返回标准化事件列表（每行按文档顺序）。"""
    tree = ET.parse(path)
    root = tree.getroot()
    events: List[SysmonEvent] = []
    for node in root.iter():
        if _local(node.tag) != 'Event':
            continue
        event_id = _event_id(node)
        if event_id is None:
            # PS 侧 eventCount 已自增后 continue；这里仅为规则输入跳过
            continue
        data = _event_data(node)
        time_created = parse_system_time(_time_created_text(node))
        events.append(rules_win.normalize_sysmon_event(data, event_id, time_created))
    return events


def replay_events(events: List[SysmonEvent]) -> Dict[str, Any]:
    """对事件列表跑 19 条规则，返回与 PS 回放同构的字典。"""
    counts: Dict[str, int] = {}
    matches: List[Dict[str, str]] = []
    for event in events:
        for hit in rules_win.evaluate(event):
            counts[hit.rule] = counts.get(hit.rule, 0) + 1
            if len(matches) < 500:  # PS 第 860 行同样的上限
                matches.append({
                    'rule': hit.rule,
                    'ts': format_ts(event.time_created),
                    'image': event.image,
                    # PS 第 865 行用展示字段 CommandLine（600 截断），判定用 CmdScan
                    'cmd': event.command_line,
                    # PS 第 866 行 target 固定取 TargetObject
                    'target': event.target_object,
                })
    def _rule_key(rule: str) -> Tuple[int, str]:
        try:
            return (int(rule.lstrip('R')), rule)
        except (TypeError, ValueError):
            return (10 ** 6, str(rule))

    ordered = {rule: counts[rule] for rule in sorted(counts, key=_rule_key)}
    return {'events': len(events), 'by_rule': ordered, 'matches': matches}


def replay_xml(path: str) -> Dict[str, Any]:
    """解析 XML 并回放，返回结果字典。"""
    return replay_events(load_xml_events(path))


def write_result(result: Mapping[str, Any], path: str) -> None:
    """把回放结果写成 UTF-8 JSON（对齐 PS ``ConvertTo-Json -Compress``）。"""
    text = json.dumps(result, ensure_ascii=False, separators=(',', ':'))
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(text + '\n')


def main(argv: Optional[List[str]] = None) -> int:
    """命令行入口。"""
    parser = argparse.ArgumentParser(
        description='用 core.rules_win 回放 Sysmon XML fixture 并输出 JSON')
    parser.add_argument('--xml', required=True, help='Sysmon 事件 XML 路径')
    parser.add_argument('--out', help='输出 JSON 路径（缺省输出到 stdout）')
    args = parser.parse_args(argv)

    result = replay_xml(args.xml)
    if args.out:
        write_result(result, args.out)
        print('replay: events=%d hits=%d out=%s'
              % (result['events'], sum(result['by_rule'].values()), args.out))
    else:
        print(json.dumps(result, ensure_ascii=False, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
