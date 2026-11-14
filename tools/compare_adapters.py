# -*- coding: utf-8 -*-
"""双跑对比的 Python 侧：解析 wevtutil 导出的 Sysmon XML，跑 core 规则，输出 JSON 计数。

用法：
    python tools/compare_adapters.py --xml C:\\path\\events.xml [--json]
输出（JSON）：
    {"events": N, "alerts": M, "by_rule": {"R3": 2, ...}, "types": {...}}
只统计与 PowerShell 侧**可移植规则**同名的规则（R1/R2/R3/R6/R16）。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Dict, List

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from adapters.windows import sysmon          # noqa: E402
from core import rules                        # noqa: E402

PORTABLE = {'R1', 'R2', 'R3', 'R6', 'R16'}


def read_text(path: str) -> str:
    raw = open(path, 'rb').read()
    for enc in ('utf-8-sig', 'utf-8', 'utf-16', 'utf-16-le'):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode('utf-8', 'replace')


def main(argv: List[str] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--xml', required=True)
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--details', action='store_true', help='输出命中明细（最多 500 条）')
    args = ap.parse_args(argv)

    events = sysmon.parse_xml_events(read_text(args.xml))
    types: Dict[str, int] = {}
    for e in events:
        types[e.event_type] = types.get(e.event_type, 0) + 1

    by_rule: Dict[str, int] = {}
    details = []
    for a in rules.evaluate_all(events):
        if a.rule in PORTABLE:
            by_rule[a.rule] = by_rule.get(a.rule, 0) + 1
            if len(details) < 500:
                details.append({'rule': a.rule, 'ts': a.ts, 'image': a.image,
                                'cmd': a.cmdline, 'target': a.target})

    out = {
        'events': len(events),
        'alerts': sum(by_rule.values()),
        'by_rule': dict(sorted(by_rule.items())),
        'types': dict(sorted(types.items())),
        'matches': details if args.details else [],
    }
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print('事件 %d，可移植规则命中 %d：%s' % (out['events'], out['alerts'], out['by_rule']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
