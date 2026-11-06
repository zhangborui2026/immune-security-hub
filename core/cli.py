"""Aegis core 命令行入口（跨平台，零第三方依赖）。

用法：
    python -m core.cli detect --events events.jsonl [--json]
    python -m core.cli verify-receipts --file docs/AI-CAP-receipts.jsonl
    python -m core.cli version

退出码：
    detect          0 = 无告警；2 = 有告警（便于 CI/脚本判断）；1 = 输入错误
    verify-receipts 0 = 链完整；1 = 断裂/篡改
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional, Sequence

from . import __version__
from .models import Alert
from . import receipts as rc
from . import rules, store


def cmd_detect(args: argparse.Namespace) -> int:
    events = list(store.read_events(args.events))
    if not events and not args.allow_empty:
        print('未读到任何事件：%s' % args.events, file=sys.stderr)
        return 1
    alerts: List[Alert] = rules.evaluate_all(events)
    if args.json:
        print(json.dumps([a.to_dict() for a in alerts], ensure_ascii=False, indent=2))
    else:
        print('事件 %d 条，命中 %d 条告警' % (len(events), len(alerts)))
        for a in alerts:
            print('  [%s] %s %s → %s' % (a.level.upper(), a.rule, a.rule_name, a.image or a.target))
    return 2 if alerts else 0


def cmd_verify_receipts(args: argparse.Namespace) -> int:
    try:
        with open(args.file, 'r', encoding='utf-8-sig') as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        print('回执文件不存在：%s' % args.file, file=sys.stderr)
        return 1
    res = rc.verify_chain(lines)
    if res['ok']:
        print('✓ 哈希链完整：%d 条回执全部通过' % res['total'])
        return 0
    print('✗ 校验失败：%d 条回执，%d 处问题' % (res['total'], len(res['failures'])))
    for f in res['failures'][:5]:
        print('  #%s %s' % (f.get('index'), f.get('reason')))
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog='aegis', description='Aegis-Immune 跨平台内核 CLI')
    p.add_argument('--version', action='version', version='aegis core ' + __version__)
    sub = p.add_subparsers(dest='command', required=True)

    d = sub.add_parser('detect', help='对标准事件跑规则引擎')
    d.add_argument('--events', required=True, help='标准事件 jsonl 路径')
    d.add_argument('--json', action='store_true', help='输出 JSON')
    d.add_argument('--allow-empty', action='store_true', help='允许 0 事件（不算错误）')
    d.set_defaults(func=cmd_detect)

    v = sub.add_parser('verify-receipts', help='校验 AI-CAP 回执哈希链')
    v.add_argument('--file', required=True, help='回执 jsonl 路径')
    v.set_defaults(func=cmd_verify_receipts)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == '__main__':
    raise SystemExit(main())
