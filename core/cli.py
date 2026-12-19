"""Aegis core 命令行入口（跨平台，零第三方依赖）。

用法：
    python -m core.cli detect --events events.jsonl [--json]
    python -m core.cli verify-receipts --file docs/AI-CAP-receipts.jsonl
    python -m core.cli threat-cluster --events honeypot.jsonl [--refs refs.json] [--out DIR] [--json]
    python -m core.cli posture-audit --sshd-text sshd.txt --authorized-keys keys.txt --listeners ss.txt [--json]
    python -m core.cli version

退出码：
    detect          0 = 无告警；2 = 有告警（便于 CI/脚本判断）；1 = 输入错误
    verify-receipts 0 = 链完整；1 = 断裂/篡改
    threat-cluster  0 = 无同源簇；2 = 发现同源簇；1 = 输入错误
    posture-audit   0 = 无 high/critical 发现；2 = 有 high/critical 发现；1 = 输入错误
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional, Sequence

from . import __version__, asset_posture, rules, store, threat_hunting
from . import receipts as rc
from .models import Alert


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
        with open(args.file, encoding='utf-8-sig') as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        print('回执文件不存在：%s' % args.file, file=sys.stderr)
        return 1
    res = rc.verify_chain(lines, require_signed=bool(getattr(args, 'require_signed', False)))
    if res['ok']:
        print('✓ 哈希链完整：%d 条回执全部通过（已签名 %d / 未签名 %d）' % (
            res['total'], res.get('signed', 0), res.get('unsigned', 0)))
        return 0
    print('✗ 校验失败：%d 条回执，%d 处问题' % (res['total'], len(res['failures'])))
    for f in res['failures'][:5]:
        print('  #%s %s' % (f.get('index'), f.get('reason')))
    return 1


def cmd_heal(args: argparse.Namespace) -> int:
    """Linux 自愈：默认干跑；真执行需 --execute 且 --confirm EXECUTE。"""
    from adapters.linux.selfheal import SystemdSelfHeal
    healer = SystemdSelfHeal()
    dry_run = not args.execute
    res = healer.heal(args.unit, dry_run=dry_run, confirm=args.confirm, attempts=args.attempts)
    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    else:
        print('unit=%s 动作=%s 干跑=%s 已执行=%s 结果=%s' % (
            res.unit, res.action, res.dry_run, res.executed, 'OK' if res.ok else 'FAIL'))
        print('  前状态=%s  后状态=%s' % (res.before or '-', res.after or '-'))
        if res.commands:
            print('  命令: ' + ' ; '.join(res.commands))
        if res.note:
            print('  说明: ' + res.note)
        if res.error:
            print('  错误: ' + res.error)
    if dry_run:
        return 0
    return 0 if res.ok else 1


def cmd_threat_cluster(args: argparse.Namespace) -> int:
    try:
        events = threat_hunting.load_honeypot_events(args.events)
    except OSError as exc:
        print('无法读取蜜罐事件文件：%s（%s）' % (args.events, exc), file=sys.stderr)
        return 1
    if not events:
        print('未读到蜜罐事件：%s' % args.events, file=sys.stderr)
        return 1
    references = []
    if args.refs:
        try:
            references = threat_hunting.load_references(args.refs)
        except (OSError, ValueError) as exc:
            print('无法读取参照字典：%s（%s）' % (args.refs, exc), file=sys.stderr)
            return 1
    result = threat_hunting.analyze_events(
        events, references, date=args.date or None,
        min_events=args.min_events, min_login=args.min_login,
        user_jaccard=args.user_jaccard, pwd_jaccard=args.pwd_jaccard,
        reference_user_containment=args.ref_user_containment,
        reference_pwd_containment=args.ref_pwd_containment,
        reference_min_overlap=args.ref_min_overlap,
    )
    if args.out:
        stem = args.date or 'threat-hunt'
        try:
            paths = threat_hunting.write_outputs(result, args.out, stem=stem)
        except OSError as exc:
            print('无法写入输出目录：%s（%s）' % (args.out, exc), file=sys.stderr)
            return 1
    else:
        paths = []
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print('事件 %d 条，源 %d 个，候选 %d 个，同源簇 %d 个' % (
            len(events), result['profile_count'], result['candidate_count'], len(result['clusters'])))
        for cluster in result['clusters']:
            print('  [%s] %s → %s' % (
                cluster['kind'], cluster['cluster_id'],
                ', '.join(member['ip'] for member in cluster['members'])))
        if paths:
            print('  已写出：' + ' ; '.join(paths))
    return 2 if result['clusters'] else 0


def _read_text_or_fail(path: str, label: str) -> str | None:
    if not path:
        return None
    try:
        with open(path, encoding='utf-8-sig') as handle:
            return handle.read()
    except OSError as exc:
        print('无法读取%s：%s（%s）' % (label, path, exc), file=sys.stderr)
        return None


def cmd_posture_audit(args: argparse.Namespace) -> int:
    sshd_text = _read_text_or_fail(args.sshd_text, 'sshd -T 输出')
    if args.sshd_text and sshd_text is None:
        return 1
    keys_text = _read_text_or_fail(args.authorized_keys, 'authorized_keys')
    if args.authorized_keys and keys_text is None:
        return 1
    listeners_text = _read_text_or_fail(args.listeners, '监听端口输出')
    if args.listeners and listeners_text is None:
        return 1
    if sshd_text is None and keys_text is None and listeners_text is None:
        print('至少提供 --sshd-text / --authorized-keys / --listeners 之一', file=sys.stderr)
        return 1
    result = asset_posture.run_posture_audit(
        sshd_text=sshd_text,
        authorized_keys_text=keys_text,
        listeners_text=listeners_text,
        banned_sha256=args.banned_sha256 or None,
    )
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print('资产加固审计：%d 项发现，最高级别 %s' % (
            result['summary']['total'], result['summary']['highest']))
        for finding in result['findings']:
            print('  [%s] %s: %s' % (finding['severity'].upper(), finding['check'], finding['title']))
    return 2 if asset_posture.has_blocking_findings(result) else 0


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
    v.add_argument('--require-signed', action='store_true',
                   help='要求每条回执都有 HMAC 签名（新证据链建议开启）')
    v.set_defaults(func=cmd_verify_receipts)

    h = sub.add_parser('heal', help='Linux 自愈（systemd，默认干跑）')
    h.add_argument('--unit', required=True, help='systemd unit 名，如 cron.service')
    h.add_argument('--attempts', type=int, default=1, help='失败重试次数（最多 3）')
    h.add_argument('--execute', action='store_true', help='真正执行（还需 --confirm EXECUTE）')
    h.add_argument('--confirm', default='', help='执行确认字：EXECUTE')
    h.add_argument('--json', action='store_true', help='输出 JSON')
    h.set_defaults(func=cmd_heal)

    t = sub.add_parser('threat-cluster', help='蜜罐事件同源聚类，并生成 /32 封禁建议与 Abuse 草稿')
    t.add_argument('--events', required=True, help='OpenCanary 风格 JSONL 事件路径')
    t.add_argument('--date', default='', help='只分析该日期（CST，YYYY-MM-DD）')
    t.add_argument('--refs', default='', help='参照字典 JSON（单对象/数组/references 列表）')
    t.add_argument('--out', default='', help='输出目录（写出 clusters / cluster_actions 四份文件）')
    t.add_argument('--json', action='store_true', help='输出 JSON')
    t.add_argument('--min-events', type=int, default=10, help='候选源最少事件数')
    t.add_argument('--min-login', type=int, default=5, help='候选源最少登录尝试数')
    t.add_argument('--user-jaccard', type=float, default=0.60, help='同日簇用户名 Jaccard 阈值')
    t.add_argument('--pwd-jaccard', type=float, default=0.60, help='同日簇密码 Jaccard 阈值')
    t.add_argument('--ref-user-containment', type=float, default=0.90, help='参照用户名包含度阈值')
    t.add_argument('--ref-pwd-containment', type=float, default=0.90, help='参照密码包含度阈值')
    t.add_argument('--ref-min-overlap', type=int, default=50, help='参照匹配最少重叠条目数')
    t.set_defaults(func=cmd_threat_cluster)

    a = sub.add_parser('posture-audit', help='SSH / authorized_keys / 监听面只读加固审计')
    a.add_argument('--sshd-text', default='', help='sshd -T 输出文件')
    a.add_argument('--authorized-keys', default='', help='authorized_keys 文件')
    a.add_argument('--listeners', default='', help='ss -lntp 输出文件')
    a.add_argument('--banned-sha256', action='append', default=[],
                   help='额外公钥/整行 SHA256 IOC，可重复指定')
    a.add_argument('--json', action='store_true', help='输出 JSON')
    a.set_defaults(func=cmd_posture_audit)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == '__main__':
    raise SystemExit(main())
