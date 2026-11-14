# -*- coding: utf-8 -*-
"""Windows 端到端（E2E）真机验证：真实 Sysmon 事件 → core 规则 → 干跑动作 → AI-CAP 回执。

与 Linux 的 `tools/e2e_linux.sh` 对应，补上 Windows 侧最后两环：
  真实事件（Sysmon/wevtutil）→ 规则命中 → `WindowsAdapter.act()` 干跑（不执行）
  → `core.receipts` 写入回执哈希链 → `verify_chain` 校验 → 篡改检测。

设计原则（与全项目一致）：
  · 只读采集 + 干跑动作：不杀进程、不隔离文件、不改白名单；
  · 触发命令用回环地址 + 1 秒超时，不联网；
  · 回执写到临时目录，不污染仓库。

用法：
    python tools/e2e_windows.py [--out DIR] [--json]

退出码：0 = PASS；1 = 有断言失败；2 = 前置条件不满足（无 Sysmon / 非 Windows）。
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from adapters.windows import WindowsAdapter      # noqa: E402
from core import receipts                        # noqa: E402
from core import rules                           # noqa: E402

TRIGGER_URL = 'http://127.0.0.1:1/x.sh'
TRIGGER_ARGS = ['curl.exe', '-s', '--connect-timeout', '1', '--max-time', '1', TRIGGER_URL]


class Recorder:
    def __init__(self) -> None:
        self.checks = []

    def add(self, name: str, ok: bool, detail: str = '') -> None:
        self.checks.append({'id': name, 'pass': bool(ok), 'detail': str(detail)[:300]})
        print('  %s %-28s %s' % ('PASS' if ok else 'FAIL', name, str(detail)[:120]))

    @property
    def ok(self) -> bool:
        return all(c['pass'] for c in self.checks)


def _iso(ts: dt.datetime) -> str:
    return ts.strftime('%Y-%m-%dT%H:%M:%S')


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default='')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args(argv)

    if os.name != 'nt':
        print('非 Windows 平台：Windows E2E 需要真实 Sysmon，跳过（退出码 2）')
        return 2

    stamp = dt.datetime.now().strftime('%Y%m%d_%H%M%S')
    out_dir = args.out or os.path.join(ROOT, 'docs', 'platforms', 'windows-e2e-evidence')
    os.makedirs(out_dir, exist_ok=True)
    rec = Recorder()

    print('=== Windows E2E：真实 Sysmon 事件 → 规则 → 干跑 → AI-CAP 回执 ===')
    adapter = WindowsAdapter()
    info = adapter.verify()
    rec.add('adapter_available', info.get('ok') is True, json.dumps(info, ensure_ascii=False)[:200])
    if not info.get('ok'):
        print('Sysmon/wevtutil 不可用，退出')
        return 2

    # ---- 1) 触发一条真实事件（R3 特征：curl + URL）----
    started = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) - dt.timedelta(seconds=2)
    trigger_start = dt.datetime.now()
    proc = subprocess.run(TRIGGER_ARGS, capture_output=True, timeout=10)
    pid = None
    try:
        pid = int(proc.args and 0) or None
    except Exception:
        pid = None
    # subprocess.run 无法直接拿 pid；用一次 Popen 重新触发（更快、可拿 pid）
    p = subprocess.Popen(TRIGGER_ARGS, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pid = p.pid
    try:
        p.wait(timeout=10)
    except Exception:
        p.kill()
    time.sleep(2.0)
    rec.add('trigger_rc', proc.returncode in (0, 1, 6, 7, 28, 35),
            'curl 退出码 %s（回环不可达属预期）' % proc.returncode)

    # ---- 2) 采集 + 过滤到本次触发 ----
    since = started.replace(tzinfo=dt.timezone.utc)
    events = adapter.collect(since=since, limit=3000)
    hits = [e for e in events if TRIGGER_URL in (e.command_line or '')]
    rec.add('event_collected', bool(events), '窗口内事件数 %d' % len(events))
    rec.add('trigger_event', bool(hits), '命中触发命令的事件数 %d' % len(hits))

    alerts = rules.evaluate_all(events)
    r3 = [a for a in alerts if a.rule == 'R3']
    rec.add('r3_hit', bool(r3), 'R3 告警数 %d（全部告警 %d）' % (len(r3), len(alerts)))

    # ---- 3) 干跑动作（不执行）----
    act = adapter.act('kill_process', {'pid': pid, 'name': 'curl'})
    rec.add('act_dry_run', act.get('dry_run') is True, json.dumps(act, ensure_ascii=False)[:200])
    rec.add('act_commands', bool(act.get('commands')), str(act.get('commands'))[:160])
    still_alive = True
    try:
        os.kill(pid, 0)
    except OSError:
        still_alive = False
    except Exception:
        still_alive = True
    rec.add('state_unchanged', still_alive, 'PID %s 存活=%s（干跑未杀）' % (pid, still_alive))

    quarantine = adapter.act('quarantine_file', {'path': os.path.join(os.environ.get('TEMP', 'D:\\Temp'), 'aegis-e2e-demo.bin')})
    rec.add('act_quarantine_dry_run', quarantine.get('dry_run') is True and bool(quarantine.get('commands')),
            str(quarantine.get('commands'))[:160])

    # ---- 4) AI-CAP 回执 + 哈希链 ----
    rec_file = os.path.join(out_dir, 'receipts.jsonl')
    if os.path.isfile(rec_file):
        os.remove(rec_file)
    lines = []
    receipt = {
        'ts': _iso(dt.datetime.now()),
        'kind': 'e2e-windows',
        'trigger': {'cmd': ' '.join(TRIGGER_ARGS), 'pid': pid},
        'events': len(events),
        'alerts': [{'rule': a.rule, 'level': a.level, 'image': a.image} for a in alerts[:5]],
        'action': {'name': 'kill_process', 'dry_run': True, 'commands': act.get('commands')},
        'outcome': 'dry-run-only',
        'evidence': {'source': 'Microsoft-Windows-Sysmon/Operational', 'since': _iso(since)},
    }
    line = receipts.append_receipt(lines, receipt)
    lines.append(line)
    with open(rec_file, 'w', encoding='utf-8', newline='\n') as f:
        f.write(line + '\n')
    first = json.loads(line)
    chain = receipts.verify_chain(lines)
    rec.add('receipt_chain_ok', chain['ok'] is True, 'total=%s' % chain['total'])
    rec.add('receipt_genesis', first['prev_hash'] == receipts.ZERO_HASH, first['prev_hash'][:20])

    # ---- 5) 篡改检测（负向）----
    tampered_file = os.path.join(out_dir, 'receipts.tampered.jsonl')
    bad = dict(first)
    bad['outcome'] = 'tampered'
    tampered_lines = [json.dumps(bad, ensure_ascii=False, separators=(',', ':'))]
    with open(tampered_file, 'w', encoding='utf-8', newline='\n') as f:
        f.write(tampered_lines[0] + '\n')
    tamper = receipts.verify_chain(tampered_lines)
    rec.add('tamper_detected', tamper['ok'] is False and bool(tamper['failures']),
            json.dumps(tamper['failures'][:1], ensure_ascii=False)[:200])

    # ---- 6) 汇总 ----
    summary = {
        'run_start': trigger_start.strftime('%Y-%m-%dT%H:%M:%S'),
        'run_end': dt.datetime.now().strftime('%Y-%m-%dT%H:%M:%S'),
        'host': os.environ.get('COMPUTERNAME', ''),
        'os': sys.getwindowsversion().major if hasattr(sys, 'getwindowsversion') else '?',
        'channel': adapter.channel,
        'trigger_cmd': ' '.join(TRIGGER_ARGS),
        'events': len(events),
        'trigger_events': len(hits),
        'alerts': len(alerts),
        'r3': len(r3),
        'dry_run': act.get('dry_run'),
        'commands': act.get('commands'),
        'receipt_hash': first['hash'],
        'chain_ok': chain['ok'],
        'tamper_detected': tamper['ok'] is False,
        'checks': rec.checks,
        'verdict': 'PASS' if rec.ok else 'FAIL',
    }
    with open(os.path.join(out_dir, 'summary.json'), 'w', encoding='utf-8', newline='\n') as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    txt = ['# Aegis-Immune Windows E2E summary', '',
           'run_start          = %s' % summary['run_start'],
           'run_end            = %s' % summary['run_end'],
           'host               = %s' % summary['host'],
           'channel            = %s' % summary['channel'],
           'trigger_cmd        = %s' % summary['trigger_cmd'],
           'events             = %d' % summary['events'],
           'trigger_events     = %d' % summary['trigger_events'],
           'alerts             = %d' % summary['alerts'],
           'r3_alerts          = %d' % summary['r3'],
           'dry_run            = %s' % summary['dry_run'],
           'commands           = %s' % json.dumps(summary['commands'], ensure_ascii=False),
           'receipt_hash       = %s' % summary['receipt_hash'],
           'chain_ok           = %s' % summary['chain_ok'],
           'tamper_detected    = %s' % summary['tamper_detected'],
           '', '# ---- 断言 ----']
    for c in rec.checks:
        txt.append('%s %-26s %s' % ('PASS' if c['pass'] else 'FAIL', c['id'], c['detail']))
    txt.append('')
    txt.append('VERDICT            = %s' % summary['verdict'])
    with open(os.path.join(out_dir, 'summary.txt'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(txt) + '\n')

    # manifest（仅文本，便于随文档归档）
    manifest = ['# Windows E2E evidence manifest', '']
    for name in sorted(os.listdir(out_dir)):
        p = os.path.join(out_dir, name)
        if os.path.isfile(p):
            h = hashlib.sha256(open(p, 'rb').read()).hexdigest()
            manifest.append('%-26s %8d  sha256:%s' % (name, os.path.getsize(p), h))
    with open(os.path.join(out_dir, 'manifest.txt'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(manifest) + '\n')

    print('')
    print('结论：%s（证据目录 %s）' % (summary['verdict'], out_dir))
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if rec.ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
