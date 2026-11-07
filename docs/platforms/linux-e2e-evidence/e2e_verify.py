"""本次 E2E 使用的 Python 验证器（由 e2e_linux.sh 生成）。

输入：src_dir sample unit out_dir
输出：追加 summary.txt、写 e2e-result.json、打印人读结论。
退出：0 全部断言通过；3 有断言失败。
"""
import json
import os
import subprocess
import sys
from collections import Counter
from datetime import datetime

src, sample, unit, out = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.path.insert(0, src)

from adapters.linux import LinuxAdapter   # noqa: E402
from core import receipts, rules          # noqa: E402

SUMMARY = os.path.join(out, 'summary.txt')
RESULT_JSON = os.path.join(out, 'e2e-result.json')
CHECKS = []


def check(name, ok, detail=''):
    CHECKS.append({'name': name, 'ok': bool(ok), 'detail': str(detail)})
    return bool(ok)


def run(cmd):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        text = (proc.stdout or '').strip()
        return text.splitlines()[0] if text else 'unknown'
    except Exception as exc:  # pragma: no cover - 环境异常
        return 'error:%s' % exc


def state(name):
    return run(['systemctl', 'is-active', name])


def append_summary(text):
    with open(SUMMARY, 'a', encoding='utf-8') as handle:
        handle.write(text)


def short(value, limit=300):
    value = value or ''
    return value if len(value) <= limit else value[:limit] + '…'


# ---- 1. 采集 + 规则 --------------------------------------------------------
before = state(unit)
sample_lines = 0
try:
    with open(sample, 'r', encoding='utf-8', errors='replace') as handle:
        sample_lines = sum(1 for _ in handle)
except OSError:
    sample_lines = 0

adapter = LinuxAdapter()
events = adapter.collect(sample)
alerts = rules.evaluate_all(events)
types = Counter(ev.event_type for ev in events)
alert_rules = Counter(a.rule for a in alerts)
r3 = [a for a in alerts if a.rule == 'R3']
r3_trigger = [a for a in r3
              if '--connect-timeout' in (a.cmdline or '')
              and '127.0.0.1:1/x.sh' in (a.cmdline or '')]
r3_cmdline = short(r3_trigger[0].cmdline) if r3_trigger else ''
trigger_events = [ev for ev in events
                  if ev.event_type == 'process_create'
                  and '--connect-timeout' in (ev.command_line or '')
                  and '127.0.0.1:1/x.sh' in (ev.command_line or '')]
trigger_syscalls = sorted({str(ev.target.get('syscall') or '') for ev in trigger_events})
auditctl_events = [ev for ev in events if 'auditctl' in (ev.image or '')]

check('event_count_gt_0', len(events) > 0, len(events))
check('R3_alert_present', len(r3) > 0, len(r3))
check('R3_trigger_cmdline', len(r3_trigger) > 0, r3_cmdline)
check('trigger_process_create', len(trigger_events) > 0, len(trigger_events))
check('trigger_syscall_322', trigger_syscalls == ['322'],
      'syscalls=%s' % (','.join(trigger_syscalls) or '(none)'))
check('adapter_no_error', not adapter.last_error, adapter.last_error)

# ---- 2. 干跑动作（before/after 紧贴 act 调用）-----------------------------
act = adapter.act('restart_service', {'unit': unit})
after = state(unit)
commands = list(act.get('commands') or [])

check('dry_run_true', act.get('dry_run') is True, act.get('dry_run'))
check('commands_non_empty', bool(commands), commands)
check('state_unchanged', before == after, '%s -> %s' % (before, after))
check('state_inactive', before == 'inactive' and after == 'inactive',
      '%s -> %s' % (before, after))

# ---- 3. AI-CAP 回执 + 哈希链 ----------------------------------------------
chain = {}
tampered = {}
receipt_hash = ''
receipt_prev = ''
receipt_ok = False
tamper_ok = False
tamper_reasons = []
receipt_line = ''

receipt_core_ok = len(events) > 0 and bool(r3_trigger) and bool(trigger_events)
if receipt_core_ok:
    old = []
    if os.path.isfile(os.path.join(out, 'receipts.jsonl')):
        with open(os.path.join(out, 'receipts.jsonl'), 'r', encoding='utf-8') as handle:
            old = [line for line in handle.read().splitlines() if line.strip()]

    evidence = (
        'linux-e2e: sample=%s lines=%d events=%d types=%s alerts=%d rules=%s '
        'R3_trigger=%d trigger_syscall=%s dry_run=true commands=[%s] state=%s->%s'
        % (os.path.basename(sample), sample_lines, len(events),
           ','.join('%s:%d' % (k, v) for k, v in sorted(types.items())),
           len(alerts),
           ','.join('%s:%d' % (k, v) for k, v in sorted(alert_rules.items())),
           len(r3_trigger), ','.join(trigger_syscalls) or 'none',
           '; '.join(commands), before, after))
    receipt = {
        'cap_version': '1.0',
        'receipt_id': 'cap-%s-%04d' % (datetime.now().strftime('%Y%m%d'),
                                       len(old) + 1),
        'ts': datetime.now().astimezone().isoformat(timespec='seconds'),
        'actor': 'aegis-ops',
        'agent': 'deepseek-dsh',
        'action_class': 'AC-3',          # 服务/驱动类动作
        'command': '; '.join(commands),
        'decision': 'Allow',
        'risk': {'reversibility': 'high', 'blast_radius': 'host',
                 'precedent': 'none'},
        'rollback': ('systemctl stop %s; rm -f /etc/systemd/system/%s; '
                     'systemctl daemon-reload' % (unit, unit)),
        'outcome': 'aborted',            # 干跑：决策已记录，但未真正执行
        'evidence': evidence,
    }
    receipt_line = receipts.append_receipt(old, receipt)
    with open(os.path.join(out, 'receipts.jsonl'), 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(old + [receipt_line]) + '\n')

    chain = receipts.verify_chain(old + [receipt_line])
    parsed = json.loads(receipt_line)
    receipt_hash = parsed.get('hash', '')
    receipt_prev = parsed.get('prev_hash', '')
    receipt_ok = chain.get('ok') is True
    check('receipt_chain_ok', receipt_ok, chain)
    check('receipt_prev_hash_link', receipt_prev == receipts.last_hash(old),
          '%s (expected %s)' % (receipt_prev, receipts.last_hash(old)))

    # 负向验证：复制一份，篡改最后一条的 outcome/evidence，哈希必须对不上
    tampered_lines = []
    for idx, line in enumerate(old + [receipt_line]):
        obj = json.loads(line)
        if idx == len(old):
            obj['outcome'] = 'executed'
            obj['evidence'] = (obj.get('evidence') or '') + ' [TAMPERED]'
        tampered_lines.append(json.dumps(obj, ensure_ascii=False,
                                         separators=(',', ':')))
    tampered_path = os.path.join(out, 'receipts.tampered.jsonl')
    with open(tampered_path, 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(tampered_lines) + '\n')

    tampered = receipts.verify_chain(tampered_lines)
    tamper_ok = tampered.get('ok') is False and len(tampered.get('failures') or []) > 0
    tamper_reasons = [f.get('reason', '') for f in (tampered.get('failures') or [])]
    check('tamper_detected', tamper_ok, tampered)
else:
    check('receipt_written', False, '事件或 R3 未命中，跳过回执以免写入无依据的回执')

all_ok = all(item['ok'] for item in CHECKS)

# ---- 输出 ------------------------------------------------------------------
summary_lines = [
    '',
    '# ---- 1. 采集（LinuxAdapter().collect 解析真实 ausearch 输出）----',
    'sample_file        = %s' % sample,
    'sample_lines       = %d' % sample_lines,
    'events             = %d' % len(events),
    'event_types        = %s' % json.dumps(dict(types), ensure_ascii=False,
                                            sort_keys=True),
    'trigger_events     = %d' % len(trigger_events),
    'trigger_syscalls   = %s' % (','.join(trigger_syscalls) or '(none)'),
    'auditctl_self_ev   = %d' % len(auditctl_events),
    'adapter_last_error = %s' % (adapter.last_error or '(empty)'),
    '',
    '# ---- 2. 规则（core.rules.evaluate_all）----',
    'alerts             = %d' % len(alerts),
    'alert_rules        = %s' % json.dumps(dict(alert_rules), ensure_ascii=False,
                                            sort_keys=True),
    'R3_total           = %d' % len(r3),
    'R3_trigger_hit     = %d' % len(r3_trigger),
    'R3_trigger_cmdline = %s' % (r3_cmdline or '(none)'),
    '',
    '# ---- 3. 干跑动作（LinuxAdapter().act，未执行）----',
    'action             = %s' % act.get('action'),
    'dry_run            = %s' % act.get('dry_run'),
    'commands           = %s' % json.dumps(commands, ensure_ascii=False),
    'state_before       = %s' % before,
    'state_after        = %s' % after,
    'state_unchanged    = %s' % (before == after),
    'note               = %s' % (act.get('note') or ''),
    '',
    '# ---- 4. AI-CAP 回执 + 哈希链 ----',
    'receipt_file       = %s' % os.path.join(out, 'receipts.jsonl'),
    'receipt_hash       = %s' % (receipt_hash or '(none)'),
    'receipt_prev_hash  = %s' % (receipt_prev or '(none)'),
    'chain_ok           = %s' % (chain.get('ok') if chain else '(skipped)'),
    'chain_total        = %s' % (chain.get('total') if chain else '(skipped)'),
    'chain_failures     = %s' % json.dumps(chain.get('failures') if chain else [],
                                            ensure_ascii=False),
    '',
    '# ---- 5. 防篡改负向验证（复制一份，改 outcome/evidence）----',
    'tampered_file      = %s' % os.path.join(out, 'receipts.tampered.jsonl'),
    'tamper_detected    = %s' % tamper_ok,
    'tamper_failures    = %d' % (len(tampered.get('failures') or []) if tampered else 0),
    'tamper_reasons     = %s' % json.dumps(tamper_reasons, ensure_ascii=False),
    '',
    '# ---- 断言明细 ----',
]
for item in CHECKS:
    summary_lines.append('%s %-24s %s' % ('PASS' if item['ok'] else 'FAIL',
                                           item['name'], item['detail']))
summary_lines.append('')

result = {
    'ok': all_ok,
    'sample': sample,
    'sample_lines': sample_lines,
    'events': len(events),
    'event_types': dict(types),
    'trigger_events': len(trigger_events),
    'trigger_syscalls': trigger_syscalls,
    'auditctl_self_events': len(auditctl_events),
    'alerts': len(alerts),
    'alert_rules': dict(alert_rules),
    'r3_total': len(r3),
    'r3_trigger_hit': len(r3_trigger),
    'r3_trigger_cmdline': r3_cmdline,
    'adapter_last_error': adapter.last_error,
    'unit': unit,
    'state_before': before,
    'state_after': after,
    'act': act,
    'receipt': {
        'file': os.path.join(out, 'receipts.jsonl'),
        'line': receipt_line,
        'hash': receipt_hash,
        'prev_hash': receipt_prev,
        'verify': chain,
    },
    'tampered': {
        'file': os.path.join(out, 'receipts.tampered.jsonl'),
        'verify': tampered,
    },
    'checks': CHECKS,
}

with open(RESULT_JSON, 'w', encoding='utf-8') as handle:
    json.dump(result, handle, ensure_ascii=False, indent=2)
    handle.write('\n')

append_summary('\n'.join(summary_lines))

print('---- E2E 结果 ----')
print('events=%d alerts=%d rules=%s R3_trigger=%d'
      % (len(events), len(alerts),
         json.dumps(dict(alert_rules), ensure_ascii=False), len(r3_trigger)))
print('dry_run=%s commands=%s state=%s->%s'
      % (act.get('dry_run'), commands, before, after))
print('receipt_hash=%s' % (receipt_hash or '(none)'))
print('chain_ok=%s tamper_detected=%s'
      % (chain.get('ok') if chain else 'skipped', tamper_ok))
for item in CHECKS:
    print('  %s %s' % ('PASS' if item['ok'] else 'FAIL', item['name']))

sys.exit(0 if all_ok else 3)
