# -*- coding: utf-8 -*-
"""Capture real local Sysmon telemetry into a labeled rule-evaluation JSONL.

Safety and privacy:
* Only reads the local Sysmon channel. It does not execute anything and does
  not send data anywhere.
* The laptop/workstation owner is the only data subject. Callers should use
  controlled workloads and avoid unrelated personal activity during capture.
* User fields are omitted by default. Dataset files stay outside the public
  repository unless the operator explicitly decides to publish them.

Usage::

    python tools/capture_sysmon_dataset.py start --state capture.json
    # run a controlled workload / safe TTP simulation
    python tools/capture_sysmon_dataset.py stop --state capture.json \
        --out benign.jsonl --label benign --scenario dev-compile \
        --include-all

    python tools/capture_sysmon_dataset.py start --state capture.json
    # run one safe simulation containing the marker string
    python tools/capture_sysmon_dataset.py stop --state capture.json \
        --out r2.jsonl --label malicious --scenario powershell-encoded \
        --marker AEGIS-DATASET-R2-... --expected-rule R2
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collector import sysmon  # type: ignore[import-not-found]  # noqa: E402

STATE_SCHEMA = 'aegis-sysmon-capture/v1'
DATASET_SCHEMA = 'aegis-rule-eval-real/v1'
MAX_RECORDS_PER_READ = 5000

_ENC_RE = re.compile(r'(?i)(?:^|\s)-(?:e|ec|enc|encodedcommand)\s+([A-Za-z0-9+/=]{8,})')

#: Local command lines sometimes contain automation credentials. They must not
#: enter the evaluation dataset (even an internal one) in clear text.
_SECRET_PATTERNS = (
    re.compile(r'(?i)(Authorization\s*:\s*(?:Bearer|token)\s+)([A-Za-z0-9._\-]{8,})'),
    re.compile(r'\bgh[pousr]_[A-Za-z0-9]{20,}\b'),
    re.compile(r'\bgithub_pat_[A-Za-z0-9_]{20,}\b'),
    re.compile(r'(?i)\b(x-access-token\s*:\s*)([^\s"\']+)'),
    re.compile(r'(?i)((?:--?)?(?:token|password|passwd|secret|api[-_]?key)\s*[=:]\s*)([^\s"\']+)'),
    re.compile(r'(?i)([?&](?:token|key|api_key|access_token)=)([^&\s"\']+)'),
)


def redact_text(value: str) -> str:
    """Redact common credential shapes from one stored field."""
    text = str(value or '')
    for pattern in _SECRET_PATTERNS:
        if pattern.groups >= 2:
            text = pattern.sub(lambda m: m.group(1) + '<REDACTED>', text)
        else:
            text = pattern.sub('<REDACTED>', text)
    return text


def _redact_fields(fields: Dict[str, str]) -> Dict[str, str]:
    return {key: redact_text(value) for key, value in fields.items()}


def _utc_now() -> str:
    return datetime.now().astimezone().isoformat(timespec='seconds')


def _decode_powershell_encoded(command: str) -> str:
    """Best-effort decode of PowerShell -EncodedCommand tokens for marker matching."""
    chunks: List[str] = []
    for match in _ENC_RE.finditer(command or ''):
        raw = match.group(1)
        try:
            data = base64.b64decode(raw, validate=False)
        except (ValueError, binascii.Error):
            continue
        for encoding in ('utf-16-le', 'utf-8'):
            try:
                chunks.append(data.decode(encoding))
                break
            except UnicodeDecodeError:
                continue
    return '\n'.join(chunks)


def _field_map(event: Any) -> Dict[str, str]:
    """Map NormalizedEvent to Sysmon EventData names used by the rule engine."""
    return {
        'Image': event.image,
        'CommandLine': event.cmd_scan or event.command_line,
        'ParentImage': event.parent_image,
        'ParentCommandLine': event.parent_command_line,
        'User': event.user,
        'IntegrityLevel': event.integrity_level,
        'ProcessId': event.process_id,
        'ParentProcessId': event.parent_process_id,
        'TargetFilename': event.target_filename,
        'TargetObject': event.target_object,
        'SourceImage': event.source_image,
        'TargetImage': event.target_image,
        'GrantedAccess': event.granted_access,
        'CallTrace': event.call_trace,
        'Type': event.tamper_type,
        'ImageLoaded': event.image_loaded,
        'DestinationIp': event.destination_ip,
        'DestinationPort': event.destination_port,
        'QueryName': event.query_name,
        'Hashes': event.hashes,
        'Signed': event.signed,
        'Signature': event.signature,
        'SignatureStatus': event.signature_status,
    }


def _marker_in_fields(fields: Dict[str, str], marker: str) -> bool:
    needle = marker.casefold()
    for value in fields.values():
        text = str(value or '')
        if needle in text.casefold():
            return True
    decoded = _decode_powershell_encoded(fields.get('CommandLine', ''))
    return needle in decoded.casefold()


def _to_record(collected: Any, *, label: str, scenario: str, technique: str,
              expected_rule: str, marker: str, keep_user: bool) -> Dict[str, Any]:
    event = collected.event
    fields = _redact_fields(_field_map(event))
    if not keep_user:
        fields.pop('User', None)
    record: Dict[str, Any] = {
        'id': '%s-%s' % (scenario, collected.record_id),
        'label': label,
        'event_id': int(event.event_id),
        'fields': fields,
        'expected_rule': expected_rule,
        'scenario': scenario,
        'technique': technique,
        'source': 'local-sysmon',
        'record_id': int(collected.record_id),
        'event_time': event.time_created.strftime('%Y-%m-%dT%H:%M:%S'),
        'schema': DATASET_SCHEMA,
    }
    if marker:
        record['marker'] = marker
    return record


def _read_all(after_record_id: int, include_image_load: bool) -> List[Any]:
    """Read all currently available events after the watermark."""
    records: List[Any] = []
    watermark = after_record_id
    while True:
        batch = sysmon.read_incremental(
            watermark, include_image_load=include_image_load,
            max_records=MAX_RECORDS_PER_READ, batch_size=500)
        if not batch:
            break
        records.extend(batch)
        watermark = max(item.record_id for item in batch)
        if len(batch) < MAX_RECORDS_PER_READ:
            break
    return records


def cmd_start(args: argparse.Namespace) -> int:
    start_id = int(sysmon.current_max_record_id())
    state = {
        'schema': STATE_SCHEMA,
        'start_record_id': start_id,
        'started_at': _utc_now(),
        'include_image_load': bool(args.include_image_load),
    }
    path = Path(args.state)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print('capture started at record_id=%d state=%s' % (start_id, path))
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    state_path = Path(args.state)
    state = json.loads(state_path.read_text(encoding='utf-8'))
    if state.get('schema') != STATE_SCHEMA:
        raise SystemExit('unsupported capture state schema')
    if not args.include_all and not args.marker:
        raise SystemExit('--marker is required unless --include-all is used')
    if args.label == 'malicious' and args.include_all:
        raise SystemExit('refusing to label an entire unfiltered window as malicious; provide --marker')

    all_events = _read_all(int(state['start_record_id']), bool(state.get('include_image_load')))
    if args.marker:
        all_events = [
            item for item in all_events
            if _marker_in_fields(_field_map(item.event), args.marker)
        ]
    if args.event_id:
        wanted_ids = {int(item) for item in args.event_id}
        all_events = [item for item in all_events if item.event.event_id in wanted_ids]
    fields_required = []
    for spec in args.field:
        if '=' not in spec:
            raise SystemExit('--field must be Field=substring: %r' % spec)
        field_name, needle = spec.split('=', 1)
        fields_required.append((field_name, needle.casefold()))
    if fields_required:
        filtered = []
        for item in all_events:
            fields = _field_map(item.event)
            if all(needle in str(fields.get(name, '')).casefold()
                   for name, needle in fields_required):
                filtered.append(item)
        all_events = filtered

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with out.open('w', encoding='utf-8') as handle:
        for item in all_events:
            record = _to_record(
                item, label=args.label, scenario=args.scenario,
                technique=args.technique, expected_rule=args.expected_rule,
                marker=args.marker, keep_user=bool(args.keep_user),
            )
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + '\n')
            count += 1
    print('captured=%d wrote=%s label=%s scenario=%s' % (
        len(all_events), out, args.label, args.scenario))
    return 0


def cmd_sanitize(args: argparse.Namespace) -> int:
    source = Path(args.input)
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(target.name + '.tmp')
    count = 0
    with source.open(encoding='utf-8') as src, temp.open('w', encoding='utf-8') as dst:
        for line in src:
            if not line.strip():
                continue
            record = json.loads(line)
            if isinstance(record.get('fields'), dict):
                record['fields'] = _redact_fields(record['fields'])
            dst.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + '\n')
            count += 1
    temp.replace(target)
    print('sanitized=%d wrote=%s' % (count, target))
    return 0


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument('--state', required=True, help='capture state JSON path')


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description='Capture local Sysmon telemetry as labeled JSONL')
    sub = parser.add_subparsers(dest='command', required=True)
    start = sub.add_parser('start', help='record current sysmon EventRecordID')
    _add_common(start)
    start.add_argument('--include-image-load', action='store_true', default=True,
                       help='include EID 7 (default: true, same as Aegis v2 default)')
    start.add_argument('--no-image-load', dest='include_image_load', action='store_false')
    start.set_defaults(func=cmd_start)

    stop = sub.add_parser('stop', help='read new events after the watermark and label them')
    _add_common(stop)
    stop.add_argument('--out', required=True)
    stop.add_argument('--label', required=True, choices=('benign', 'malicious'))
    stop.add_argument('--scenario', required=True)
    stop.add_argument('--technique', default='')
    stop.add_argument('--expected-rule', default='')
    stop.add_argument('--marker', default='',
                      help='only keep events whose fields contain this marker (base64-decoded PowerShell is also checked)')
    stop.add_argument('--include-all', action='store_true',
                      help='keep every event in the window; only allowed for benign labels')
    stop.add_argument('--keep-user', action='store_true',
                      help='keep the User field (omitted by default to reduce local identity data)')
    stop.add_argument('--event-id', action='append', type=int, default=[],
                      help='only keep this Sysmon event ID (repeatable)')
    stop.add_argument('--field', action='append', default=[],
                      help='only keep events whose named field contains this literal substring '
                           '(Field=value; repeatable, all conditions are ANDed)')
    stop.set_defaults(func=cmd_stop)

    sanitize = sub.add_parser('sanitize', help='redact common credentials from an existing dataset JSONL')
    sanitize.add_argument('--input', required=True)
    sanitize.add_argument('--out', required=True)
    sanitize.set_defaults(func=cmd_sanitize)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == '__main__':
    raise SystemExit(main())
