from __future__ import annotations

import base64
import importlib.util
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]


def _module():
    spec = importlib.util.spec_from_file_location(
        'aegis_capture_sysmon_dataset', ROOT / 'tools' / 'capture_sysmon_dataset.py')
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_redact_text_removes_bearer_token():
    mod = _module()
    token = 'gho_' + 'A' * 24
    text = 'curl -H "Authorization: Bearer %s" https://api.github.com/x' % token
    redacted = mod.redact_text(text)
    assert token not in redacted
    assert 'Authorization: Bearer <REDACTED>' in redacted


def test_redact_text_removes_plain_token_and_password_argument():
    mod = _module()
    gh = 'ghp_' + 'B' * 24
    text = 'tool --password=hunter2 %s' % gh
    redacted = mod.redact_text(text)
    assert gh not in redacted
    assert 'hunter2' not in redacted
    assert '<REDACTED>' in redacted


def test_marker_detection_decodes_powershell_encoded_command():
    mod = _module()
    marker = 'AEGIS-TEST-MARKER-123'
    encoded = base64.b64encode(("Write-Output '%s'" % marker).encode('utf-16-le')).decode('ascii')
    fields = {'CommandLine': 'powershell.exe -NoProfile -EncodedCommand ' + encoded}
    assert mod._marker_in_fields(fields, marker) is True
    assert mod._marker_in_fields(fields, 'NOT-THE-MARKER') is False


def test_to_record_drops_user_and_redacts_task_credentials():
    mod = _module()
    from collector.models import NormalizedEvent
    token = 'gho_' + 'C' * 24
    event = NormalizedEvent(
        time_created=datetime(2026, 12, 20, 0, 0, 0),
        event_id=1,
        image='C:\\Windows\\System32\\curl.exe',
        command_line='curl -H "Authorization: Bearer %s" https://example.test' % token,
        user='HOST\\alice',
    )
    collected = SimpleNamespace(record_id=123, event=event)
    record = mod._to_record(
        collected, label='benign', scenario='test', technique='',
        expected_rule='', marker='', keep_user=False,
    )
    assert 'User' not in record['fields']
    assert token not in record['fields']['CommandLine']
    assert '<REDACTED>' in record['fields']['CommandLine']
