# -*- coding: utf-8 -*-
"""S8.0 · L3 回放层（无标记）：XML in → 命中 JSON out，与当前基线逐条一致。

当前基线：``docs/v2/baseline/replay-rules-2026-12-20.json``；历史迁移基线
``docs/v2/baseline/replay.json`` 保留不动。fixture：``tests/fixtures/sysmon-evasion-cases.xml``。
本层不依赖网络、提权、固定端口，任意机器可跑。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.replay import load_xml_events, replay_xml

FIXTURE = ROOT / 'tests' / 'fixtures' / 'sysmon-evasion-cases.xml'
BASELINE = ROOT / 'docs' / 'v2' / 'baseline' / 'replay-rules-2026-12-20.json'


def _baseline() -> dict:
    with open(BASELINE, encoding='utf-8-sig') as handle:
        return json.load(handle)


def test_replay_fixture_has_41_events() -> None:
    assert len(load_xml_events(str(FIXTURE))) == 41


def test_replay_by_rule_equals_baseline() -> None:
    result = replay_xml(str(FIXTURE))
    baseline = _baseline()
    assert result['events'] == baseline['events'] == 41
    assert result['by_rule'] == baseline['by_rule']
    assert result['by_rule'] == {
        'R1': 1, 'R2': 4, 'R3': 2, 'R4': 4, 'R5': 1, 'R6': 1, 'R7': 1,
        'R8': 1, 'R9': 1, 'R10': 1, 'R11': 1, 'R12': 1, 'R13': 1, 'R14': 1,
        'R15': 1, 'R16': 1, 'R17': 3, 'R18': 1, 'R19': 1,
    }
    assert sum(result['by_rule'].values()) == 28


def test_replay_matches_equal_baseline_verbatim() -> None:
    result = replay_xml(str(FIXTURE))
    baseline = _baseline()
    assert result['matches'] == baseline['matches']
