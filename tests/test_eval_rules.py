# -*- coding: utf-8 -*-
"""规则评估脚本的回归测试（只读、离线）。"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / 'tests' / 'fixtures' / 'rule-eval-smoke.jsonl'


def _module():
    spec = importlib.util.spec_from_file_location('aegis_eval_rules', ROOT / 'tools' / 'eval_rules.py')
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_smoke_dataset_has_expected_confusion_matrix():
    mod = _module()
    result = mod.evaluate(mod._read_records(SAMPLE))
    assert result['sample_count'] == 37
    assert result['counts'] == {'tp': 19, 'fp': 0, 'tn': 18, 'fn': 0}
    assert result['metrics']['recall'] == 1.0
    assert result['metrics']['fpr'] == 0.0
    assert result['per_rule']['R2'] == {'expected': 1, 'hit': 1, 'missed': 0}


def test_gate_fails_when_recall_threshold_is_not_met():
    mod = _module()
    result = mod.evaluate(mod._read_records(SAMPLE))
    assert mod._gate(result, 1.01, None)


def test_invalid_label_is_rejected(tmp_path):
    bad = tmp_path / 'bad.jsonl'
    bad.write_text('{"label":"maybe","event_id":1,"fields":{}}\n', encoding='utf-8')
    mod = _module()
    with pytest.raises(mod.DatasetError):
        mod._read_records(bad)
