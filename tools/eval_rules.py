# -*- coding: utf-8 -*-
"""对核心规则做可复现的二分类评估。

输入是带标签的 JSONL（每行一个 Sysmon 合成/回放事件），输出 TP/FP/TN/FN、
Precision、Recall、FPR、F1 与逐规则命中统计。它只做离线评估，不执行任何
检测来源或响应动作。

数据集格式（UTF-8，一行一个 JSON 对象）::

    {"id":"m001","label":"malicious","event_id":1,
     "fields":{"Image":"...","CommandLine":"..."},"expected_rule":"R2"}

``label`` 只接受 ``malicious`` / ``benign``。``expected_rule`` 可选；存在时
会额外统计该规则是否命中（用于定位漏报规则）。这不是“生产误报率”的替代品：
真实背景流量、时间窗口和人工标注必须另行采集并由独立人员复核。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import rules_win  # noqa: E402


class DatasetError(ValueError):
    """数据集字段缺失/类型错误。"""


def _read_records(path: Path) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for line_number, raw in enumerate(path.read_text(encoding='utf-8-sig').splitlines(), 1):
        if not raw.strip():
            continue
        try:
            item = json.loads(raw)
        except ValueError as exc:
            raise DatasetError('%s:%d JSON 无效：%s' % (path, line_number, exc)) from exc
        if not isinstance(item, dict):
            raise DatasetError('%s:%d 必须是 JSON 对象' % (path, line_number))
        label = item.get('label')
        if label not in ('malicious', 'benign'):
            raise DatasetError('%s:%d label 必须是 malicious/benign' % (path, line_number))
        fields = item.get('fields')
        if not isinstance(fields, dict):
            raise DatasetError('%s:%d fields 必须是对象' % (path, line_number))
        event_id = item.get('event_id')
        if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id <= 0:
            raise DatasetError('%s:%d event_id 必须是正整数' % (path, line_number))
        item['_line'] = line_number
        records.append(item)
    if not records:
        raise DatasetError('%s 没有记录' % path)
    return records


def _ratio(numerator: int, denominator: int) -> float:
    return (numerator / denominator) if denominator else 0.0


def evaluate(records: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """计算二分类与逐规则指标。"""
    counts = {'tp': 0, 'fp': 0, 'tn': 0, 'fn': 0}
    per_rule: Dict[str, Dict[str, int]] = {}
    samples: List[Dict[str, Any]] = []

    for item in records:
        event = rules_win.normalize_sysmon_event(
            {str(k): '' if v is None else str(v) for k, v in item['fields'].items()},
            event_id=int(item['event_id']),
        )
        hits = rules_win.evaluate(event)
        predicted = bool(hits)
        actual = item['label'] == 'malicious'
        if actual and predicted:
            counts['tp'] += 1
        elif actual and not predicted:
            counts['fn'] += 1
        elif not actual and predicted:
            counts['fp'] += 1
        else:
            counts['tn'] += 1

        expected = str(item.get('expected_rule') or '')
        if expected:
            bucket = per_rule.setdefault(expected, {'expected': 0, 'hit': 0, 'missed': 0})
            bucket['expected'] += 1
            if any(hit.rule == expected for hit in hits):
                bucket['hit'] += 1
            else:
                bucket['missed'] += 1

        samples.append({
            'id': str(item.get('id') or ''),
            'label': item['label'],
            'predicted': predicted,
            'hits': [hit.rule for hit in hits],
            'expected_rule': expected,
        })

    tp, fp, tn, fn = counts['tp'], counts['fp'], counts['tn'], counts['fn']
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    fpr = _ratio(fp, fp + tn)
    specificity = _ratio(tn, tn + fp)
    f1 = _ratio(2 * precision * recall, precision + recall)
    accuracy = _ratio(tp + tn, tp + fp + tn + fn)
    result: Dict[str, Any] = {
        'schema': 'aegis-rule-eval/v1',
        'sample_count': len(samples),
        'counts': counts,
        'metrics': {
            'precision': precision,
            'recall': recall,
            'fpr': fpr,
            'specificity': specificity,
            'f1': f1,
            'accuracy': accuracy,
        },
        'per_rule': {rule: per_rule[rule] for rule in sorted(per_rule)},
        'samples': samples,
    }
    return result


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def render_markdown(result: Dict[str, Any], dataset: Path) -> str:
    metrics = result['metrics']
    counts = result['counts']
    lines = [
        '# Aegis 规则评估报告',
        '',
        '- 数据集：`%s`' % dataset,
        '- 数据集 SHA256：`%s`' % result.get('dataset_sha256', ''),
        '- 样本数：%d' % result['sample_count'],
        '',
        '| 指标 | 值 |',
        '| :--- | ---: |',
        '| TP / FP / TN / FN | %d / %d / %d / %d |' % (
            counts['tp'], counts['fp'], counts['tn'], counts['fn']),
        '| Precision | %.4f |' % metrics['precision'],
        '| Recall | %.4f |' % metrics['recall'],
        '| F1 | %.4f |' % metrics['f1'],
        '| FPR | %.4f |' % metrics['fpr'],
        '| Accuracy | %.4f |' % metrics['accuracy'],
        '',
        '## 逐规则预期命中',
        '',
        '| 规则 | 预期样本 | 命中 | 漏报 |',
        '| :--- | ---: | ---: | ---: |',
    ]
    for rule, row in result['per_rule'].items():
        lines.append('| %s | %d | %d | %d |' % (rule, row['expected'], row['hit'], row['missed']))
    lines += [
        '',
        '> 该报告只证明评估脚本与规则在给定样本上的一致性；样本若来自合成/历史数据，',
        '> 不能直接当作生产环境的误报率或真实攻击检出率。',
        '',
    ]
    return '\n'.join(lines)


def _gate(result: Dict[str, Any], min_recall: Optional[float],
          max_fpr: Optional[float]) -> List[str]:
    problems = []
    metrics = result['metrics']
    if min_recall is not None and metrics['recall'] < min_recall:
        problems.append('Recall %.4f < %.4f' % (metrics['recall'], min_recall))
    if max_fpr is not None and metrics['fpr'] > max_fpr:
        problems.append('FPR %.4f > %.4f' % (metrics['fpr'], max_fpr))
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='Aegis 规则离线评估')
    parser.add_argument('--dataset', required=True, help='带标签 JSONL 路径')
    parser.add_argument('--out', default='', help='输出 JSON 路径（可选）')
    parser.add_argument('--markdown', default='', help='同时输出 Markdown 报告路径（可选）')
    parser.add_argument('--min-recall', type=float, default=None, help='门禁：最低 Recall')
    parser.add_argument('--max-fpr', type=float, default=None, help='门禁：最高 FPR')
    args = parser.parse_args(argv)
    if args.min_recall is not None and not 0 <= args.min_recall <= 1:
        parser.error('--min-recall 必须在 [0,1]')
    if args.max_fpr is not None and not 0 <= args.max_fpr <= 1:
        parser.error('--max-fpr 必须在 [0,1]')

    dataset = Path(args.dataset)
    try:
        records = _read_records(dataset)
        result = evaluate(records)
    except (OSError, DatasetError) as exc:
        print('ERROR: %s' % exc, file=sys.stderr)
        return 2
    result['dataset'] = str(dataset)
    result['dataset_sha256'] = _sha256(dataset)

    payload = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload + '\n', encoding='utf-8')
    if args.markdown:
        md = Path(args.markdown)
        md.parent.mkdir(parents=True, exist_ok=True)
        md.write_text(render_markdown(result, dataset), encoding='utf-8')
    elif not args.out:
        print(payload)

    problems = _gate(result, args.min_recall, args.max_fpr)
    for problem in problems:
        print('GATE FAIL: %s' % problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == '__main__':
    raise SystemExit(main())
