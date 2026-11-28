"""回放对比工具：基线 JSON vs v2 回放 JSON。

用法::

    python tools/diff-replay.py docs/v2/baseline/replay.json docs/v2/replay-v2.json

比较三层，任一不一致即 FAIL（退出码 1）：

1. ``events`` 数量；
2. ``by_rule`` 分布（逐条规则计数）；
3. ``matches`` 序列（逐命中：rule / ts / image / cmd / target）。
   两侧均按 XML 文档顺序产出，因此序列一致即「逐事件命中集合一致」。

只读：不修改任何输入文件。
"""
from __future__ import annotations

import argparse
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

#: 匹配记录的字段（与 PS ``-ReplayXml`` 输出一致）
_MATCH_KEYS: Tuple[str, ...] = ('rule', 'ts', 'image', 'cmd', 'target')


def load_json(path: str) -> Any:
    """读取 JSON（兼容 PowerShell 写出的 UTF-8 BOM）。"""
    with open(path, encoding='utf-8-sig') as fh:
        return json.load(fh)


def _by_rule_line(counts: Mapping[str, Any]) -> str:
    """把 ``by_rule`` 渲染成 ``R1:1,R2:3,...``（按规则号排序）。"""
    def sort_key(rule: str) -> Tuple[int, str]:
        try:
            return (int(rule.lstrip('R')), rule)
        except (TypeError, ValueError):
            return (10 ** 6, str(rule))

    parts = ['%s:%s' % (rule, counts[rule]) for rule in sorted(counts, key=sort_key)]
    return ','.join(parts) if parts else '(空)'


def _diff_by_rule(baseline: Mapping[str, Any],
                  candidate: Mapping[str, Any]) -> List[str]:
    """返回 ``by_rule`` 的差异行；空列表表示完全一致。"""
    problems: List[str] = []
    for rule in sorted(set(baseline) | set(candidate)):
        b = int(baseline.get(rule, 0) or 0)
        c = int(candidate.get(rule, 0) or 0)
        if b != c:
            problems.append('  %s: 基线=%d 候选=%d' % (rule, b, c))
    return problems


def _match_tuple(item: Mapping[str, Any]) -> Tuple[str, ...]:
    """归一化一条命中记录，只保留比较字段。"""
    return tuple(str(item.get(key, '') or '') for key in _MATCH_KEYS)


def _diff_matches(base: Sequence[Mapping[str, Any]],
                  cand: Sequence[Mapping[str, Any]]) -> List[str]:
    """逐条比较命中序列（长度 + 每条记录的字段）。"""
    problems: List[str] = []
    if len(base) != len(cand):
        problems.append('  命中条数: 基线=%d 候选=%d' % (len(base), len(cand)))
    for index, (b_item, c_item) in enumerate(zip(base, cand, strict=False)):
        b = _match_tuple(b_item)
        c = _match_tuple(c_item)
        if b != c:
            problems.append('  第 %d 条命中不一致:' % (index + 1))
            for key, old, new in zip(_MATCH_KEYS, b, c, strict=False):
                if old != new:
                    problems.append('    %s: 基线=%r 候选=%r' % (key, old, new))
    return problems


def diff_replay(baseline: Mapping[str, Any],
                candidate: Mapping[str, Any]) -> Tuple[bool, List[str]]:
    """比较两份回放结果，返回 ``(是否一致, 报告行)``。"""
    report: List[str] = []
    problems: List[str] = []

    b_events = int(baseline.get('events', 0) or 0)
    c_events = int(candidate.get('events', 0) or 0)
    if b_events != c_events:
        problems.append('  events: 基线=%d 候选=%d' % (b_events, c_events))

    b_rules: Dict[str, Any] = dict(baseline.get('by_rule') or {})
    c_rules: Dict[str, Any] = dict(candidate.get('by_rule') or {})
    rule_problems = _diff_by_rule(b_rules, c_rules)
    problems.extend(rule_problems)

    b_matches: List[Mapping[str, Any]] = list(baseline.get('matches') or [])
    c_matches: List[Mapping[str, Any]] = list(candidate.get('matches') or [])
    match_problems = _diff_matches(b_matches, c_matches)
    problems.extend(match_problems)

    report.append('events: 基线=%d 候选=%d %s'
                  % (b_events, c_events, 'OK' if b_events == c_events else 'DIFF'))
    report.append('by_rule 基线: %s' % _by_rule_line(b_rules))
    report.append('by_rule 候选: %s' % _by_rule_line(c_rules))
    report.append('by_rule: %s' % ('完全一致' if not rule_problems else '不一致'))
    report.append('by_rule 合计: 基线=%d 候选=%d'
                  % (sum(int(v or 0) for v in b_rules.values()),
                     sum(int(v or 0) for v in c_rules.values())))
    report.append('matches: 基线=%d 候选=%d %s'
                  % (len(b_matches), len(c_matches),
                     '逐条一致' if not match_problems else '存在差异'))

    if problems:
        report.append('--- 差异明细 ---')
        report.extend(problems)
        report.append('RESULT: FAIL')
        return False, report
    report.append('RESULT: PASS')
    return True, report


def main(argv: Optional[List[str]] = None) -> int:
    """命令行入口。"""
    parser = argparse.ArgumentParser(description='比较两份 Sysmon 回放 JSON')
    parser.add_argument('baseline', help='基线 JSON（docs/v2/baseline/replay.json）')
    parser.add_argument('candidate', help='候选 JSON（docs/v2/replay-v2.json）')
    args = parser.parse_args(argv)

    baseline = load_json(args.baseline)
    candidate = load_json(args.candidate)
    passed, report = diff_replay(baseline, candidate)
    print('\n'.join(report))
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
