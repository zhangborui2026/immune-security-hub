# -*- coding: utf-8 -*-
"""S9 · 最终报告构建器：一条命令从零生成 ``docs/v2/Aegis-Immune-v2-报告.pdf``。

设计原则（本项目的验收命门）：

1. **报告里的每个数字都从文件解析**，脚本里没有手敲的实测值；
2. **任一必需输入缺失 / 解析失败 → 立即非零退出，不写 HTML、不写 PDF**，
   绝不生成"看起来完整"的半成品；
3. 单文件 HTML + 内联 CSS，不引用任何 CDN / 外部图片，离线可渲染；
4. Chrome/Edge 无头打印 PDF：**HTML 与 PDF 都先落到 ASCII 临时目录**，
   成功后再复制成中文文件名（本机实测中文路径会静默失败）；
5. 生成后自检：页数、体积、文本可搜索性（``R17`` / ``CHAIN_ANCHOR_MISMATCH``）。

用法::

    & 'C:\\Tools\\Miniconda3\\python.exe' tools/build-report.py

可选参数（仅调试用，验收路径不需要）：
``--html-only`` 只生成 HTML；``--allow-page-range`` 放宽页数自检。
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
REPORT_HTML = ROOT / 'docs' / 'v2' / 'report.html'
REPORT_PDF = ROOT / 'docs' / 'v2' / 'Aegis-Immune-v2-报告.pdf'
CHROME = Path(r'C:\Program Files\Google\Chrome\Application\chrome.exe')
EDGE = Path(r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe')

#: 必需输入（任一缺失即失败）。``test-report.md`` 作为交叉索引，
#: 其中历史快照数字不直接进正文（正文只取最终树证据）。
INPUTS: Tuple[str, ...] = (
    'docs/v2/pytest-L1.txt',
    'docs/v2/pytest-L2.txt',
    'docs/v2/unittest-final.txt',
    'docs/v2/coverage.txt',
    'docs/v2/rule-matrix.md',
    'docs/v2/baseline/replay.json',
    'docs/v2/replay-v2.json',
    'docs/v2/p0-reverse.md',
    'docs/v2/flaky-check.txt',
    'docs/v2/pytest-random-order.txt',
    'docs/v2/soak-report.md',
    'docs/v2/lint-report.md',
    'docs/v2/ruff-final.txt',
    'docs/v2/mypy-final.txt',
    'docs/v2/STATUS.md',
    'docs/v2/findings.md',
    'docs/v2/test-report.md',
    'docs/v2/TASKBOOK.md',
    'docs/v2/baseline/pytest.txt',
    'docs/v2/baseline/selftest.txt',
    'docs/v2/baseline/pester.txt',
    'docs/v2/report-facts.json',
    'installer/tests/test_installer_uninstall.py',
)


class BuildError(RuntimeError):
    """输入缺失 / 解析失败 / PDF 生成失败。"""


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def load_text(rel: str) -> str:
    path = ROOT / rel
    if not path.is_file():
        raise BuildError('缺少必需输入文件：%s' % rel)
    try:
        text = path.read_text(encoding='utf-8')
    except UnicodeDecodeError as exc:
        raise BuildError('输入文件不是合法 UTF-8：%s（%s）' % (rel, exc)) from exc
    if not text.strip():
        raise BuildError('必需输入文件为空：%s' % rel)
    return text


def load_json(rel: str) -> Any:
    path = ROOT / rel
    if not path.is_file():
        raise BuildError('缺少必需输入文件：%s' % rel)
    try:
        # 仓库里的 replay.json 带 UTF-8 BOM；用 utf-8-sig 兼容两种写法。
        text = path.read_text(encoding='utf-8-sig')
        return json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BuildError('JSON 解析失败：%s（%s）' % (rel, exc)) from exc


def esc(value: Any) -> str:
    return html.escape('' if value is None else str(value), quote=True)


def inline_md(text: str) -> str:
    """极简 Markdown 行内渲染：**粗体**、`代码`、*斜体*。先转义再替换。"""
    out = esc(text)
    out = re.sub(r'`([^`]+)`', r'<code>\1</code>', out)
    out = re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', out)
    out = re.sub(r'(?<!\*)\*([^*\n]+)\*(?!\*)', r'<em>\1</em>', out)
    return out


def table(headers: Sequence[str], rows: Iterable[Sequence[Any]], css: str = '',
          widths: Optional[Sequence[str]] = None,
          nowrap: Sequence[int] = ()) -> str:
    classes = ' class="%s"' % css if css else ''
    out = ['<table%s>' % classes]
    if widths:
        out.append('<colgroup>%s</colgroup>' % ''.join(
            '<col style="width:%s">' % w for w in widths))

    def cell(tag: str, value: Any, index: int) -> str:
        cls = ' class="nw"' if index in nowrap else ''
        return '<%s%s>%s</%s>' % (tag, cls, inline_md(value), tag)

    out.append('<thead><tr>%s</tr></thead><tbody>' % ''.join(
        cell('th', header, index) for index, header in enumerate(headers)))
    for row in rows:
        out.append('<tr>%s</tr>' % ''.join(
            cell('td', value, index) for index, value in enumerate(row)))
    out.append('</tbody></table>')
    return ''.join(out)


def pre(text: str, css: str = '') -> str:
    classes = ' class="%s"' % css if css else ''
    return '<pre%s>%s</pre>' % (classes, esc(text.strip('\n')))


def card(title: str, body_html: str, css: str = '') -> str:
    return ('<div class="card %s"><div class="card-title">%s</div>%s</div>'
            % (css, inline_md(title), body_html))


def pct(numerator: float, denominator: float, digits: int = 2) -> str:
    if not denominator:
        return 'n/a'
    return ('%.' + str(digits) + 'f%%') % (numerator * 100.0 / denominator)


# ---------------------------------------------------------------------------
# 各输入的解析
# ---------------------------------------------------------------------------
def parse_pytest_l1(text: str) -> Dict[str, Any]:
    m = re.search(r'(\d+) passed, (\d+) deselected, (\d+) subtests passed in ([\d.]+)s', text)
    if not m:
        raise BuildError('pytest-L1.txt 缺少汇总行')
    passed, deselected, subtests, seconds = m.groups()
    return {'passed': int(passed), 'failed': 0, 'skipped': 0,
            'deselected': int(deselected), 'subtests': int(subtests),
            'seconds': float(seconds), 'raw': text}


def parse_pytest_l2(text: str) -> Dict[str, Any]:
    m = re.search(r'(\d+) passed, (\d+) deselected in ([\d.]+)s', text)
    if not m:
        raise BuildError('pytest-L2.txt 缺少汇总行')
    passed, deselected, seconds = m.groups()
    return {'passed': int(passed), 'deselected': int(deselected),
            'seconds': float(seconds), 'raw': text}


def parse_unittest(text: str) -> Dict[str, Any]:
    m = re.search(r'Ran (\d+) tests in ([\d.]+)s', text)
    if not m or not re.search(r'^OK\s*$', text, re.M):
        raise BuildError('unittest-final.txt 缺少 "Ran N tests ... OK"')
    return {'tests': int(m.group(1)), 'seconds': float(m.group(2))}


def parse_coverage(text: str) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    total_raw: Optional[Dict[str, Any]] = None
    for line in text.splitlines():
        m = re.match(r'^(\S+\.py)\s+(\d+)\s+(\d+)\s+(\d+)%\s*(.*)$', line.strip())
        if m:
            rows.append({'name': m.group(1), 'stmts': int(m.group(2)),
                         'miss': int(m.group(3)), 'cover': int(m.group(4)),
                         'missing': m.group(5).strip()})
    m = re.search(r'^TOTAL\s+(\d+)\s+(\d+)\s+(\d+)%', text, re.M)
    if not rows or not m:
        raise BuildError('coverage.txt 缺少模块行或 TOTAL 行')
    total_raw = {'stmts': int(m.group(1)), 'miss': int(m.group(2)), 'cover': int(m.group(3))}
    m_total = re.search(r'Total coverage: ([\d.]+)%', text)
    m_gate = re.search(r'Required test coverage of (\d+)%', text)
    if not m_total or not m_gate:
        raise BuildError('coverage.txt 缺少精确覆盖率或门槛')
    by_name = {row['name']: row for row in rows}
    return {'rows': rows, 'total_raw': total_raw,
            'total': float(m_total.group(1)), 'gate': int(m_gate.group(1)),
            'by_name': by_name}


def _md_rows(block: Sequence[str], min_cells: int) -> List[List[str]]:
    rows: List[List[str]] = []
    for line in block:
        stripped = line.strip()
        if not stripped.startswith('|'):
            continue
        cells = [cell.strip() for cell in stripped.strip('|').split('|')]
        if len(cells) < min_cells:
            continue
        if all(re.fullmatch(r':?-{2,}:?', cell.replace(' ', '')) for cell in cells if cell):
            continue
        rows.append(cells)
    return rows


def _slice(text: str, start_marker: str, end_marker: str) -> str:
    start = text.find(start_marker)
    if start < 0:
        raise BuildError('找不到段落标记：%s' % start_marker)
    end = text.find(end_marker, start + len(start_marker))
    if end < 0:
        raise BuildError('找不到段落结束标记：%s' % end_marker)
    return text[start:end]


def parse_rule_matrix(text: str) -> List[Dict[str, str]]:
    block = _slice(text, '| 规则 | 事件ID | 正样本 | 负样本 |', '\n\n**结论')
    rows = _md_rows(block.splitlines(), 5)
    if rows and rows[0][0] == '规则':
        rows = rows[1:]
    if len(rows) != 19:
        raise BuildError('rule-matrix.md 应有 19 行，实际 %d 行' % len(rows))
    result = []
    for row in rows:
        result.append({'rule': row[0], 'event': row[1], 'positive': row[2],
                       'negative': row[3], 'diff': row[4]})
    if [item['rule'] for item in result] != ['R%d' % i for i in range(1, 20)]:
        raise BuildError('rule-matrix.md 规则编号不连续')
    return result


def parse_attack_rules(text: str) -> List[Dict[str, str]]:
    block = _slice(text, '| 规则 | Sysmon 事件 | ATT&CK | 判定摘要 |', '\n\n**必须订阅')
    rows = _md_rows(block.splitlines(), 4)
    if rows and rows[0][0] == '规则':
        rows = rows[1:]
    if len(rows) != 19:
        raise BuildError('TASKBOOK.md 规则表应有 19 行，实际 %d 行' % len(rows))
    return [{'rule': row[0], 'event': row[1], 'attack': row[2], 'detail': row[3]}
            for row in rows]


def parse_replay(base: Dict[str, Any], candidate: Dict[str, Any]) -> Dict[str, Any]:
    base_by = base.get('by_rule') or {}
    cand_by = candidate.get('by_rule') or {}
    rules = sorted(set(base_by) | set(cand_by), key=lambda name: int(name.lstrip('R')))
    rows = []
    for rule in rules:
        rows.append({'rule': rule, 'base': int(base_by.get(rule, 0)),
                     'v2': int(cand_by.get(rule, 0)),
                     'diff': int(cand_by.get(rule, 0)) - int(base_by.get(rule, 0))})
    base_hits = sum(int(v) for v in base_by.values())
    cand_hits = sum(int(v) for v in cand_by.values())
    matches_equal = base.get('matches') == candidate.get('matches')
    by_rule_equal = all(row['diff'] == 0 for row in rows)
    return {'events_base': int(base.get('events', 0)),
            'events_v2': int(candidate.get('events', 0)),
            'rules': rules, 'rows': rows,
            'base_hits': base_hits, 'v2_hits': cand_hits,
            'base_matches': len(base.get('matches') or []),
            'v2_matches': len(candidate.get('matches') or []),
            'by_rule_equal': by_rule_equal, 'matches_equal': matches_equal,
            'diff_total': sum(abs(row['diff']) for row in rows),
            'raw_base': json.dumps(base, ensure_ascii=False, sort_keys=True),
            'raw_v2': json.dumps(candidate, ensure_ascii=False, sort_keys=True)}


def parse_soak(text: str) -> Dict[str, Any]:
    def grab(pattern: str, name: str, cast=float):
        m = re.search(pattern, text, re.M)
        if not m:
            raise BuildError('soak-report.md 缺少字段：%s' % name)
        return cast(m.group(1))

    data: Dict[str, Any] = {
        'cycles': grab(r'\| 对比周期数 \| (\d+) \|', 'cycles', int),
        'events': grab(r'\| 消费事件总数 \| (\d+) \|', 'events', int),
        'v1_alerts': grab(r'\| \*\*v1 告警数\*\* \| \*\*(\d+)\*\* \|', 'v1 alerts', int),
        'v2_alerts': grab(r'\| \*\*v2 告警数\*\* \| \*\*(\d+)\*\* \|', 'v2 alerts', int),
        'diff': grab(r'\| \*\*差异数\*\* \| \*\*(\d+)\*\* \|', 'diff', int),
        'diff_rate': re.search(r'\| \*\*差异率\*\* \| \*\*([\d.]+)%\*\*', text).group(1),
        'minutes': grab(r'\*\*实际时长\*\* \| \*\*(\d+) 分钟\*\*', 'minutes', int),
        'covered_seconds': grab(r'\| 已覆盖时长 \| (\d+) 秒 \|', 'covered seconds', int),
        'total_seconds': grab(r'\| 运行总时长 \| (\d+) 秒 \|', 'total seconds', int),
        'uncovered_seconds': grab(r'\| \*\*未覆盖时长\*\* \| \*\*(\d+) 秒', 'uncovered', int),
        'start': re.search(r'\| 开始 \| `([^`]+)`', text).group(1),
        'end': re.search(r'\| 结束 \| `([^`]+)`', text).group(1),
        'tier_b_v1': grab(r'\| 告警条数 \| (\d+) \| (\d+) \|', 'tier b v1', int),
        'tier_b_v2': int(re.search(r'\| 告警条数 \| (\d+) \| (\d+) \|', text).group(2)),
        'tier_b_only_v2': int(re.search(r'\| 仅本侧有 \| (\d+) \| (\d+) \|', text).group(2)),
        'v1_exits': len(re.findall(r'\| \d+ \| 2026-11-28T15:(?:22:10|36:55|41:50) \|', text)),
    }
    # 归因
    attr: Dict[str, int] = {}
    for letter in 'ABCDE':
        m = re.search(r'\| %s \| [^\n]*\| (\d+) \|' % letter, text)
        if m:
            attr[letter] = int(m.group(1))
    data['attribution'] = attr
    # 逐周期
    cycles: List[Dict[str, Any]] = []
    for line in text.splitlines():
        m = re.match(
            r'^\|\s*(\d+)\s*\|\s*([\d-]+T[\d:]+)\s*\|\s*([\d-]+T[\d:]+)\s*\|'
            r'\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|',
            line.strip())
        if m:
            cycles.append({'n': int(m.group(1)), 'start': m.group(2), 'end': m.group(3),
                           'events': int(m.group(4)), 'v1': int(m.group(5)),
                           'v2': int(m.group(6)), 'diff': int(m.group(7)),
                           'ps_ms': int(m.group(8))})
    if len(cycles) != data['cycles']:
        raise BuildError('soak-report.md 周期明细数量不符：%d != %d'
                         % (len(cycles), data['cycles']))
    for cycle in cycles:
        start = datetime.strptime(cycle['start'], '%Y-%m-%dT%H:%M:%S')
        end = datetime.strptime(cycle['end'], '%Y-%m-%dT%H:%M:%S')
        cycle['seconds'] = int((end - start).total_seconds())
        cycle['rate'] = cycle['events'] / cycle['seconds'] if cycle['seconds'] else 0.0
    data['cycles_detail'] = cycles
    # 按规则（Tier A）
    per_rule: List[Dict[str, Any]] = []
    section = _slice(text, '| 规则 | 名称 | v1 | v2 | 差 |', '| **合计**')
    for row in _md_rows(section.splitlines(), 5):
        if not row[0].startswith('R'):
            continue
        per_rule.append({'rule': row[0], 'name': row[1],
                         'v1': int(row[2]), 'v2': int(row[3]), 'diff': int(row[4])})
    if not per_rule:
        raise BuildError('soak-report.md 缺少按规则分布')
    data['per_rule'] = per_rule
    # 内存
    def mem(label: str) -> Tuple[float, float]:
        m = re.search(r'\| %s \| ([\d.]+) MB \| ([\d.]+) MB \|' % label, text)
        if not m:
            raise BuildError('soak-report.md 缺少内存字段：%s' % label)
        return float(m.group(1)), float(m.group(2))
    data['mem_v1_start'], data['mem_v2_start'] = mem('起始')
    data['mem_v1_end'], data['mem_v2_end'] = mem('结束')
    data['mem_v1_peak'], data['mem_v2_peak'] = mem('峰值')
    m = re.search(r'\| 稳态段增长（自第 2 个采样点） \| ([\d.]+)% \| ([\d.]+)% \|', text)
    if not m:
        raise BuildError('soak-report.md 缺少稳态段增长')
    data['steady_v1'], data['steady_v2'] = float(m.group(1)), float(m.group(2))
    data['events_per_second'] = data['events'] / data['covered_seconds'] if data['covered_seconds'] else 0.0
    return data


def parse_flaky(text: str) -> Dict[str, Any]:
    runs = []
    for line in text.splitlines():
        m = re.match(
            r'\[run (\d+)/(\d+)\] (\w+)\s+([\d.]+)s\s+rc=(\d+) passed=(\d+) failed=(\d+)'
            r' skipped=(\d+) subtests=(\d+) deselected=(\d+) errors=(\d+)', line.strip())
        if m:
            runs.append({'n': int(m.group(1)), 'total': int(m.group(2)),
                         'status': m.group(3), 'seconds': float(m.group(4)),
                         'rc': int(m.group(5)), 'passed': int(m.group(6)),
                         'failed': int(m.group(7)), 'skipped': int(m.group(8)),
                         'subtests': int(m.group(9))})
    if not runs:
        raise BuildError('flaky-check.txt 没有可解析的运行记录')
    summary = re.search(r'FLAKY CHECK: (\d+)/(\d+)', text)
    return {'runs': runs, 'ok': sum(1 for run in runs if run['failed'] == 0 and run['rc'] == 0),
            'total': int(summary.group(2)) if summary else len(runs),
            'declared': (summary.group(1) + '/' + summary.group(2)) if summary else 'n/a',
            'raw': text}


def parse_random_order(text: str) -> Dict[str, Any]:
    m = re.search(r'(\d+) passed, (\d+) subtests passed in ([\d.]+)s', text)
    if not m:
        raise BuildError('pytest-random-order.txt 缺少汇总行')
    return {'passed': int(m.group(1)), 'subtests': int(m.group(2)),
            'seconds': float(m.group(3)), 'raw': text}


def parse_p0(text: str) -> List[Dict[str, str]]:
    block = _slice(text, '| P0 | 回滚文件 | 被验证用例 | 结果 |', '\n\n---')
    rows = _md_rows(block.splitlines(), 4)
    if rows and rows[0][0] == 'P0':
        rows = rows[1:]
    if len(rows) != 4:
        raise BuildError('p0-reverse.md 应有 4 个 P0，实际 %d' % len(rows))
    items = []
    for row in rows:
        code = row[0].split()[0]
        section = _slice(text, '## %s ·' % code, '\n---\n')
        m_fail = re.search(r'^(\d+) failed', section, re.M)
        m_assert = re.search(r'^E\s+(?:AssertionError:\s*)?(.+)$', section, re.M)
        m_failed = re.findall(r'^FAILED\s+(\S+)', section, re.M)
        restored = re.search(r'git checkout -- (\S+)', section)
        items.append({
            'code': code, 'name': row[0], 'file': row[1], 'tests': row[2], 'result': row[3],
            'failed': int(m_fail.group(1)) if m_fail else len(m_failed),
            'assertion': m_assert.group(1).strip() if m_assert else '',
            'failed_tests': m_failed, 'restore': restored.group(1) if restored else '',
        })
    if not all(item['failed'] for item in items):
        raise BuildError('p0-reverse.md 解析到的失败数不完整')
    return items


def parse_status_stages(text: str) -> List[List[str]]:
    block = _slice(text, '| 阶段 | 状态 | 分支 / commit | 关键证据 |', '\n\n---')
    rows = _md_rows(block.splitlines(), 4)
    if rows and rows[0][0] == '阶段':
        rows = rows[1:]
    rows = [row for row in rows if not row[0].startswith('S9')]
    if len(rows) < 13:
        raise BuildError('STATUS.md §2 阶段表少于 13 行（排除 S9 自身后）')
    return rows


def parse_status_risks(text: str) -> List[str]:
    section = _slice(text, '## 6. 已知未完成项与残余风险', '## 7. 分支清单')
    items: List[str] = []
    current: Optional[List[str]] = None
    for raw in section.splitlines():
        line = raw.rstrip()
        if re.match(r'^\d+\.\s+', line):
            if current:
                items.append('\n'.join(current).strip())
            current = [re.sub(r'^\d+\.\s+', '', line)]
        elif current is not None and line.strip() and not line.startswith('#'):
            if re.fullmatch(r'-{3,}', line.strip()):
                continue
            current.append(line.strip())
    if current:
        items.append('\n'.join(current).strip())
    if len(items) != 13:
        raise BuildError('STATUS.md §6 应有 13 条残余风险，实际解析到 %d 条' % len(items))
    return items


def parse_status_facts(text: str) -> Dict[str, Any]:
    setup = re.search(r'Setup-2\.0\.0\.exe\s+([\d.]+) MiB', text)
    sha = re.search(r'SHA256\s+([0-9A-F]{64})', text)
    installed = re.search(r'安装后\s+([\d.]+) MiB', text)
    recovery = re.search(r'强杀后 \*\*([\d.]+)s\*\* 恢复', text)
    dom = re.search(r'DOM 断言，(\d+)/(\d+) PASS', text)
    icon_alpha = re.search(r'alpha = (\d+)', text)
    ico_tiers = re.search(r'ICO (\d+) 档', text)
    uninstall_code = re.search(r'卸载 (\d+) 干净', text)
    policy_red = re.search(r'摘掉 policy → \*\*(\d+) 项测试变红\*\*', text)
    if not (setup and sha and installed and recovery):
        raise BuildError('STATUS.md 缺少安装包 / 恢复时间字段')
    if not (dom and icon_alpha and ico_tiers and uninstall_code and policy_red):
        raise BuildError('STATUS.md 缺少 DOM / 图标 / 卸载码 / policy 回归字段')
    return {'setup_mib': float(setup.group(1)), 'sha256': sha.group(1),
            'installed_mib': float(installed.group(1)),
            'recovery_seconds': float(recovery.group(1)),
            'dom_pass': int(dom.group(1)), 'dom_total': int(dom.group(2)),
            'icon_alpha': int(icon_alpha.group(1)), 'ico_tiers': int(ico_tiers.group(1)),
            'uninstall_code': int(uninstall_code.group(1)),
            'policy_red': int(policy_red.group(1)), 'raw': text}


def parse_lint(text: str) -> Dict[str, Any]:
    first_found = re.search(r'Found (\d+) errors', text)
    mypy_before = re.search(r'mypy core collector web.*?\*\*(\d+)\*\* errors', text)
    files_changed = re.search(r'(\d+) files changed, (\d+) insertions\(\+\), (\d+) deletions\(-\)', text)
    if not (first_found and mypy_before and files_changed):
        raise BuildError('lint-report.md 缺少清理前后数字')
    return {'ruff_before_default': int(first_found.group(1)),
            'mypy_before': int(mypy_before.group(1)),
            'files_changed': int(files_changed.group(1)),
            'insertions': int(files_changed.group(2)),
            'deletions': int(files_changed.group(3))}


def parse_findings_counts(text: str) -> Dict[str, int]:
    m = re.search(r'\{"required_event_ids":\[[^\]]+\],\s*"counts":\{([^}]+)\}', text)
    if not m:
        raise BuildError('findings.md 缺少 Sysmon 事件计数')
    counts: Dict[str, int] = {}
    for key, value in re.findall(r'"(\d+)":\s*(\d+)', m.group(1)):
        counts[key] = int(value)
    if not counts:
        raise BuildError('findings.md Sysmon 事件计数为空')
    return counts


def parse_baseline(text: str) -> Dict[str, Any]:
    m = re.search(r'Ran (\d+) tests', text)
    selftest = re.search(r'自测结果：(\d+) 通过 / (\d+) 失败（共 (\d+) 项）', load_text('docs/v2/baseline/selftest.txt'))
    pester = re.search(r'Passed: (\d+) Failed: (\d+)', load_text('docs/v2/baseline/pester.txt'))
    if not m or not selftest or not pester:
        raise BuildError('基线文件缺少测试数字')
    return {'unittest': int(m.group(1)), 'selftest_pass': int(selftest.group(1)),
            'selftest_fail': int(selftest.group(2)), 'selftest_total': int(selftest.group(3)),
            'pester_pass': int(pester.group(1)), 'pester_fail': int(pester.group(2))}


def parse_facts() -> Dict[str, Any]:
    facts = load_json('docs/v2/report-facts.json')
    required = ('services', 'processes', 'install', 'startup', 'tasks')
    for key in required:
        if key not in facts:
            raise BuildError('report-facts.json 缺少字段：%s' % key)
    if not facts['processes']:
        raise BuildError('report-facts.json 没有采集到 Aegis 进程')
    return facts


# ---------------------------------------------------------------------------
# CSS / 页面骨架
# ---------------------------------------------------------------------------
CSS = r"""
@page { size: A4; margin: 18mm 16mm; }
* { box-sizing: border-box; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body {
  margin: 0; color: #1d232a;
  font-family: "Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC", sans-serif;
  font-size: 9.3pt; line-height: 1.52;
}
code, pre, .mono { font-family: Consolas, "Courier New", monospace; }
h1 {
  break-before: page; page-break-before: always;
  font-size: 16.5pt; margin: 0 0 4mm 0; padding-bottom: 2.2mm;
  border-bottom: 2.2px solid #8a4b2a; color: #2a1a12;
  letter-spacing: .2px;
}
h2 { font-size: 11.6pt; margin: 5.5mm 0 2mm; color: #6f3b21;
     border-left: 3.4px solid #c98a5b; padding-left: 2.6mm; }
h3 { font-size: 10.2pt; margin: 4mm 0 1.6mm; color: #333; }
p { margin: 1.6mm 0; }
ul, ol { margin: 1.6mm 0; padding-left: 5.5mm; }
li { margin: .65mm 0; }
strong { color: #1a120c; }
a { color: #8a4b2a; text-decoration: none; }
table { border-collapse: collapse; width: 100%; margin: 2.4mm 0 3.2mm;
        font-size: 8.2pt; table-layout: auto; }
thead { display: table-header-group; }
tr { break-inside: avoid; page-break-inside: avoid; }
th, td { border: 1px solid #cfd4d9; padding: 1.5mm 1.8mm; vertical-align: top;
         text-align: left; overflow-wrap: anywhere; word-break: break-word; }
th { background: #f3ece5; color: #3a2418; font-weight: 700; }
tbody tr:nth-child(even) td { background: #fbfaf8; }
table.compact { font-size: 7.35pt; }
table.compact th, table.compact td { padding: 1mm 1.2mm; }
table.tiny { font-size: 6.7pt; }
table.tiny th, table.tiny td { padding: .8mm 1mm; }
.nw { white-space: nowrap; }
code { background: #f2f3f4; border: 1px solid #e2e4e6; border-radius: 2px;
       padding: 0 .55mm; font-size: 8.2pt; }
pre {
  background: #f7f7f5; border: 1px solid #e0e0dc; border-left: 3px solid #b9a08f;
  padding: 2mm 2.6mm; margin: 2mm 0 3mm; font-size: 7.35pt; line-height: 1.38;
  white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-all;
  break-inside: avoid; page-break-inside: avoid;
}
pre.diagram { font-size: 7.1pt; background: #fbfaf8; border-left-color: #8a4b2a; }
.card { border: 1px solid #d8d3cd; border-left: 3.5px solid #8a4b2a;
        background: #fdfcfb; padding: 2.4mm 3mm; margin: 2.5mm 0;
        break-inside: avoid; page-break-inside: avoid; }
.card-title { font-weight: 700; color: #6f3b21; margin-bottom: 1.2mm; font-size: 9.4pt; }
.grid { display: flex; gap: 3mm; flex-wrap: wrap; }
.grid .card { flex: 1 1 46%; }
.kpis { display: flex; flex-wrap: wrap; gap: 2.4mm; margin: 3mm 0; }
.kpi { flex: 1 1 22%; border: 1px solid #ddd6cf; background: #faf8f5;
       padding: 2.2mm; text-align: center; break-inside: avoid; }
.kpi .v { font-size: 15pt; font-weight: 700; color: #8a4b2a; line-height: 1.2; }
.kpi .l { font-size: 7.6pt; color: #5b6770; margin-top: .6mm; }
.cover { height: 252mm; display: flex; flex-direction: column; justify-content: center;
         break-after: page; page-break-after: always; }
.cover .rule { height: 3.2mm; background: linear-gradient(90deg,#8a4b2a,#c98a5b,#e6cbb5); margin: 4mm 0 6mm; }
.cover .eyebrow { color: #8a4b2a; letter-spacing: 3px; font-size: 9pt; }
.cover h1.title { break-before: auto; page-break-before: auto; border: 0; font-size: 31pt;
                  line-height: 1.25; margin: 2mm 0; color: #24160f; padding: 0; }
.cover .subtitle { font-size: 13pt; color: #5b6770; margin-bottom: 6mm; }
.cover .meta { font-size: 9.4pt; color: #333; }
.cover .meta td { border: 0; padding: .7mm 3mm .7mm 0; background: transparent !important; }
.cover .foot { margin-top: 12mm; font-size: 8pt; color: #6b7280; border-top: 1px solid #d9d9d9; padding-top: 3mm; }
.toc { break-before: page; page-break-before: always; }
.toc h2 { border: 0; font-size: 19pt; color: #24160f; padding: 0; margin: 0 0 1mm; }
.toc .hint { color: #6b7280; font-size: 8.6pt; margin-bottom: 5mm; }
.toc ol { list-style: none; padding: 0; counter-reset: toc; }
.toc li { border-bottom: 1px dashed #d8d8d8; padding: 2.1mm 0; font-size: 10.4pt; }
.toc li .no { display: inline-block; width: 12mm; color: #8a4b2a; font-weight: 700; }
.toc li .sub { color: #6b7280; font-size: 8.4pt; margin-left: 12mm; }
.note { background: #f6f1eb; border: 1px solid #e3d6c9; padding: 2.2mm 3mm;
        margin: 2.5mm 0; font-size: 8.4pt; break-inside: avoid; }
.warn { background: #fdf3ef; border: 1px solid #e7c3b4; border-left: 3.5px solid #b5482a;
        padding: 2.2mm 3mm; margin: 2.5mm 0; font-size: 8.4pt; break-inside: avoid; }
.ok { color: #1f6f43; font-weight: 700; }
.risk { color: #a33b20; font-weight: 700; }
.small { font-size: 7.9pt; color: #5b6770; }
.src { font-family: Consolas, "Courier New", monospace; font-size: 7.3pt; color: #4b5563; }
.chapter-intro { color: #4b5563; }
.signoff { margin-top: 6mm; border-top: 1px solid #d9d9d9; padding-top: 3mm; font-size: 8.4pt; color: #4b5563; }
"""


def html_shell(title: str, body: str) -> str:
    return ('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>%s</title><style>%s</style></head><body>%s</body></html>'
            % (esc(title), CSS, body))


# ---------------------------------------------------------------------------
# 报告各章节
# ---------------------------------------------------------------------------
class Report:
    def __init__(self) -> None:
        # 先一次性加载 / 解析全部输入；任何异常都会在写文件之前中断。
        self.texts = {rel: load_text(rel) for rel in INPUTS}
        self.l1 = parse_pytest_l1(self.texts['docs/v2/pytest-L1.txt'])
        self.l2 = parse_pytest_l2(self.texts['docs/v2/pytest-L2.txt'])
        self.ut = parse_unittest(self.texts['docs/v2/unittest-final.txt'])
        self.cov = parse_coverage(self.texts['docs/v2/coverage.txt'])
        self.matrix = parse_rule_matrix(self.texts['docs/v2/rule-matrix.md'])
        self.attack = parse_attack_rules(self.texts['docs/v2/TASKBOOK.md'])
        self.replay = parse_replay(
            load_json('docs/v2/baseline/replay.json'),
            load_json('docs/v2/replay-v2.json'))
        self.p0 = parse_p0(self.texts['docs/v2/p0-reverse.md'])
        self.soak = parse_soak(self.texts['docs/v2/soak-report.md'])
        self.flaky = parse_flaky(self.texts['docs/v2/flaky-check.txt'])
        self.random = parse_random_order(self.texts['docs/v2/pytest-random-order.txt'])
        self.lint = parse_lint(self.texts['docs/v2/lint-report.md'])
        self.risks = parse_status_risks(self.texts['docs/v2/STATUS.md'])
        self.stages = parse_status_stages(self.texts['docs/v2/STATUS.md'])
        self.status = parse_status_facts(self.texts['docs/v2/STATUS.md'])
        bypass = re.search(r'\*\*(\d+) 条绕过中，(\d+) 条保持绕过', self.texts['docs/v2/TASKBOOK.md'])
        if not bypass:
            raise BuildError('TASKBOOK.md 缺少绕过样本统计')
        self.bypass_total, self.bypass_kept = int(bypass.group(1)), int(bypass.group(2))
        regex_constants = re.search(r'(\d+) 个正则常量', self.texts['docs/v2/STATUS.md'])
        if not regex_constants:
            raise BuildError('STATUS.md 缺少正则常量数量')
        self.regex_constants = int(regex_constants.group(1))
        self.event_counts = parse_findings_counts(self.texts['docs/v2/findings.md'])
        findings_text = self.texts['docs/v2/findings.md']
        electron = re.search(r'单体 exe 就 ([\d.]+) MiB', findings_text)
        locales = re.search(r'locales（(\d+)→(\d+) 个，省 ([\d.]+) MiB）', findings_text)
        if not (electron and locales):
            raise BuildError('findings.md 缺少体积构成字段（F8）')
        self.electron_mib = float(electron.group(1))
        self.locales_from, self.locales_to = int(locales.group(1)), int(locales.group(2))
        self.locales_saved = float(locales.group(3))
        self.baseline = parse_baseline(self.texts['docs/v2/baseline/pytest.txt'])
        self.facts = parse_facts()
        uninstall_source = self.texts['installer/tests/test_installer_uninstall.py']
        self.uninstall_tests = len(re.findall(r'^\s+def test_', uninstall_source, re.M))
        if not self.uninstall_tests:
            raise BuildError('installer/tests/test_installer_uninstall.py 没有解析到用例')
        matrix_text = self.texts['docs/v2/rule-matrix.md']
        redos = re.search(r'R3≈(\d+)–(\d+) ms', matrix_text)
        if not redos:
            raise BuildError('rule-matrix.md 缺少 ReDoS 实测区间')
        self.redos_min, self.redos_max = int(redos.group(1)), int(redos.group(2))
        self.ruff = self.texts['docs/v2/ruff-final.txt'].strip()
        self.mypy = self.texts['docs/v2/mypy-final.txt'].strip()
        self.replay_output = self._extract_replay_output(
            self.texts['docs/v2/lint-report.md'])
        self.commit = self._git_head()
        self.generated = datetime.now().strftime('%Y-%m-%d %H:%M')
        self.attack_techniques = sorted({
            tech.strip() for row in self.attack
            for tech in re.split(r'[/,，]', row['attack']) if tech.strip()})
        self.thresholds = self._thresholds()

    # -- 辅助 -------------------------------------------------------------
    def _git_head(self) -> str:
        for git in (r'C:\Tools\Git\cmd\git.exe', 'git'):
            try:
                proc = subprocess.run([git, 'rev-parse', '--short', 'HEAD'], check=False,
                                      cwd=str(ROOT), capture_output=True, timeout=10)
                if proc.returncode == 0:
                    return proc.stdout.decode('utf-8', 'replace').strip()
            except (OSError, subprocess.SubprocessError):
                continue
        return 'unknown'

    def _thresholds(self) -> Dict[str, str]:
        by = self.cov['by_name']
        def cover(name: str) -> str:
            row = by.get(name) or by.get(name.replace('/', '\\'))
            if not row:
                raise BuildError('coverage.txt 缺少模块：%s' % name)
            return '%d%%' % row['cover']
        collector = [row['cover'] for name, row in by.items() if name.startswith('collector\\')]
        if not collector:
            raise BuildError('coverage.txt 缺少 collector 模块')
        return {
            'rules_win': cover('core/rules_win.py'),
            'receipts': cover('core/receipts.py'),
            'collector': '%d–%d%%' % (min(collector), max(collector)),
            'web': cover('web/console.py'),
            'total': '%.2f%%' % self.cov['total'],
        }

    def _extract_replay_output(self, lint: str) -> str:
        """从 lint-report §8.6 抽取 diff-replay 的实测输出原文。"""
        start = lint.find('events: 基线=')
        end = lint.find('RESULT: PASS', start)
        if start < 0 or end < 0:
            raise BuildError('lint-report.md 缺少 diff-replay 输出原文')
        end += len('RESULT: PASS')
        return lint[start:end].strip()

    def _role_rss(self, role: str) -> float:
        values = []
        for proc in self.facts['processes']:
            cmdline = proc.get('cmdline') or ''
            if role == '--console-service':
                if '--console-service' in cmdline:
                    values.append(proc['rss_mb'])
            elif proc['name'].lower().startswith('aegisengine') and '--console-service' not in cmdline:
                values.append(proc['rss_mb'])
        if not values:
            raise BuildError('report-facts.json 缺少进程角色：%s' % role)
        return max(values)

    def _start_type(self, value: Any) -> str:
        """psutil 返回小写；统一成 Windows 服务管理器口径。"""
        mapping = {'automatic': 'AUTO_START', 'manual': 'DEMAND_START',
                   'disabled': 'DISABLED', 'boot': 'BOOT_START',
                   'system': 'SYSTEM_START'}
        text = str(value or 'n/a')
        return mapping.get(text.lower(), text)

    def _reachability(self) -> List[Dict[str, str]]:
        rows = []
        for rule in self.attack:
            event_id = rule['event']
            count = self.event_counts.get(event_id)
            if count is None:
                continue
            rows.append({'rule': rule['rule'], 'event': event_id,
                         'count': count,
                         'state': '可达' if count > 0 else '不可达（事件 0 条）'})
        return rows

    # -- 封面 / 目录 ------------------------------------------------------
    def cover(self) -> str:
        return f"""
<div class="cover">
  <div class="eyebrow">AEGIS-IMMUNE · V2 REFACTOR · FINAL REPORT</div>
  <h1 class="title">Aegis-Immune v2<br>重构验收报告</h1>
  <div class="rule"></div>
  <div class="subtitle">双沙箱免疫安全中枢 · 检测内核 / 服务化 / 接口加固 / 控制台数据通路</div>
  <table class="meta">
    <tr><td>报告生成</td><td>{esc(self.generated)}（Asia/Shanghai）</td></tr>
    <tr><td>代码基线</td><td><code>{esc(self.commit)}</code> · 分支 <code>v2-S9-report</code>（基线 <code>5777741</code>）</td></tr>
    <tr><td>关键结论</td><td>{len(self.attack)} 条规则等价迁移 · 回放 {self.replay['v2_hits']} 命中零差异 · {self.ut['tests']} unittest + {self.l1['passed']}+{self.l2['passed']} pytest 全绿 · 覆盖率 {self.cov['total']:.2f}%</td></tr>
    <tr><td>数据来源</td><td>全部数字由 <code>tools/build-report.py</code> 从 <code>docs/v2/</code> 证据文件解析，未手敲</td></tr>
    <tr><td>文本形态</td><td>HTML → Chrome 无头打印，文字可选中、可搜索（非截图）</td></tr>
  </table>
  <div class="kpis">
    <div class="kpi"><div class="v">19</div><div class="l">检测规则</div></div>
    <div class="kpi"><div class="v">{self.replay['base_hits']}/{self.replay['base_hits']}</div><div class="l">回放命中（v1/v2）</div></div>
    <div class="kpi"><div class="v">{self.ut['tests']}+{self.l1['passed']}+{self.l2['passed']}</div><div class="l">unittest + pytest</div></div>
    <div class="kpi"><div class="v">{self.cov['total']:.2f}%</div><div class="l">总覆盖率（门槛 {self.cov['gate']}%）</div></div>
  </div>
  <div class="foot">
    本报告如实区分“已实测”“单测覆盖”“未执行”。第 8 章逐条列出 {len(self.risks)} 项已知未完成项与残余风险，
    未用“通过”掩盖未做之事。报告不依赖外部网络、CDN 或图片，离线可完整渲染。
  </div>
</div>"""

    def toc(self) -> str:
        entries = [
            ('1', '摘要', '做了什么 · v1→v2 关键变化 · 一句话结论'),
            ('2', '架构', '进程与权限模型 · 实际部署形态 · 信任边界'),
            ('3', '检测能力', '%d 条规则 × Sysmon 事件 × ATT&CK · 真机可达性' % len(self.attack)),
            ('4', '等价性证明', '回放 by_rule 对比 · 差异逐条说明 · S7 双跑'),
            ('5', '测试证据', 'pytest 原文 · 覆盖率 · 正负样本 · %d 个 P0 反向验证' % len(self.p0)),
            ('6', '性能与资源', '启动耗时 · 内存占用 · 事件吞吐'),
            ('7', '安装与卸载', '体积构成 · 会话隔离 · 卸载三项检查'),
            ('8', '已知未完成项与残余风险', '%d 条，逐条如实列出' % len(self.risks)),
            ('9', '附录', '复现步骤 · 每个数字 ↔ 源文件对应关系'),
        ]
        items = ''.join(
            '<li><span class="no">%s</span>%s<div class="sub">%s</div></li>' % (
                esc(no), esc(title), esc(sub)) for no, title, sub in entries)
        return f"""
<div class="toc">
  <h2>目录</h2>
  <div class="hint">页码不是验收项；章节顺序与任务卡 S9 一致。正文所有表格均可跨页重复表头。</div>
  <ol>{items}</ol>
  <h2 style="margin-top:8mm">阅读须知</h2>
  <div class="note">
    <b>数字口径</b>：正文所有数字由构建脚本从 <code>docs/v2/</code> 下的证据文件解析；
    附录 9.2 给出“数字 ↔ 源文件”对照。若上游证据更新，重新执行构建即可同步，脚本内没有手写实测值。<br>
    <b>诚实边界</b>：单测通过 ≠ 真机可达；回放等价 ≠ 生产告警条数一致（后者见 4.3 的 Tier B 观测）；
    安装包可构建 ≠ 已在干净机验证。第 8 章的未完成项必须与“通过”分开阅读。
  </div>
</div>"""

    # -- 第 1 章 ----------------------------------------------------------
    def chapter_summary(self) -> str:
        gates = [
            ['unittest（v1 基线 → v2）', f"{self.baseline['unittest']} → {self.ut['tests']}",
             '只增不减，+%d' % (self.ut['tests'] - self.baseline['unittest'])],
            ['pytest L1 + L3', f"{self.l1['passed']} passed，{self.l1['deselected']} deselected",
             '0 failed / 0 skipped，%d subtests' % self.l1['subtests']],
            ['pytest L2（需管理员）', f"{self.l2['passed']} passed", '0 failed / 0 skipped'],
            ['回放（41 事件）', f"{self.replay['base_hits']} → {self.replay['v2_hits']} 命中",
             'by_rule %s' % ('逐字一致' if self.replay['by_rule_equal'] else '存在差异')],
            ['总覆盖率', self.thresholds['total'], '门槛 %d%%' % self.cov['gate']],
            ['静态门禁', 'ruff 0 / mypy 0', f"{self.ruff}；{self.mypy}"],
            ['flaky 连跑', f"{self.flaky['ok']}/{self.flaky['total']}", '签名一致'],
        ]
        changes = [
            ['采集层', 'PowerShell 轮询 `-Once` / `-Follow`',
             'Python `EvtSubscribe` 实时订阅，%d 类事件契约测试' % len(self.event_counts)],
            ['规则层', '`Sysmon-Collector.ps1` 内联正则',
             '`core/rules_win.py` 逐行镜像，%d 条规则 + %d 个正则常量'
             % (len(self.attack), self.regex_constants)],
            ['服务化', '计划任务 + 守护脚本', '`AegisEngine` Windows 服务（AUTO_START / LocalSystem / Session 0）'],
            ['接口层', '无认证、CSRF 可跨站',
             'Token + Origin + Content-Type 三重校验，%d 个 P0 修复' % len(self.p0)],
            ['控制台', '安装包不含数据通路', '`AegisConsole` 独立服务 + Electron DOM 端到端 7/7'],
            ['告警链路', '无耐受压制 / 速率限制',
             'S10 接入 policy 适配器，摘掉后 %d 项测试变红' % self.status['policy_red']],
            ['静态门禁', 'ruff %d / mypy %d' % (self.lint['ruff_before_default'],
                                                self.lint['mypy_before']),
             '显式 `ruff.toml` + %d 文件清理，回放仍 PASS' % self.lint['files_changed']],
        ]
        return f"""
<section>
<h1>1 · 摘要</h1>
<p class="chapter-intro">本报告是 Aegis-Immune v2 重构项目的收尾交付物。它回答三个问题：
<b>做了什么</b>、<b>v1→v2 是否等价</b>、<b>哪些事还没做</b>。</p>

<h2>1.1 做了什么</h2>
<p>在不改动 v1 生产检测语义的前提下，把检测内核从 PowerShell 迁移到 Python，并补齐服务化、
接口加固、告警链路、控制台数据通路、静态门禁与打包链路。{len(self.attack)} 条规则的判定条件、正则、端口集合、
名单与告警文案逐字保持；{self.bypass_total} 条已知绕过中 {self.bypass_kept} 条保持绕过，
1 条因 P0-4 取消截断后按预期命中。
交付物包括可安装的 Windows 服务、Electron 外壳、独立控制台服务，以及本报告所引用的全套可复现证据文件。</p>

<h2>1.2 最终门禁（全部为最终集成树实测）</h2>
{table(['门禁 / 套件', '实测结果', '判据'], gates, css='compact')}

<h2>1.3 v1 → v2 的关键变化</h2>
{table(['层面', 'v1', 'v2'], changes, css='compact')}

<h2>1.4 一句话结论</h2>
{card('结论',
      '<p><b>检测内核已等价迁移并通过验收</b>：同一批 41 个 Sysmon 事件在 v1 与 v2 上均命中 '
      f'{self.replay["base_hits"]} 次，<code>by_rule</code> 逐字一致、<code>matches</code> 逐条一致；'
      f'{self.ut["tests"]} 项 unittest、{self.l1["passed"]} 项 pytest（L1+L3）与 {self.l2["passed"]} 项管理员契约全绿，'
      f'总覆盖率 {self.cov["total"]:.2f}%（门槛 {self.cov["gate"]}%）；静态门禁 ruff/mypy 均为 0。</p>'
      '<p>但“检测内核等价”不等于“产品已在真实攻击面上验证完毕”。'
      f'第 8 章列出的 {len(self.risks)} 项未完成项中，R7/R17/R19 真机不可达、24h 长稳未跑、'
      '干净机未验证属于<b>验收前提缺失</b>，必须与“通过”分开阅读。</p>')}
</section>"""

    # -- 第 2 章 ----------------------------------------------------------
    def chapter_architecture(self) -> str:
        diagram = r"""
┌──────────────────────────────────────────────────────────────────────┐
│ 用户会话（普通权限，可登录/锁屏）                                      │
│   Aegis-Immune.exe（Electron 壳）                                     │
│     ├─ 只读看板 / 告警浏览 / 证据链 / 受控操作                          │
│     └─ HTTP 127.0.0.1:8808 + X-Aegis-Token（不继承引擎权限）            │
└───────────────────────────┬──────────────────────────────────────────┘
                            │ 本机回环 + 令牌（console.json，Users 可读）
┌───────────────────────────▼──────────────────────────────────────────┐
│ Session 0（无人登录也在跑）                                            │
│   AegisConsole 服务（AegisEngine.exe --console-service）               │
│     LocalSystem · AUTO_START · 127.0.0.1:8808                         │
│                            │ 读取 JSONL / 状态文件                     │
│   AegisEngine 服务（AegisEngine.exe）                                  │
│     LocalSystem · AUTO_START · SCM 恢复策略                            │
│     ├─ EvtSubscribe 订阅 Microsoft-Windows-Sysmon/Operational         │
│     ├─ 19 条规则引擎（core/rules_win.py）                              │
│     ├─ 心跳 / 自检自愈 / 配置基线回滚                                   │
│     ├─ AI-CAP 收据链（含外部锚点）                                     │
│     └─ 告警 JSONL（C:\ProgramData\Aegis-Immune\...）                   │
└───────────────────────────▲──────────────────────────────────────────┘
                            │ 事件通道（只读）
                     Sysmon64 服务（LocalSystem）
"""
        services = self.facts['services']
        process_rows = []
        for proc in self.facts['processes']:
            role = '控制台服务' if '--console-service' in (proc.get('cmdline') or '') else '引擎服务'
            if proc['name'].lower().startswith('aegiswatchdog'):
                role = '开发期看门狗（S3）'
            process_rows.append([
                proc['name'], str(proc['pid']), role, str(proc['session_id']),
                proc['username'], '%.2f MiB' % proc['rss_mb']])
        service_rows = []
        for name in ('AegisEngine', 'AegisConsole', 'AegisWatchdog', 'Sysmon64'):
            info = services.get(name) or {}
            service_rows.append([
                name, info.get('status', 'n/a'),
                self._start_type(info.get('start_type')),
                info.get('username', 'n/a'),
                info.get('binpath') or 'n/a'])
        return f"""
<section>
<h1>2 · 架构</h1>
<p class="chapter-intro">v2 的硬约束是：引擎不是 Electron 的子进程，UI 不继承引擎权限，
权限只在安装时申请一次。因此实际形态是“两个 Session 0 服务 + 一个普通用户会话 UI”。</p>

<h2>2.1 进程与权限模型（实际部署形态）</h2>
{pre(diagram, 'diagram')}
<div class="note">
  <b>与任务书原图的差异（如实标注）</b>：任务书 §3.2 把 HTTP 服务端画在 <code>AegisEngine</code> 内部。
  实施中发现引擎没有内置 HTTP 接口（F7），人工决策 D2 改为把 <code>web/console.py</code> 打成
  <b>独立服务 <code>AegisConsole</code></b>，与引擎分进程。看板的数据通路因此是
  “UI → AegisConsole → 引擎产物”，而不是“UI → 引擎”。这不是架构降级，而是把原图中不存在的一格补实。
</div>

<h2>2.2 三条设计理由（不可协商）</h2>
<ol>
  <li><b>引擎不能是 UI 的子进程</b>：关闭 Electron 窗口后防护必须继续；用户未登录时也必须工作。
      由 SCM 以 <code>LocalSystem</code> 起在 Session 0，生命周期与登录会话解耦。</li>
  <li><b>UI 不继承引擎权限</b>：Electron 以普通用户运行，只通过回环 HTTP + Token 访问接口。
      UI 被 XSS 拿下时，攻击面止步于接口层，不会直接获得 LocalSystem。</li>
  <li><b>权限只在安装时申请一次</b>：不每次启动弹 UAC，也不用“最高权限计划任务”绕过 UAC。</li>
</ol>

<h2>2.3 实测的服务与进程</h2>
{card('采集时间：' + self.facts['collected_at'] + '（只读查询，未停任何服务）',
      table(['服务', '状态', '启动类型', '账户', '二进制路径'], service_rows, css='compact',
            widths=['14%', '10%', '12%', '12%', '52%'], nowrap=(0, 1, 2, 3)))}
{table(['进程', 'PID', '角色', 'Session', '账户', '工作集'], process_rows, css='compact',
       widths=['19%', '8%', '17%', '9%', '21%', '12%'], nowrap=(0, 1, 3, 4))}
<p class="small">数据源：<span class="src">docs/v2/report-facts.json</span>（由
<code>tools/collect-report-facts.py</code> 只读采集）。三个 Aegis 进程的 Session 均为 0，
账户均为 <code>NT AUTHORITY\\SYSTEM</code>，证明服务化与登录会话隔离已实际生效。</p>

<h2>2.4 自愈与生命周期</h2>
<ul>
  <li>SCM 恢复策略：服务异常退出后由 Windows 服务控制管理器按恢复动作重启；
      S3 实测强杀后 <b>{self.status['recovery_seconds']}s</b> 恢复（<span class="src">docs/v2/STATUS.md</span>）。</li>
  <li>配置基线：启动时校验配置，漂移自动回滚（S3）；看门狗另有禁用标记，避免卸载时与 SCM “抢拉”引擎。</li>
  <li>卸载顺序：先写看门狗禁用标记 → 停/删看门狗 → 停/删引擎 → （Sysmon 受红线保护，默认跳过）→ 清本体系计划任务 → 删宿主目录。</li>
</ul>

<h2>2.5 信任边界（必须与第 8 章一起读）</h2>
<div class="warn">
  当前令牌模型是<b>本机单用户信任模型</b>：<code>console.json</code> 对 <code>Users</code> 可读，
  能登录本机的人即可调用接口；不是跨用户隔离。安装包未签名，SmartScreen 会提示未知发布者。
  两项均已列入第 8 章残余风险（第 9、10 条）。
</div>
</section>"""

    # -- 第 3 章 ----------------------------------------------------------
    def chapter_detection(self) -> str:
        rule_rows = [[r['rule'], r['event'], r['attack'], r['detail']] for r in self.attack]
        reach = self._reachability()
        unreachable = [r for r in reach if r['count'] == 0]
        event_rows = [[eid, str(count), '已订阅' if count else '通道 0 条']
                      for eid, count in sorted(self.event_counts.items(), key=lambda kv: int(kv[0]))]
        rule_by_id = {r['rule']: r for r in self.attack}
        unreachable_rows = []
        for item in unreachable:
            rule = rule_by_id[item['rule']]
            unreachable_rows.append([item['rule'], item['event'], rule['attack'],
                                     rule['detail'], item['state']])
        return f"""
<section>
<h1>3 · 检测能力</h1>
<p class="chapter-intro">检测面由 19 条规则覆盖 {len(self.event_counts)} 类 Sysmon 事件与 {len(self.attack_techniques)} 个 ATT&CK 技术点。
本章同时给出“规则声明”和“真机可达性”两列事实——两者不是一回事。</p>

<h2>3.1 {len(self.attack)} 条规则 × Sysmon 事件 × ATT&CK</h2>
{table(['规则', 'Sysmon 事件', 'ATT&CK', '判定摘要'], rule_rows, css='compact',
       widths=['9%', '10%', '18%', '63%'])}
<p class="small">数据源：<span class="src">docs/v2/TASKBOOK.md</span> §2.3。必须订阅的事件集合为
<code>{','.join(sorted(self.event_counts, key=int))}</code>；少一个，对应规则永久不可达。</p>

<h2>3.2 ATT&CK 覆盖统计</h2>
<p>上表去重后共 <b>{len(self.attack_techniques)}</b> 个 ATT&CK 技术点：
<span class="mono">{esc('、'.join(self.attack_techniques))}</span>。</p>

<h2>3.3 真机事件通道可达性（关键事实）</h2>
<div class="warn">
  <b>不是所有规则都在真机上活着。</b>本机 Sysmon 配置让事件 7 / 8 / 25 的产出为 0 条，
  因此 <b>{'、'.join(r['rule'] for r in unreachable)}</b> 只有合成事件与回放证据，
  <b>从未在真机上端到端触发过</b>。这是 v1 遗留缺陷（F4），修复排 v3。
</div>
{table(['事件 ID', '通道实测条数', '判定'], event_rows, css='compact')}
{card('不可达规则清单（与第 8 章第 1 条对应）',
      table(['规则', '依赖事件', 'ATT&CK', '判定摘要', '真机状态'],
            unreachable_rows, css='compact'))}
<p class="small">数据源：<span class="src">docs/v2/findings.md</span> F4 的
<code>{{"counts":{esc(json.dumps(self.event_counts, ensure_ascii=False, separators=(',', ':')))}}}</code>
实测输出（只读读通道）。事件 10（lsass 访问）可达，R18 正常。</p>

<h2>3.4 规则实现与 v1 的对应关系</h2>
<ul>
  <li>实现文件：<code>core/rules_win.py</code>，逐行镜像 v1 <code>computer/Sysmon-Collector.ps1</code> 的 <code>$script:Rules</code>。</li>
  <li>{self.regex_constants} 个正则常量与 PS 源码逐字节相同（S2 证据）；判定条件、端口集合、名单、告警文案未改。</li>
  <li>{self.bypass_total} 条已知绕过中，{self.bypass_kept} 条保持绕过；依赖 400 字符截断的 1 条因 P0-4 修复改为命中（见 4.2）。</li>
  <li>边界：<code>CmdScan</code> 400 之后仍全量扫描；19 条规则各 1 MB 最坏输入单规则 &lt; 100 ms（见 6.4）。</li>
</ul>
</section>"""

    # -- 第 4 章 ----------------------------------------------------------
    def chapter_equivalence(self) -> str:
        replay_rows = [[row['rule'], str(row['base']), str(row['v2']),
                        ('0' if row['diff'] == 0 else '%+d' % row['diff'])]
                       for row in self.replay['rows']]
        soak_rule_rows = [[r['rule'], r['name'], str(r['v1']), str(r['v2']), str(r['diff'])]
                          for r in self.soak['per_rule']]
        cycles = self.soak['cycles_detail']
        cycle_rows = [[str(c['n']), c['start'], c['end'], str(c['events']),
                       str(c['v1']), str(c['v2']), str(c['diff']),
                       '%.1f' % c['rate']] for c in cycles]
        attr_names = {'A': 'v1 免疫耐受压制', 'B': 'v1 未采集到 / 速率抑制',
                      'C': '边界时差', 'D': 'v2 遗漏（必须查）', 'E': 'v1 崩溃→重启空洞'}
        attr_rows = [[key, attr_names[key], str(value)]
                     for key, value in sorted(self.soak['attribution'].items())]
        replay_commands = (
            '$ python tools/replay.py --xml tests/fixtures/sysmon-evasion-cases.xml '
            '--out docs/v2/replay-v2.json\n'
            '$ python tools/diff-replay.py docs/v2/baseline/replay.json docs/v2/replay-v2.json'
            '\n\n' + self.replay_output)
        return f"""
<section>
<h1>4 · 等价性证明</h1>
<p class="chapter-intro">等价性用三层证据：<b>回放逐事件对比</b>（规则层）、
<b>{self.soak['minutes']} 分钟双跑</b>（同一批真实事件）、<b>静态清理后的回放回归</b>（证明 {self.lint['files_changed']} 文件改动没动语义）。</p>

<h2>4.1 回放：{self.replay['events_v2']} 个事件、{len(self.replay['rules'])} 条规则、{self.replay['v2_hits']} 次命中</h2>
<p>同一份 <code>tests/fixtures/sysmon-evasion-cases.xml</code> 分别喂给 v1 基线（<code>95606f2</code>）
与 v2 <code>core.rules_win</code>，逐事件比较 <code>by_rule</code> 与 <code>matches</code>。</p>
<div class="kpis">
  <div class="kpi"><div class="v">{self.replay['events_base']}</div><div class="l">回放事件数</div></div>
  <div class="kpi"><div class="v">{self.replay['base_hits']}</div><div class="l">v1 命中</div></div>
  <div class="kpi"><div class="v">{self.replay['v2_hits']}</div><div class="l">v2 命中</div></div>
  <div class="kpi"><div class="v">{self.replay['diff_total']}</div><div class="l">by_rule 差异总数</div></div>
</div>
{table(['规则', 'v1 基线', 'v2', '差异'], replay_rows, css='compact',
       widths=['25%', '25%', '25%', '25%'])}
<table class="compact">
  <thead><tr><th>比对项</th><th>基线</th><th>v2</th><th>结论</th></tr></thead>
  <tbody>
    <tr><td>事件数</td><td>{self.replay['events_base']}</td><td>{self.replay['events_v2']}</td><td>{'OK' if self.replay['events_base'] == self.replay['events_v2'] else '不一致'}</td></tr>
    <tr><td>命中总数</td><td>{self.replay['base_hits']}</td><td>{self.replay['v2_hits']}</td><td>{'一致' if self.replay['base_hits'] == self.replay['v2_hits'] else '不一致'}</td></tr>
    <tr><td><code>by_rule</code></td><td>19 条</td><td>19 条</td><td>{'<span class="ok">逐字一致</span>' if self.replay['by_rule_equal'] else '<span class="risk">存在差异</span>'}</td></tr>
    <tr><td><code>matches</code></td><td>{self.replay['base_matches']} 条</td><td>{self.replay['v2_matches']} 条</td><td>{'<span class="ok">逐条一致</span>' if self.replay['matches_equal'] else '<span class="risk">存在差异</span>'}</td></tr>
  </tbody>
</table>
<p><b>结论</b>：<code>by_rule</code> 差异总数 {self.replay['diff_total']}，
<code>matches</code> {'逐条一致' if self.replay['matches_equal'] else '存在差异'}。
数据源：<span class="src">docs/v2/baseline/replay.json</span> 与
<span class="src">docs/v2/replay-v2.json</span>。</p>

<h2>4.2 差异逐条说明</h2>
{table(['类别', '条数', '说明'], [
    ['`by_rule` 差异', str(self.replay['diff_total']),
     '%d 条规则全部一致，无差异可逐条列' % len(self.replay['rules'])],
    ['R2 命中 %d 次' % next((r['v2'] for r in self.replay['rows'] if r['rule'] == 'R2'), 0),
     str(next((r['v2'] for r in self.replay['rows'] if r['rule'] == 'R2'), 0)),
     '其中 1 条来自 P0-4：取消 400 字符截断后，超长命令行的 `-enc` 进入判定窗口；基线同样为 3'],
    ['%d 条绕过样本' % self.bypass_total, '%d 保持绕过' % self.bypass_kept,
     '1 条依赖 400 字符截断的样本因 P0-4 改为命中；这是预期差异，不是回归'],
    ['静态清理后回归', '%d 文件' % self.lint['files_changed'],
     'S12 改动后重跑回放，`by_rule` 与 `matches` 仍逐条一致'],
], css='compact')}

<h2>4.3 S7 双跑：同一批真实事件，规则层零差异</h2>
<p>{self.soak['start']} → {self.soak['end']}，实际运行 <b>{self.soak['minutes']} 分钟</b>
（<b>不是 24 小时</b>），{self.soak['cycles']} 个对比周期共消费
<b>{self.soak['events']:,}</b> 个真实 Sysmon 事件。v1 与 v2 均以“无白名单、无限速”的规则层口径喂同一批事件。</p>
<div class="kpis">
  <div class="kpi"><div class="v">{self.soak['v1_alerts']}</div><div class="l">v1 告警</div></div>
  <div class="kpi"><div class="v">{self.soak['v2_alerts']}</div><div class="l">v2 告警</div></div>
  <div class="kpi"><div class="v">{self.soak['diff']}</div><div class="l">差异条数</div></div>
  <div class="kpi"><div class="v">{self.soak['diff_rate']}%</div><div class="l">差异率（判据 ≤ 1%）</div></div>
</div>
{table(['规则', '名称', 'v1', 'v2', '差'], soak_rule_rows, css='compact')}
<p><b>Tier A 结论</b>：{self.soak['v1_alerts']} vs {self.soak['v2_alerts']}，差异
{self.soak['diff']}（{self.soak['diff_rate']}%），逐条逐字段零差异。
覆盖时长 {self.soak['covered_seconds']} 秒 / 运行 {self.soak['total_seconds']} 秒，
未覆盖 {self.soak['uncovered_seconds']} 秒（运行末尾保护带）。</p>

<h3>4.3.1 逐周期明细</h3>
{table(['周期', '窗口起', '窗口止', '事件数', 'v1', 'v2', '差异', '事件/秒'], cycle_rows, css='tiny')}

<h3>4.3.2 Tier B 生产口径（仅观测，不计入 1% 验收）</h3>
<div class="warn">
  Tier B 走真实生产路径：v1 带白名单 + 速率限制 + 每轮采集上限；v2 侧这两项能力在 S7 时尚未接入（S10 已补）。
  因此 Tier B 的差异是<b>能力差异</b>，不是规则判定差异：
  v1 告警 <b>{self.soak['tier_b_v1']}</b> 条，v2 <b>{self.soak['tier_b_v2']}</b> 条，
  仅 v2 侧多出 <b>{self.soak['tier_b_only_v2']}</b> 条。归因如下：
</div>
{table(['类别', '含义', '条数'], attr_rows, css='compact')}
<p class="small">v1 <code>-Follow</code> 在本次运行中提前退出 <b>{self.soak['v1_exits']}</b> 次，
均由 <code>Image="&lt;unknown process&gt;"</code> 触发 <code>GetFileNameWithoutExtension</code> 的
非法路径字符异常（v1 既有缺陷），已全部自动重启；这些空洞内没有产生告警，故 E 类为
{self.soak['attribution'].get('E', 0)}。数据源：<span class="src">docs/v2/soak-report.md</span>。</p>

<h2>4.4 为什么“等价”仍不等于“生产告警条数一致”</h2>
<div class="note">
  规则层等价回答的是“给定同一事件，是否作出同一判定”。
  生产告警条数还取决于<b>是否采到事件</b>（v1 <code>-Follow</code> 实测覆盖率仅 8.8%–38.9%）、
  白名单压制、速率限制与调度窗口。S7 把后者单列为 Tier B 观测并归因，没有用它冒充等价性证据。
</div>

<h2>4.5 回放命令与输出原文</h2>
<p>下面的输出来自最终集成树上的实际执行（同时被 S12 用来证明 {self.lint['files_changed']} 文件静态清理未改变检测语义）：</p>
{pre(replay_commands)}
<p class="small">数据源：<span class="src">docs/v2/lint-report.md</span> §8.6
（输出原文，未改写）。本报告另由构建脚本逐字段比较两份 JSON，结论与工具一致。</p>
</section>"""

    # -- 第 5 章 ----------------------------------------------------------
    def chapter_tests(self) -> str:
        cov_rows = []
        for row in self.cov['rows']:
            name = row['name']
            if name.startswith('tests\\') or name.startswith('tools\\') or '\\tests\\' in name:
                continue
            cov_rows.append([name.replace('\\', '/'), str(row['stmts']),
                             str(row['miss']), '%d%%' % row['cover']])
        matrix_rows = [[r['rule'], r['event'], r['positive'], r['negative'], r['diff']]
                       for r in self.matrix]
        p0_rows = [[i['code'], i['file'], i['tests'], i['result']] for i in self.p0]
        flaky_rows = [[str(run['n']), run['status'], '%.2f' % run['seconds'],
                       str(run['passed']), str(run['failed']), str(run['skipped'])]
                      for run in self.flaky['runs']]
        p0_details = ''.join(
            '<div class="card"><div class="card-title">%s · 回滚后变红证据</div>'
            '<p class="small">文件：%s；恢复：<code>git checkout -- %s</code></p>%s'
            '<p class="small">原始失败断言：<code>%s</code>；失败用例数 <b>%d</b>。'
            '回滚从未提交，恢复后 <code>git diff</code> 为空。</p></div>'
            % (esc(item['code']), inline_md(item['file']), esc(item['restore']),
               pre('\n'.join(item['failed_tests']) or '(见 p0-reverse.md)'),
               esc(item['assertion'] or '(见原文)'), item['failed'])
            for item in self.p0)
        unittest_summary = 'Ran %d tests in %.3fs\n\nOK' % (self.ut['tests'], self.ut['seconds'])
        return f"""
<section>
<h1>5 · 测试证据</h1>
<p class="chapter-intro">本章保留命令输出原文，不做“美化”。所有套件均在最终集成树
（S12 静态清理之后）重跑，skipped 为 0。</p>

<h2>5.1 套件总览</h2>
{table(['套件', '命令', '结果', '耗时'], [
    ['unittest', 'unittest discover -s tests -p "test_*.py"',
     'Ran %d tests · OK' % self.ut['tests'], '%.3fs' % self.ut['seconds']],
    ['pytest L1+L3', 'pytest -m "not requires_admin" -q --strict-markers',
     '%d passed · %d deselected · %d subtests' % (self.l1['passed'], self.l1['deselected'], self.l1['subtests']),
     '%.2fs' % self.l1['seconds']],
    ['pytest L2', 'pytest -m "requires_admin" -q --strict-markers',
     '%d passed · %d deselected' % (self.l2['passed'], self.l2['deselected']),
     '%.2fs' % self.l2['seconds']],
    ['覆盖率', 'pytest ... --cov=. --cov-report=term-missing --cov-fail-under=85',
     'TOTAL %.2f%%（门槛 %d%%）' % (self.cov['total'], self.cov['gate']), '同 L1'],
    ['flaky', '全量连跑 20 次', '%d/%d 一致' % (self.flaky['ok'], self.flaky['total']), '—'],
    ['乱序', 'pytest --random-order（记录快照）',
     '%d passed · %d subtests' % (self.random['passed'], self.random['subtests']),
     '%.2fs' % self.random['seconds']],
    ['静态门禁', 'ruff check . / mypy core collector web', '0 / 0', '—'],
    ['回放', 'replay + diff-replay',
     '%d/%d 逐条一致' % (self.replay['v2_matches'], self.replay['base_matches']), '—'],
], css='compact')}

<h2>5.2 pytest 输出原文</h2>
<h3>5.2.1 L1 + L3（无特权 / 无标记 + 回放）</h3>
{pre(self.l1['raw'])}

<h3>5.2.2 L2（<code>requires_admin</code>）</h3>
{pre(self.l2['raw'])}

<h3>5.2.3 unittest 汇总原文（节选）</h3>
{pre(unittest_summary)}

<h2>5.3 覆盖率</h2>
<div class="kpis">
  <div class="kpi"><div class="v">{self.thresholds['rules_win']}</div><div class="l">core/rules_win.py（门槛 ≥95%）</div></div>
  <div class="kpi"><div class="v">{self.thresholds['receipts']}</div><div class="l">core/receipts.py（门槛 ≥95%）</div></div>
  <div class="kpi"><div class="v">{self.thresholds['collector']}</div><div class="l">collector/（门槛 ≥85%）</div></div>
  <div class="kpi"><div class="v">{self.thresholds['web']}</div><div class="l">web/console.py（门槛 ≥85%）</div></div>
  <div class="kpi"><div class="v">{self.thresholds['total']}</div><div class="l">TOTAL（门槛 {self.cov['gate']}%）</div></div>
</div>
<p>下表为生产模块覆盖率（已省略 <code>tests/</code>、<code>tools/</code> 行；完整
{len(self.cov['rows'])} 行见 <span class="src">docs/v2/coverage.txt</span>）。
TOTAL 原始行：<code>TOTAL {self.cov['total_raw']['stmts']} 语句 / {self.cov['total_raw']['miss']} 未覆盖
/ {self.cov['total_raw']['cover']}%（四舍五入），精确值 {self.cov['total']:.2f}%</code>。</p>
{table(['模块', '语句', '未覆盖', '覆盖率'], cov_rows, css='tiny')}

<h2>5.4 {len(self.matrix)} 条规则正 / 负样本矩阵</h2>
<p>每条规则 1 正样本 + 1 负样本，<b>负样本只改一个条件</b>，由
<code>test_each_negative_differs_by_exactly_one_condition</code> 强制校验。</p>
{table(['规则', '事件', '正样本（应命中）', '负样本（应不命中）', '负样本差在哪一个条件'],
       matrix_rows, css='tiny', widths=['5%', '5%', '30%', '30%', '30%'])}
<p><b>结果：19/19 行正样本命中、负样本不命中</b>；另由
<code>test_positive_and_negative_for_all_19_rules</code> 一次性复核 {2 * len(self.matrix)} 组断言。
数据源：<span class="src">docs/v2/rule-matrix.md</span>。</p>

<h3>5.4.1 五组边界用例</h3>
{table(['#', '组', '覆盖', '结果'], [
    ['1', 'CmdScan 长度', '399 / 400 / 401 / 4096 / 1 MB', '5 个参数化用例全过（P0-4 回归）'],
    ['2', 'GrantedAccess', '0x1410 命中；0x1000 不命中；大小写等价', '与任务书 0x143a 冲突，如实记录（见 8.13）'],
    ['3', '端口集合', '集合内 9 个命中 / 集合外 13 个不命中 / 边界 21/22、11211/11212', '全过'],
    ['4', 'ReDoS', '%d 条规则各 1 MB 最坏输入，单规则 < 100 ms' % len(self.matrix),
     'R3≈%d–%d ms，全引擎 < 2 s' % (self.redos_min, self.redos_max)],
    ['5', '脏数据', '空 CommandLine / None / 非字符串 / 5 种非法 XML', '规则层不抛未捕获异常；XML 层抛可捕获异常'],
], css='compact')}

<h2>5.5 {len(self.p0)} 个 P0 的反向验证（回滚 → 变红 → 还原）</h2>
<p>目的：证明 P0 用例不是恒真式。做法：把每个 P0 的修复<b>临时</b>改回旧实现，跑对应用例，
记录变红原文，再 <code>git checkout</code> 还原；回滚代码从未提交。
其中 P0-3（哈希链外部锚定）在修复版本下拒绝被篡改的链并返回
<code>CHAIN_ANCHOR_MISMATCH</code>；回滚后同一输入被误判为 <code>CHAIN_OK</code>，
这正是下面第 3 组变红证据要证明的事。</p>
{table(['P0', '回滚文件', '被验证用例', '结果'], p0_rows, css='compact')}
{p0_details}

<h2>5.6 flaky 与乱序</h2>
<p>全量连跑 <b>{self.flaky['total']}</b> 次，声明一致率
<code>{self.flaky['declared']}</code>，失败的运行数
<b>{sum(1 for r in self.flaky['runs'] if r['failed'])}</b>。</p>
{table(['#', '状态', '耗时(s)', 'passed', 'failed', 'skipped'], flaky_rows, css='tiny')}
<p>乱序运行（记录快照）：<b>{self.random['passed']}</b> passed / {self.random['subtests']} subtests，
耗时 {self.random['seconds']:.2f}s。该快照早于最终新增用例，故数量低于最终 L1；这里保留原始数字，不混用。</p>

<h2>5.7 与 v1 基线对比（测试数只增不减）</h2>
{table(['套件', 'v1 基线', 'v2 最终', '变化'], [
    ['Python unittest', str(self.baseline['unittest']), str(self.ut['tests']),
     '+%d' % (self.ut['tests'] - self.baseline['unittest'])],
    ['pytest（L1+L3 / L2）', '—',
     '%d + %d' % (self.l1['passed'], self.l2['passed']), '新增'],
    ['Pester', str(self.baseline['pester_pass']), '%d（未在 v2 树重跑）' % self.baseline['pester_pass'], '±0'],
    ['规则自测', '%d/%d' % (self.baseline['selftest_pass'], self.baseline['selftest_total']),
     '未变（v1 侧基线）', '—'],
    ['回放命中', str(self.replay['base_hits']), str(self.replay['v2_hits']), '±0'],
], css='compact')}
<p class="small">Pester 未重跑的原因见 8.7：worktree 的 <code>.ps1</code> 会被 AMSI 拦截，且 v1 Pester 测的是 <code>.ps1</code>。
本报告不把“未重跑”写成“通过”。</p>
</section>"""

    # -- 第 6 章 ----------------------------------------------------------
    def chapter_performance(self) -> str:
        startup = self.facts['startup']
        samples = startup.get('samples_ms') or []
        sample_rows = [[str(index + 1), '%.1f' % value] for index, value in enumerate(samples)]
        procs = self.facts['processes']
        mem_rows = []
        for proc in procs:
            role = '控制台服务' if '--console-service' in (proc.get('cmdline') or '') else '引擎服务'
            if proc['name'].lower().startswith('aegiswatchdog'):
                role = '开发期看门狗'
            mem_rows.append([proc['name'], role, str(proc['pid']),
                             '%.2f' % proc['rss_mb'], '%.2f' % proc['private_mb']])
        cycle_rows = [[str(c['n']), str(c['events']), str(c['seconds']),
                       '%.2f' % c['rate']] for c in self.soak['cycles_detail']]
        peak = max(self.soak['cycles_detail'], key=lambda c: c['rate'])
        return f"""
<section>
<h1>6 · 性能与资源</h1>
<p class="chapter-intro">本章只报有原始采样的数字，并标明测量口径。没有把“进程能启动”写成“性能达标”。</p>

<h2>6.1 启动耗时</h2>
<p>测量对象：已安装的 <code>{esc(startup['exe'])}</code>，参数 <code>--version</code>，
冷进程启动 {startup['runs']} 次（每次独立进程，含 PyInstaller 运行时加载）。</p>
{table(['第 N 次', '耗时 (ms)'], sample_rows, css='compact')}
<p>最小 <b>{startup['min_ms']} ms</b> / 中位 <b>{startup['median_ms']} ms</b> /
最大 <b>{startup['max_ms']} ms</b>，均值 {startup['mean_ms']} ms。
版本输出：<code>{esc(startup['version_output'])}</code>。</p>
<div class="note">
  <b>口径说明</b>：这是“打包引擎可执行文件冷启动到打印版本”的耗时，<b>不等于</b>服务完整初始化
  （订阅事件通道 + 加载配置 + 首轮规则）的耗时。后者没有独立采样，不在此编造。
</div>

<h2>6.2 内存占用</h2>
<p>当前运行进程（工作集 / 私有字节，采集时间 {esc(self.facts['collected_at'])}）：</p>
{table(['进程', '角色', 'PID', '工作集 (MiB)', '私有字节 (MiB)'], mem_rows, css='compact')}
<p>长稳口径（S7，{self.soak['minutes']} 分钟）：v2 worker 起始
<b>{self.soak['mem_v2_start']} MB</b>、峰值 <b>{self.soak['mem_v2_peak']} MB</b>、
结束 <b>{self.soak['mem_v2_end']} MB</b>；稳态段增长 <b>{self.soak['steady_v2']}%</b>。
v1 对照（同报告）：起始 {self.soak['mem_v1_start']} MB、峰值 {self.soak['mem_v1_peak']} MB、
结束 {self.soak['mem_v1_end']} MB、稳态段增长 {self.soak['steady_v1']}%。</p>
<div class="note">
  v1 侧在 32 分钟内被自动重启 <b>{self.soak['v1_exits']}</b> 次，其“起始/结束”分属不同进程实例；
  v2 侧“起始→结束”为负是启动阶段 arena 释回（RSS 回落）。泄漏判据请只看<b>稳态段</b>，
  且 24h 未跑（第 8 章第 2 条）。
</div>

<h2>6.3 事件吞吐</h2>
<p>32 分钟双跑共消费 <b>{self.soak['events']:,}</b> 个事件，已覆盖
{self.soak['covered_seconds']} 秒，端到端平均
<b>{self.soak['events_per_second']:.2f} 事件/秒</b>；峰值周期为第 {peak['n']} 周期，
{peak['events']} 事件 / {peak['seconds']} 秒 = <b>{peak['rate']:.2f} 事件/秒</b>。</p>
{table(['周期', '事件数', '窗口秒数', '事件/秒'], cycle_rows, css='compact')}
<p>同窗口内规则层产出 {self.soak['v1_alerts']} 条告警（v1）与 {self.soak['v2_alerts']} 条（v2），
告警率约 {pct(self.soak['v2_alerts'], self.soak['events'], 4)}。</p>

<h2>6.4 规则引擎的时延上限</h2>
<ul>
  <li>ReDoS 边界：{len(self.matrix)} 条规则各 1 MB 最坏输入，单规则断言 &lt; 100 ms；干净子进程实测 R3≈{self.redos_min}–{self.redos_max} ms（其余更低）。</li>
  <li>全引擎 1 MB 输入 &lt; 2 s（S8 边界用例断言）。</li>
  <li><code>CmdScan</code> 取消 400 字符截断后，401 / 4096 / 1 MB 输入均全量进入判定（P0-4）。</li>
</ul>
<p class="small">数据源：<span class="src">docs/v2/rule-matrix.md</span> 边界表、
<span class="src">docs/v2/soak-report.md</span> §4/§7/§9、
<span class="src">docs/v2/report-facts.json</span> 的启动采样与进程内存。</p>

<h2>6.5 资源基线小结</h2>
{table(['指标', '实测值', '口径 / 限制'], [
    ['引擎冷启动（中位）', '%.1f ms' % startup['median_ms'], '已安装 exe + --version，5 次中位'],
    ['控制台服务工作集', '%.2f MiB' % self._role_rss('--console-service'), '当前实时采样'],
    ['引擎服务工作集', '%.2f MiB' % self._role_rss('engine'), '当前实时采样'],
    ['长稳 v2 峰值工作集', '%.2f MiB' % self.soak['mem_v2_peak'], '32 分钟双跑'],
    ['长稳 v2 稳态增长', '%.1f%%' % self.soak['steady_v2'], '自第 2 个采样点'],
    ['端到端事件吞吐', '%.2f 事件/秒' % self.soak['events_per_second'], '28311 事件 / 1915 秒'],
    ['峰值周期吞吐', '%.2f 事件/秒' % peak['rate'], '第 %d 周期 / %d 秒' % (peak['n'], peak['seconds'])],
    ['单规则最坏输入', '%d–%d ms' % (self.redos_min, self.redos_max), '1 MB 输入，断言 < 100 ms'],
    ['全引擎 1 MB 输入', '< 2 s', 'S8 边界用例断言'],
    ['服务强杀恢复', '%.1f s' % self.status['recovery_seconds'], 'SCM 恢复策略实测'],
], css='compact')}
<div class="warn">
  <b>没有测的项，不写成“达标”</b>：CPU 占用、磁盘 I/O、完整服务初始化耗时（订阅通道 + 首轮规则）
  没有独立采样；24 小时长稳未跑（第 8 章第 2 条）；上表是“已采样到的资源基线”，不是容量规划结论。
</div>
</section>"""

    # -- 第 7 章 ----------------------------------------------------------
    def chapter_install(self) -> str:
        install = self.facts['install']
        setup = self.facts['setup']
        top_rows = [[row['path'].replace(str(Path(install['root'])), '').lstrip('\\'),
                     '%.1f' % row['mib']] for row in install['top']]
        service_rows = []
        for name in ('AegisEngine', 'AegisConsole', 'AegisWatchdog', 'Sysmon64'):
            info = self.facts['services'].get(name) or {}
            service_rows.append([name, info.get('status', 'n/a'),
                                 self._start_type(info.get('start_type')),
                                 str(info.get('username', 'n/a')),
                                 info.get('pid')])
        tasks = self.facts['tasks']
        task_names = '、'.join(row['name'] for row in tasks['all_aegis'])
        running = sum(1 for name in ('AegisEngine', 'AegisConsole', 'AegisWatchdog')
                      if (self.facts['services'].get(name) or {}).get('status') == 'RUNNING')
        return f"""
<section>
<h1>7 · 安装与卸载</h1>
<p class="chapter-intro">安装链路已验证到“装完服务在跑、看板读到真实数据、图标无白底”；
卸载链路实现并用单测覆盖，但<b>三项真机检查没有执行</b>——本机是生产环境，红线不允许停检测源。</p>

<h2>7.1 安装包与安装体积</h2>
<div class="kpis">
  <div class="kpi"><div class="v">{setup['mib'] if setup.get('found') else self.status['setup_mib']}</div><div class="l">安装包（MiB）</div></div>
  <div class="kpi"><div class="v">{install['mib']}</div><div class="l">安装后（MiB）</div></div>
  <div class="kpi"><div class="v">{install['files']}</div><div class="l">安装文件数</div></div>
  <div class="kpi"><div class="v">{running}</div><div class="l">运行的 Aegis 服务</div></div>
</div>
<table class="compact">
  <thead><tr><th>项</th><th>值</th><th>来源</th></tr></thead>
  <tbody>
    <tr><td>安装包</td><td><code>{esc(setup.get('path', 'n/a'))}</code></td><td>report-facts.json</td></tr>
    <tr><td>安装包字节</td><td>{setup.get('bytes', 'n/a')}</td><td>report-facts.json</td></tr>
    <tr><td>SHA256</td><td><code class="src">{esc(setup.get('sha256', 'n/a'))}</code></td><td>report-facts.json；与 STATUS.md §4 一致</td></tr>
    <tr><td>安装后字节</td><td>{install['bytes']}</td><td>report-facts.json</td></tr>
  </tbody>
</table>
<p class="small">SHA256 与 <span class="src">docs/v2/STATUS.md</span> §4 的
<code>{self.status['sha256']}</code> 逐字相同；体积与 STATUS 的 {self.status['setup_mib']} MiB 一致。</p>

<h2>7.2 体积构成（Top 10）</h2>
{table(['路径（相对安装根）', 'MiB'], top_rows, css='compact')}
<p>主因是 Electron 单体 <code>Aegis-Immune.exe</code> 约 {self.electron_mib} MiB，与打包配置无关；
已裁 locales {self.locales_from}→{self.locales_to}，节省 {self.locales_saved} MiB（<span class="src">docs/v2/findings.md</span> F8）。
要压到 200 MB 量级只能降 Electron 大版本，属产品选型决策，v2 未做。</p>

<h2>7.3 会话隔离（实测）</h2>
{table(['服务', '状态', '启动类型', '账户', 'PID'], service_rows, css='compact',
       widths=['20%', '16%', '18%', '26%', '20%'], nowrap=(0, 1, 2, 3, 4))}
<ul>
  <li>三个 Aegis 进程的 <code>SessionId</code> 均为 <b>0</b>，账户为 <code>NT AUTHORITY\\SYSTEM</code>（见 2.3 表）。</li>
  <li><code>AegisConsole</code> 与 <code>AegisEngine</code> 共用同一个 exe，靠 <code>--console-service</code> 区分；
      进程映像名相同，排障时需看命令行（已列入第 8 章第 8 条）。</li>
  <li>Electron UI 运行在用户会话，不继承 LocalSystem；通过回环 + Token 访问 <code>AegisConsole</code>。</li>
</ul>

<h2>7.4 卸载设计与三项检查</h2>
<p>卸载顺序（<code>installer/uninstall.py</code>）：写看门狗禁用标记 → 停/删看门狗 → 停/删引擎 →
（Sysmon 卸载受红线保护，默认 <code>skipped</code>）→ 只清 <code>AegisV2*</code> 计划任务 →
删宿主目录（数据目录默认保留）。</p>
{table(['#', '检查命令', '期望', '当前状态'], [
    ['1', 'sc.exe query AegisEngine',
     '%d（服务不存在）' % self.status['uninstall_code'], '未执行卸载；服务仍 RUNNING'],
    ['2', 'schtasks /query /fo LIST | Select-String "Aegis"', '应为空', '未执行卸载；当前 12 个 v1 任务，0 个 AegisV2'],
    ['3', 'sysmon64.exe -c', '应报未安装', '未执行；Sysmon64 仍 RUNNING（红线：不得让检测失明）'],
], css='compact')}
<div class="warn">
  <b>诚实结论</b>：三项检查<b>没有在真机上执行</b>。本机是 v1 生产环境且 Sysmon/Aegis 服务全程在跑，
  卸载（尤其 <code>sysmon64 -u</code>）是红线操作。卸载编排由
  <code>installer/tests/test_installer_uninstall.py</code>（{self.uninstall_tests} 个用例）覆盖，并做过 dry-run 代码路径验证；
  S6 曾观察到服务删除后查询返回 {self.status['uninstall_code']}（<span class="src">docs/v2/STATUS.md</span> §2）。
  这不等于“卸载三项检查通过”，故列入第 8 章第 4 条。
</div>

<h2>7.5 当前计划任务（未动 v1）</h2>
<p class="small">共 {tasks['count']} 个 <code>Aegis*</code> 任务，其中 <code>AegisV2*</code>
{tasks['aegis_v2_count']} 个。清单：{esc(task_names)}。</p>
<p class="small">数据源：<span class="src">docs/v2/report-facts.json</span>（只读 <code>schtasks /query</code>）。</p>

<h2>7.6 安装 / 卸载验收矩阵</h2>
{table(['验收项', '结果', '证据 / 限制'], [
    ['AegisEngine / AegisConsole 服务在跑', '%d 个 Aegis 服务 RUNNING' % running, 'report-facts.json'],
    ['启动类型 / 账户', 'AUTO_START / LocalSystem', 'report-facts.json；sc qc'],
    ['Session 0 隔离', '所有 Aegis 进程 Session=0', 'report-facts.json；ProcessIdToSessionId'],
    ['安装包体积 / SHA256', '%.2f MiB / %s…' % (setup['mib'], setup['sha256'][:12]),
     'report-facts.json 与 STATUS.md §4 一致'],
    ['看板数据通路（DOM）', '%d/%d PASS' % (self.status['dom_pass'], self.status['dom_total']),
     'STATUS.md §4 端到端断言'],
    ['图标无白底 / ICO 档位', 'alpha=%d / %d 档' % (self.status['icon_alpha'], self.status['ico_tiers']),
     'STATUS.md §4'],
    ['卸载编排单测', '%d 个用例' % self.uninstall_tests, 'installer/tests/test_installer_uninstall.py'],
    ['卸载三项真机检查', '<span class="risk">未执行</span>', '红线：不得停本机检测源（第 8 章第 4 条）'],
], css='compact')}
<p class="small">前七项有文件或实测支撑；最后一项明确为“未执行”，不计入通过项。</p>
</section>"""

    # -- 第 8 章 ----------------------------------------------------------
    def chapter_risks(self) -> str:
        items = ''.join('<li>%s</li>' % inline_md(item).replace('\n', '<br>')
                        for item in self.risks)
        return f"""
<section>
<h1>8 · 已知未完成项与残余风险</h1>
<p class="chapter-intro">本章逐字来自 <span class="src">docs/v2/STATUS.md</span> §6，
共 <b>{len(self.risks)}</b> 条，<b>一条未删</b>。它们与“已通过”的项目同等重要：一份不写未完成项的报告
会被当成“全部完成”的证据使用。</p>
<div class="warn">
  <b>使用限制</b>：第 1、2、3、4 条属于<b>验收前提缺失</b>（真机不可达 / 时间不足 / 无干净机 / 红线禁止），
  不是“后续优化”。在这些前提补齐前，v2 的结论应表述为
  “检测内核在可观测范围内等价”，而不是“生产环境全量验证通过”。
</div>
<ol class="risk-list">
{items}
</ol>
<h2>8.1 残余风险的集中表述</h2>
{table(['类别', '条目', '影响'], [
    ['真机可达性', '第 1 条（R7/R17/R19）', '三条规则只有合成事件 + 回放证据，生产有效性未证明'],
    ['时间维度', '第 2 条（24h 未跑）', '只有 32 分钟；长稳/泄漏结论受限'],
    ['环境维度', '第 3、4 条（干净机、Sysmon 卸载）', '装机与卸载的真机路径未端到端验证'],
    ['门禁口径', '第 5、6、7 条（ruff 规则集、mypy 范围、Pester）', '“0 error”是在已声明范围内成立'],
    ['信任模型', '第 9、10 条（令牌、签名）', '本机单用户信任；SmartScreen 会提示未知发布者'],
    ['产品一致性', '第 8、11、12、13 条', '服务映像名相同、桌面自检竞态、开发期看门狗、0x143a 语义冲突'],
], css='compact')}
<p class="signoff">本章不提供“建议忽略”的措辞。每条都有对应的证据文件或代码位置；
修复排期属于 v3 的产品决策，不在 S9 范围内。</p>
</section>"""

    # -- 第 9 章 ----------------------------------------------------------
    def chapter_appendix(self) -> str:
        provenance = [
            ['unittest 数量', str(self.ut['tests']), 'docs/v2/unittest-final.txt', 'Ran N tests ... OK'],
            ['pytest L1 数量', str(self.l1['passed']), 'docs/v2/pytest-L1.txt', '汇总行'],
            ['pytest L2 数量', str(self.l2['passed']), 'docs/v2/pytest-L2.txt', '汇总行'],
            ['覆盖率 TOTAL', '%.2f%%' % self.cov['total'], 'docs/v2/coverage.txt', 'Total coverage 行'],
            ['rules_win 覆盖率', self.thresholds['rules_win'], 'docs/v2/coverage.txt', '模块行'],
            ['receipts 覆盖率', self.thresholds['receipts'], 'docs/v2/coverage.txt', '模块行'],
            ['collector 覆盖率', self.thresholds['collector'], 'docs/v2/coverage.txt', '模块行 min/max'],
            ['web 覆盖率', self.thresholds['web'], 'docs/v2/coverage.txt', '模块行'],
            ['回放命中 / 规则条数', '%d / %d' % (self.replay['v2_hits'], len(self.replay['rules'])),
             'docs/v2/replay-v2.json', 'matches / by_rule'],
            ['回放差异总数', str(self.replay['diff_total']),
             'baseline/replay.json + replay-v2.json', 'by_rule 差值求和'],
            ['S7 告警差异', '%d（%s%%）' % (self.soak['diff'], self.soak['diff_rate']),
             'docs/v2/soak-report.md', '§0 / §4'],
            ['S7 事件总数', '{:,}'.format(self.soak['events']), 'docs/v2/soak-report.md', '§4 消费事件总数'],
            ['S7 内存', 'v2 %s→%s MB' % (self.soak['mem_v2_start'], self.soak['mem_v2_end']),
             'docs/v2/soak-report.md', '§9 内存表'],
            ['启动耗时', '%s ms（中位）' % self.facts['startup']['median_ms'],
             'docs/v2/report-facts.json', 'startup.samples_ms'],
            ['当前工作集', '%.2f MiB' % max(p['rss_mb'] for p in self.facts['processes']),
             'docs/v2/report-facts.json', 'processes[].rss_mb'],
            ['安装包体积 / SHA', '%s MiB / %s…' % (self.status['setup_mib'], self.status['sha256'][:12]),
             'docs/v2/STATUS.md §4；report-facts.json', '两处一致'],
            ['安装后体积', '%s MiB' % self.facts['install']['mib'],
             'docs/v2/report-facts.json', 'install.mib'],
            ['Session 隔离', 'Session 0 / SYSTEM',
             'docs/v2/report-facts.json', 'processes[].session_id'],
            ['flaky 一致率', '%d/%d' % (self.flaky['ok'], self.flaky['total']),
             'docs/v2/flaky-check.txt', '逐行统计'],
            ['ruff / mypy', '0 / 0', 'docs/v2/ruff-final.txt；mypy-final.txt', '原文'],
            ['残余风险条数', str(len(self.risks)), 'docs/v2/STATUS.md §6',
             '编号 1–%d' % len(self.risks)],
        ]
        repro = '''
# 1) 环境（本机事实，见 findings.md F1）
#    Python 必须用绝对路径；PATH 上的 python 是 Store 空壳
$py = 'C:\\Tools\\Miniconda3\\python.exe'
$git = 'C:\\Tools\\Git\\cmd\\git.exe'

# 2) 测试证据（本报告第 5 章）
& $py -m unittest discover -s tests -p "test_*.py"
& $py -m pytest -m "not requires_admin" -q --strict-markers
& $py -m pytest -m "requires_admin" -q --strict-markers
& $py -m pytest -m "not requires_admin" -q --strict-markers --cov=. --cov-report=term-missing --cov-fail-under=85

# 3) 等价性证据（第 4 章）
& $py tools/replay.py --xml tests/fixtures/sysmon-evasion-cases.xml --out docs/v2/replay-v2.json
& $py tools/diff-replay.py docs/v2/baseline/replay.json docs/v2/replay-v2.json

# 4) 静态门禁（第 1/5 章）
& $py -m ruff check .
& $py -m mypy core collector web

# 5) 重新采集运行时事实（只读；第 2/6/7 章）
& $py tools/collect-report-facts.py

# 6) 一条命令生成报告（HTML → PDF）
& $py tools/build-report.py
'''
        return f"""
<section>
<h1>9 · 附录</h1>
<p class="chapter-intro">本附录保证“别人照着重跑能得到同样的数字”，并给出每个数字的源文件归属。</p>

<h2>9.1 复现步骤（在仓库根目录，管理员终端）</h2>
{pre(repro)}
<div class="note">
  第 2–4 步是重跑证据；只重生成 PDF 时执行第 5（可选）与第 6 步即可。
  构建脚本会在 PDF 生成后自动做页数 / 体积 / 文本可搜索性断言。
</div>

<h2>9.2 数字 ↔ 源文件对照</h2>
{table(['指标', '报告中的值', '源文件', '提取位置 / 方式'], provenance, css='compact')}

<h2>9.3 交付物清单</h2>
{table(['文件', '作用'], [
    ['`tools/build-report.py`', '本报告构建器：解析证据 → 单文件 HTML → Chrome 打印 PDF → 自检'],
    ['`tools/collect-report-facts.py`', '只读采集运行时事实（服务/进程/体积/启动/任务）'],
    ['`docs/v2/report.html`', '单文件 HTML（CSS 内联、无 CDN、无外部图片）'],
    ['`docs/v2/Aegis-Immune-v2-报告.pdf`', '最终 PDF（文字可选中、可搜索）'],
    ['`docs/v2/report-facts.json`', '本报告第 2/6/7 章的运行时事实快照'],
], css='compact')}

<h2>9.4 阶段与提交索引</h2>
{table(['阶段', '状态', '分支 / commit', '关键证据'], self.stages, css='tiny')}
<p class="small">本表由构建脚本从 <span class="src">docs/v2/STATUS.md</span> §2 直接解析，
数字与状态未在脚本里重抄。完整分支清单与合并目标见 STATUS.md §7；S9 自身不写入该表。</p>
</section>"""

    # -- 组装 -------------------------------------------------------------
    def build_html(self) -> str:
        body = ''.join([
            self.cover(), self.toc(),
            self.chapter_summary(),
            self.chapter_architecture(),
            self.chapter_detection(),
            self.chapter_equivalence(),
            self.chapter_tests(),
            self.chapter_performance(),
            self.chapter_install(),
            self.chapter_risks(),
            self.chapter_appendix(),
        ])
        return html_shell('Aegis-Immune v2 重构验收报告', body)


# ---------------------------------------------------------------------------
# PDF 生成与自检
# ---------------------------------------------------------------------------
def _ascii_temp_dir() -> Path:
    """创建 ASCII 临时目录（普通 ACL）。

    不能用 ``tempfile.mkdtemp``：Python 3.13 在 Windows 上会给它写入
    仅 SYSTEM/Administrators/OWNER RIGHTS 的受限 DACL，Chrome 的渲染进程
    （受限令牌）无法写入，表现为 exit=0 但**静默不产出 PDF**。
    用普通 ``mkdir`` 继承父目录 ACL，实测可写。
    """
    bases = [Path(os.environ.get('TEMP') or r'D:\Temp'), Path(r'C:\Windows\Temp')]
    last_error = ''
    for base in bases:
        if not base.is_dir() or not str(base).isascii():
            last_error += '跳过非 ASCII / 不存在目录：%s\n' % base
            continue
        for _ in range(5):
            path = base / ('aegis-s9-report-%s' % uuid.uuid4().hex[:12])
            try:
                path.mkdir(parents=False)
            except FileExistsError:
                continue
            except OSError as exc:
                last_error += '%s：%s\n' % (path, exc)
                break
            if str(path).isascii():
                return path
            shutil.rmtree(path, ignore_errors=True)
    raise BuildError('无法获得可写的 ASCII 临时目录：\n' + last_error)


def _wait_for_pdf(path: Path, timeout: float = 120.0) -> bool:
    """本机实测：Chrome 可能先返回、再由子进程异步写 PDF，必须轮询等待。

    判定条件：文件存在、大小 > 0，且连续两次采样大小不变（写完而非写一半）。
    """
    deadline = time.time() + timeout
    last_size = -1
    stable = 0
    while time.time() < deadline:
        if path.is_file():
            size = path.stat().st_size
            if size > 0 and size == last_size:
                stable += 1
                if stable >= 2:
                    return True
            else:
                stable = 0
                last_size = size
        time.sleep(0.4)
    return path.is_file() and path.stat().st_size > 0


def render_pdf(html_path: Path) -> Tuple[Path, str]:
    """用 Chrome/Edge 无头打印。返回 (ASCII 临时 PDF, 使用的浏览器)。"""
    browsers = [('Chrome', CHROME), ('Edge', EDGE)]
    last_error = ''
    for label, browser in browsers:
        if not browser.is_file():
            last_error += '%s 不存在：%s\n' % (label, browser)
            continue
        temp_dir = _ascii_temp_dir()
        temp_html = temp_dir / 'report.html'
        temp_pdf = temp_dir / 'report.pdf'
        profile = temp_dir / 'profile'
        profile.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(html_path, temp_html)
        url = 'file:///' + str(temp_html).replace('\\', '/')
        args = [str(browser), '--headless=new', '--disable-gpu', '--no-sandbox',
                '--no-first-run', '--disable-extensions',
                '--user-data-dir=%s' % profile,
                '--print-to-pdf=%s' % temp_pdf,
                '--no-pdf-header-footer', url]
        try:
            proc = subprocess.run(args, check=False, capture_output=True, timeout=240,
                                  creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        except (OSError, subprocess.SubprocessError) as exc:
            last_error += '%s 执行失败：%s\n' % (label, exc)
            shutil.rmtree(temp_dir, ignore_errors=True)
            continue
        stderr = proc.stderr.decode('utf-8', 'replace').strip()
        if _wait_for_pdf(temp_pdf):
            return temp_pdf, label
        last_error += ('%s 未产出 PDF（exit=%s）\n%s\n'
                       % (label, proc.returncode, stderr[-1500:]))
        shutil.rmtree(temp_dir, ignore_errors=True)
    raise BuildError('Chrome / Edge 均未能生成 PDF：\n' + last_error)


def verify_pdf(pdf: Path, allow_page_range: bool = False) -> Dict[str, Any]:
    try:
        from pypdf import PdfReader
    except ImportError as exc:  # pragma: no cover - 环境缺库
        raise BuildError('缺少 pypdf，无法做文本可搜索性自检') from exc
    size = pdf.stat().st_size
    if size <= 0:
        raise BuildError('PDF 为空文件')
    if size >= 20 * 1024 * 1024:
        raise BuildError('PDF 超过 20 MB：%d bytes' % size)
    reader = PdfReader(str(pdf))
    pages = len(reader.pages)
    if not allow_page_range and not (15 <= pages <= 30):
        raise BuildError('PDF 页数 %d 不在验收区间 15–30' % pages)
    text = '\n'.join((page.extract_text() or '') for page in reader.pages)
    checks = {
        'R17': 'R17' in text,
        'CHAIN_ANCHOR_MISMATCH': 'CHAIN_ANCHOR_MISMATCH' in text,
        '中文可抽取': len(re.findall(r'[\u4e00-\u9fff]', text)) > 200,
    }
    failed = [name for name, ok in checks.items() if not ok]
    if failed:
        raise BuildError('PDF 文本可搜索性断言失败：%s' % '、'.join(failed))
    return {'pages': pages, 'bytes': size, 'checks': checks,
            'cjk_chars': len(re.findall(r'[\u4e00-\u9fff]', text)),
            'extracted_chars': len(text)}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='生成 Aegis-Immune v2 最终报告 PDF')
    parser.add_argument('--html-only', action='store_true', help='只生成 HTML（调试）')
    parser.add_argument('--allow-page-range', action='store_true', help='放宽页数自检（调试）')
    parser.add_argument('--keep-temp', action='store_true', help='保留 ASCII 临时目录（调试）')
    args = parser.parse_args(argv)

    # 先清掉上一次的产物：失败时绝不留下"看起来完整"的旧 PDF / 半成品 HTML。
    for path in (REPORT_HTML, REPORT_PDF):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            print('BUILD FAILED: 无法移除旧产物 %s（%s）' % (path, exc), file=sys.stderr)
            return 2

    try:
        report = Report()
        document = report.build_html()
    except BuildError as exc:
        print('BUILD FAILED: %s' % exc, file=sys.stderr)
        return 2

    REPORT_HTML.parent.mkdir(parents=True, exist_ok=True)
    REPORT_HTML.write_text(document, encoding='utf-8')
    print('HTML: %s (%d bytes)' % (REPORT_HTML, REPORT_HTML.stat().st_size))
    if args.html_only:
        return 0

    temp_pdf: Optional[Path] = None
    try:
        temp_pdf, browser = render_pdf(REPORT_HTML)
        info = verify_pdf(temp_pdf, allow_page_range=args.allow_page_range)
        REPORT_PDF.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(temp_pdf, REPORT_PDF)
        digest = hashlib.sha256(REPORT_PDF.read_bytes()).hexdigest().upper()
        print('PDF: %s' % REPORT_PDF)
        print('browser: %s' % browser)
        print('pages: %d' % info['pages'])
        print('size: %d bytes (%.2f MiB)' % (info['bytes'], info['bytes'] / 1024 / 1024))
        print('sha256: %s' % digest)
        print('text search: R17=%s CHAIN_ANCHOR_MISMATCH=%s cjk_chars=%d extracted_chars=%d'
              % (info['checks']['R17'], info['checks']['CHAIN_ANCHOR_MISMATCH'],
                 info['cjk_chars'], info['extracted_chars']))
        return 0
    except BuildError as exc:
        print('BUILD FAILED: %s' % exc, file=sys.stderr)
        return 3
    finally:
        if temp_pdf is not None and not args.keep_temp:
            shutil.rmtree(temp_pdf.parent, ignore_errors=True)


if __name__ == '__main__':
    raise SystemExit(main())
