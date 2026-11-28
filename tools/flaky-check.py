#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S8.4 · 全量测试一致性（flaky）检查。

连续运行 N 次完整测试套件，解析每次的 passed/failed/skipped/subtests 计数与
退出码；任一次计数不同或退出码非 0 即判定“不一致”，并以非 0 退出。

用法::

    & 'C:\\Tools\\Miniconda3\\python.exe' tools/flaky-check.py --runs 20
    & 'C:\\Tools\\Miniconda3\\python.exe' tools/flaky-check.py --runs 20 \\
        --report docs/v2/flaky-check.json

约束：
  · 不使用 ``time.sleep``；只用子进程的真实耗时；
  · 不修改任何测试/业务代码，只读取 pytest 输出；
  · 默认跑仓库根目录的完整套件（pytest.ini 的 testpaths：tests + service/tests +
    installer/tests；本机是管理员，因此 ``requires_admin`` 的 L2 也包含在内）。
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]

_PATTERNS = {
    'passed': re.compile(r'(\d+) passed'),
    'failed': re.compile(r'(\d+) failed'),
    'skipped': re.compile(r'(\d+) skipped'),
    'subtests': re.compile(r'(\d+) subtests passed'),
    'deselected': re.compile(r'(\d+) deselected'),
    'errors': re.compile(r'(\d+) errors?'),
}


def _counts(output: str) -> Dict[str, int]:
    result: Dict[str, int] = {}
    for key, pattern in _PATTERNS.items():
        match = pattern.search(output)
        result[key] = int(match.group(1)) if match else 0
    return result


def _signature(counts: Dict[str, int], returncode: int) -> str:
    return (
        'rc=%(rc)d passed=%(passed)d failed=%(failed)d skipped=%(skipped)d '
        'subtests=%(subtests)d deselected=%(deselected)d errors=%(errors)d'
        % {**counts, 'rc': returncode}
    )


def run_once(python: str, pytest_args: List[str], timeout: int) -> Dict[str, object]:
    command = [python, '-m', 'pytest', '-q', '-p', 'no:cacheprovider', *pytest_args]
    started = time.perf_counter()
    completed = subprocess.run(
        command, cwd=str(ROOT), capture_output=True, text=True,
        encoding='utf-8', errors='replace', timeout=timeout, check=False)
    elapsed = time.perf_counter() - started
    output = (completed.stdout or '') + (completed.stderr or '')
    counts = _counts(output)
    return {
        'returncode': completed.returncode,
        'counts': counts,
        'signature': _signature(counts, completed.returncode),
        'duration_seconds': round(elapsed, 2),
        'output_tail': output.strip().splitlines()[-3:],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description='连续运行完整 pytest 套件 N 次，检查结果一致性（flaky）')
    parser.add_argument('--runs', type=int, default=20, help='运行次数（默认 20）')
    parser.add_argument('--python', default=sys.executable,
                        help='Python 解释器（默认当前解释器）')
    parser.add_argument('--timeout', type=int, default=1800,
                        help='单次运行超时秒数（默认 1800）')
    parser.add_argument('--pytest-args', default='',
                        help='追加给 pytest 的参数（shell 语法，例如 "-m \\"not requires_admin\\""）')
    parser.add_argument('--unprivileged', action='store_true',
                        help='只跑 L1+L3：等价追加 -m "not requires_admin"（L2 另跑）')
    parser.add_argument('--report', default='',
                        help='把 JSON 报告写到该路径（可选）')
    parser.add_argument('--log', default='',
                        help='把控制台原文同时写到该路径（UTF-8，可选）')
    args = parser.parse_args(argv)

    if args.runs <= 0:
        parser.error('--runs 必须为正整数')
    pytest_args = shlex.split(args.pytest_args) if args.pytest_args.strip() else []
    if args.unprivileged:
        pytest_args += ['-m', 'not requires_admin']

    log_handle = None
    if args.log:
        log_path = Path(args.log)
        if not log_path.is_absolute():
            log_path = ROOT / log_path
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_handle = log_path.open('w', encoding='utf-8', newline='\n')

    def emit(message: str) -> None:
        print(message, flush=True)
        if log_handle is not None:
            log_handle.write(message + '\n')
            log_handle.flush()

    runs: List[Dict[str, object]] = []
    for index in range(1, args.runs + 1):
        result = run_once(args.python, pytest_args, args.timeout)
        runs.append(result)
        emit('[run %02d/%02d] %-9s %6.2fs  %s' % (
            index, args.runs, 'OK' if result['returncode'] == 0 else 'FAILED',
            float(result['duration_seconds']), result['signature']))
        if result['returncode'] != 0:
            emit('    output tail: %r' % (result['output_tail'],))

    signatures = {str(run['signature']) for run in runs}
    consistent = len(signatures) == 1 and all(run['returncode'] == 0 for run in runs)
    reference = runs[0]['signature']
    mismatches = [index + 1 for index, run in enumerate(runs)
                  if run['signature'] != reference]
    summary = {
        'tool': 'flaky-check',
        'runs': args.runs,
        'consistent': consistent,
        'reference_signature': reference,
        'distinct_signatures': sorted(signatures),
        'mismatched_runs': mismatches,
        'pytest_args': pytest_args,
        'results': runs,
    }

    emit('')
    emit('=' * 72)
    emit('FLAKY CHECK: %d/%d 一致' % (args.runs if consistent else 0, args.runs))
    emit('基准签名: %s' % reference)
    if not consistent:
        emit('不一致的运行: %s' % (mismatches or '退出码非 0'))
        for signature in sorted(signatures):
            emit('  - %s' % signature)
    emit('=' * 72)

    if args.report:
        report_path = Path(args.report)
        if not report_path.is_absolute():
            report_path = ROOT / report_path
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n',
                               encoding='utf-8')
        emit('JSON 报告: %s' % report_path)

    if log_handle is not None:
        log_handle.close()
    return 0 if consistent else 1


if __name__ == '__main__':
    raise SystemExit(main())
