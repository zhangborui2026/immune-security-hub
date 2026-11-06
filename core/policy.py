"""免疫耐受匹配（与 Windows 侧 Load-Immunity.ps1 语义一致）。

对应 PowerShell 的：
  · Get-ImmunityTolerance    → load_tolerance()
  · Test-ImmuneTolerance    → is_tolerated()
  · Test-ForbiddenTarget    → is_forbidden()
"""
from __future__ import annotations

import fnmatch
import json
import os
from typing import Optional

from .models import Tolerance

DEFAULT_TOLERANCE_PATH = os.path.join('computer', 'immune-tolerance.json')

# 与 PowerShell 侧一致：这些系统关键进程永远属于禁区
_SYSTEM_CRITICAL = ('lsass', 'csrss', 'winlogon', 'wininit', 'services')


def load_tolerance(path: Optional[str] = None) -> Tolerance:
    """读取白名单；文件缺失/损坏时返回空结构（不抛异常）。"""
    if not path:
        return Tolerance(source='default(empty)')
    if not os.path.isfile(path):
        return Tolerance(source='default(empty)')
    try:
        with open(path, 'r', encoding='utf-8-sig') as f:
            data = json.load(f)
    except Exception:
        return Tolerance(source='default(empty)')
    return Tolerance(data, source=path)


def _norm_name(name: Optional[str]) -> str:
    return (name or '').strip().lower()


def is_tolerated(tol: Tolerance, process_name: str = '', path: str = '',
                 command_line: str = '') -> bool:
    """命中任意一条白名单规则即视为"自己人"。大小写不敏感。"""
    name = _norm_name(process_name)
    if name and name in {_norm_name(n) for n in tol.process_names}:
        return True

    if path:
        p = path.lower()
        if any(h and p == h.lower() for h in tol.hard_paths):
            return True
        if any(pre and p.startswith(pre.lower()) for pre in tol.path_prefixes):
            return True

    if command_line:
        for pat in tol.cmdline_patterns:
            if pat and fnmatch.fnmatchcase(command_line, pat):
                return True

    return False


def is_forbidden(tol: Tolerance, process_name: str = '', path: str = '') -> bool:
    """禁区：白名单无法豁免（防"加白绕过"）。"""
    name = _norm_name(process_name)
    if name and name in {_norm_name(f) for f in tol.forbidden_targets}:
        return True
    if path:
        base = os.path.basename(path.replace('\\', '/')).lower()
        stem = base[:-4] if base.endswith('.exe') else base
        if stem in _SYSTEM_CRITICAL:
            return True
    return False
