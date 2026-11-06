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


class PolicyDegradedError(RuntimeError):
    """白名单缺失或损坏时，调用方（尤其"执行动作"的代码）必须拒绝继续。"""


def load_tolerance(path: Optional[str] = None) -> Tolerance:
    """读取白名单。

    与旧实现的区别（第三方反馈 2026-11-07 修正）：
      · **区分"缺失"与"损坏"**：status = ok / missing / error，调用方可见；
      · 不再把解析失败静默当成"空白名单"（那是 fail-open，安全工具不允许）。
    注意：即便返回 missing/error，``is_forbidden()`` 对系统关键进程**仍然为真**（见下）。
    """
    if not path:
        return Tolerance(source='default(empty)', status='missing')
    if not os.path.isfile(path):
        return Tolerance(source='default(empty)', status='missing')
    try:
        with open(path, 'r', encoding='utf-8-sig') as f:
            data = json.load(f)
    except Exception as e:
        return Tolerance(source=path, status='error', error=str(e)[:300])
    return Tolerance(data, source=path, status='ok')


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
    """禁区：白名单无法豁免（防"加白绕过"）。

    fail-closed 修正（第三方反馈 2026-11-07）：
      · ``_SYSTEM_CRITICAL`` 的判定**不依赖白名单是否加载成功**——
        白名单缺失/损坏时，lsass/csrss/winlogon/wininit/services 依然是禁区；
      · 进程名与路径两条路都查（改 exe 名字、给完整路径都能拦住）。
    """
    name = _norm_name(process_name)
    if name:
        stem = name[:-4] if name.endswith('.exe') else name
        if stem in _SYSTEM_CRITICAL:
            return True
        if name in {_norm_name(f) for f in tol.forbidden_targets}:
            return True
    if path:
        base = os.path.basename(path.replace('\\', '/')).lower()
        stem = base[:-4] if base.endswith('.exe') else base
        if stem in _SYSTEM_CRITICAL:
            return True
    return False


def require_healthy(tol: Tolerance) -> None:
    """动作执行前的硬门槛：白名单必须是 ok，否则抛 PolicyDegradedError。

    用于 feedback §三.2 的建议：真实执行路径上先校验 ``source != 'default(empty)'``。
    """
    if tol.degraded:
        raise PolicyDegradedError(
            '白名单不可信（status=%s, source=%s）：拒绝执行安全动作'
            % (tol.status, tol.source))
