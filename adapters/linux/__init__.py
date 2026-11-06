"""Linux 平台适配器包（P1）：auditd → :class:`core.models.Event`。

对外入口：

* :class:`~adapters.linux.adapter.LinuxAdapter` —— collect / act / verify
* :func:`~adapters.linux.auditd.parse_events` —— auditd 文本 → Event 列表
* :func:`~adapters.linux.auditd.decode_hex` / :func:`parse_sockaddr` —— 纯工具函数

用法（在仓库根目录执行，需把仓库根加入 sys.path / cwd）::

    from adapters.linux import LinuxAdapter
    adapter = LinuxAdapter()
    events = adapter.collect('/var/log/audit/audit.log')
"""
from __future__ import annotations

from .adapter import DEFAULT_AUDIT_LOG, LinuxAdapter
from .auditd import (
    AuditRecord,
    decode_hex,
    decode_proctitle,
    parse_events,
    parse_kv,
    parse_line,
    parse_sockaddr,
    parse_text,
)

__all__ = [
    'DEFAULT_AUDIT_LOG',
    'LinuxAdapter',
    'AuditRecord',
    'decode_hex',
    'decode_proctitle',
    'parse_events',
    'parse_kv',
    'parse_line',
    'parse_sockaddr',
    'parse_text',
]

from .selfheal import HealResult, SystemdSelfHeal, validate_unit

__all__ = list(globals().get('__all__', [])) + ['HealResult', 'SystemdSelfHeal', 'validate_unit']
