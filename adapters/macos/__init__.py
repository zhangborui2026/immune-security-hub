"""macOS 平台适配器包（P2）：OpenBSM / praudit → :class:`core.models.Event`。

**Tier 2：只读采集，不做自动处置**（定级依据见
``docs/跨平台改造方案.md`` 第 4 节；平台文档见 ``docs/platforms/macos.md``）。

对外入口：

* :class:`~adapters.macos.adapter.MacOSAdapter` —— collect / act / verify
* :func:`~adapters.macos.openbsm.parse_events` —— praudit 文本 → Event 列表
* :func:`~adapters.macos.openbsm.parse_timestamp` / :func:`parse_socket` —— 纯工具函数

用法（在仓库根目录执行，需把仓库根加入 sys.path / cwd）::

    from adapters.macos import MacOSAdapter
    adapter = MacOSAdapter()
    events = adapter.collect('/tmp/aegis-praudit-sample.log')   # 回放 praudit 文本
    events = adapter.collect()                                  # 真实采集（需 macOS + sudo）

数据源诚实声明：只实现了 OpenBSM（/var/audit + praudit）；统一日志
（``log show --style json``）与 ESF（需 Apple 授权）**未实现**，不声称支持。
"""
from __future__ import annotations

from .adapter import DEFAULT_AUDIT_DIR, DEFAULT_AUDIT_LOG, MacOSAdapter
from .openbsm import (
    AuditRecord,
    parse_events,
    parse_records,
    parse_socket,
    parse_text,
    parse_timestamp,
)

__all__ = [
    'DEFAULT_AUDIT_DIR',
    'DEFAULT_AUDIT_LOG',
    'MacOSAdapter',
    'AuditRecord',
    'parse_events',
    'parse_records',
    'parse_socket',
    'parse_text',
    'parse_timestamp',
]
__version__ = '0.1.0'
