"""FreeBSD 平台适配器包（P5）：FreeBSD audit(4)/BSM → :class:`core.models.Event`。

**Tier 2：只读采集，不做自动处置**（定级依据见 ``docs/跨平台改造方案.md`` 第 4 节；
平台文档见 ``docs/platforms/freebsd.md``）。

FreeBSD 的 ``audit(4)`` 输出就是 BSM token 文本，与 macOS OpenBSM 同源，因此本包
**复用 :mod:`adapters.macos.openbsm` 的 token 解析**，只补 FreeBSD 差异
（短 header 补齐、subject token、return/trailer 边界）——详见
:mod:`adapters.freebsd.audit`。

对外入口：

* :class:`~adapters.freebsd.adapter.FreeBSdAdapter` —— collect / act / verify
* :func:`~adapters.freebsd.audit.parse_events` —— praudit/BSM 文本 → Event 列表
* :func:`~adapters.freebsd.audit.normalize_header_line` / :func:`parse_subject`
  —— FreeBSD 差异处理工具

用法（在仓库根目录执行，需把仓库根加入 sys.path / cwd）::

    from adapters.freebsd import FreeBSdAdapter

    adapter = FreeBSdAdapter(host='freebsd-1')
    events = adapter.collect('/tmp/aegis-praudit-sample.log')   # 离线回放
    events = adapter.collect('/var/audit')                      # 离线回放目录
    events = adapter.collect()                                  # 真实采集（需 FreeBSD + sudo）

数据源诚实声明：只做了 audit(4) 日志 + praudit 文本回放；``/dev/auditpipe``
实时流、远程 ``auditdistd``、BSM 二进制直接解码**未实现**，不声称支持；
**未在 FreeBSD 真机验证**。
"""
from __future__ import annotations

from .adapter import (
    DEFAULT_AUDIT_CONTROL,
    DEFAULT_AUDIT_DIR,
    DEFAULT_AUDIT_LOG,
    FreeBSdAdapter,
)
from .audit import (
    PARSER_SOURCE,
    AuditRecord,
    build_event,
    normalize_header_line,
    parse_events,
    parse_records,
    parse_socket,
    parse_subject,
    parse_text,
    parse_timestamp,
)

#: 别名：兼容 ``FreeBSDAdapter`` 这一更自然的拼写，行为与 ``FreeBSdAdapter`` 相同
FreeBSDAdapter = FreeBSdAdapter

__all__ = [
    'DEFAULT_AUDIT_CONTROL',
    'DEFAULT_AUDIT_DIR',
    'DEFAULT_AUDIT_LOG',
    'FreeBSdAdapter',
    'FreeBSDAdapter',
    'PARSER_SOURCE',
    'AuditRecord',
    'build_event',
    'normalize_header_line',
    'parse_events',
    'parse_records',
    'parse_socket',
    'parse_subject',
    'parse_text',
    'parse_timestamp',
]
__version__ = '0.1.0'
