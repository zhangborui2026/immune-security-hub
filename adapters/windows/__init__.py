"""Windows 平台适配器（P0：只读采集 + 干跑动作）。

职责（与 `docs/跨平台改造方案.md` 的 Adapter 契约一致）：
  · `sysmon`  —— 把 Sysmon 原始事件（XML / JSONL）标准化为 `core.models.Event`；
  · `adapter` —— `WindowsAdapter`：可用性探测、只读采集、动作干跑、自检。

平台无关的规则、白名单、回执链都在 `core/`，本包只做 Windows 独有的两件事：
采集与动作翻译。**不执行任何写操作**（`act()` 只生成命令清单）。
"""
from __future__ import annotations

from . import sysmon
from .adapter import WindowsAdapter

__all__ = ['WindowsAdapter', 'sysmon']
__version__ = '0.1.0'
