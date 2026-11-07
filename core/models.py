"""统一数据模型：Event / Alert / Tolerance。

字段命名与现有 Windows 侧的 `Sysmon-Alerts.jsonl` 保持兼容（ts/rule/level/image/...），
这样迁移期间两套实现写出的告警可以用同一个控制台查看。
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

SCHEMA_EVENT = 'aegis-event/v1'
SCHEMA_ALERT = 'aegis-alert/v1'

# 事件类型（适配器负责把原始日志映射到这里）
EVENT_PROCESS_CREATE = 'process_create'
EVENT_NETWORK_CONNECT = 'network_connect'
EVENT_FILE_CREATE = 'file_create'
EVENT_REGISTRY_WRITE = 'registry_write'
EVENT_PROCESS_ACCESS = 'process_access'
EVENT_REMOTE_THREAD = 'remote_thread'
EVENT_OTHER = 'other'


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec='seconds')


@dataclass
class Process:
    name: str = ''
    path: str = ''
    pid: Optional[int] = None
    ppid: Optional[int] = None
    command_line: str = ''

    def to_dict(self) -> Dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v not in ('', None)}


@dataclass
class Event:
    """标准事件：所有平台适配器的唯一输出格式。"""

    event_type: str = EVENT_OTHER
    ts: str = field(default_factory=_now_iso)
    host: str = ''
    os: str = ''
    process: Process = field(default_factory=Process)
    parent: Process = field(default_factory=Process)
    target: Dict[str, Any] = field(default_factory=dict)
    raw_source: str = ''
    raw_id: str = ''
    schema: str = SCHEMA_EVENT

    # ---- 便捷访问 ----
    @property
    def image(self) -> str:
        return self.process.path or self.process.name

    @property
    def command_line(self) -> str:
        return self.process.command_line

    @property
    def parent_image(self) -> str:
        return self.parent.path or self.parent.name

    def to_dict(self) -> Dict[str, Any]:
        d = {
            'schema': self.schema,
            'event_type': self.event_type,
            'ts': self.ts,
            'host': self.host,
            'os': self.os,
            'process': self.process.to_dict(),
            'parent': self.parent.to_dict(),
            'target': self.target,
            'raw_source': self.raw_source,
            'raw_id': self.raw_id,
        }
        return d

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> 'Event':
        d = dict(d or {})
        return cls(
            event_type=d.get('event_type', EVENT_OTHER),
            ts=d.get('ts', _now_iso()),
            host=d.get('host', ''),
            os=d.get('os', ''),
            process=Process(**(d.get('process') or {})),
            parent=Process(**(d.get('parent') or {})),
            target=d.get('target') or {},
            raw_source=d.get('raw_source', ''),
            raw_id=d.get('raw_id', ''),
            schema=d.get('schema', SCHEMA_EVENT),
        )

    @classmethod
    def from_json(cls, line: str) -> 'Event':
        return cls.from_dict(json.loads(line))


@dataclass
class Alert:
    """告警：字段与 Windows 侧 Sysmon-Alerts.jsonl 对齐。"""

    rule: str
    rule_name: str
    level: str = 'medium'          # high / medium / low
    technique: str = ''
    ts: str = field(default_factory=_now_iso)
    host: str = ''
    os: str = ''
    image: str = ''
    parent: str = ''
    cmdline: str = ''
    target: str = ''
    detail: str = ''
    pid: Optional[int] = None
    schema: str = SCHEMA_ALERT

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop('schema', None)
        return {'schema': self.schema, **d}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, separators=(',', ':'))

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> 'Alert':
        d = dict(d or {})
        d.pop('schema', None)
        known = set(cls.__dataclass_fields__.keys()) - {'schema'}
        return cls(**{k: v for k, v in d.items() if k in known})


def _tol_norm(value: Any) -> str:
    """白名单条目归一化（与 policy._norm_name 同语义）。"""
    return (value or '').strip().lower()


class Tolerance:
    """免疫耐受清单（与 computer/immune-tolerance.json 结构兼容）。"""

    def __init__(self, data: Optional[Dict[str, Any]] = None, source: str = 'default(empty)',
                 status: str = 'ok', error: str = ''):
        data = data or {}
        self.version = data.get('version', 0)
        self.source = source
        #: ok / missing / error —— fail-closed 判定的依据（见 core/policy.py）
        self.status = status
        self.error = error
        self.hard_paths: List[str] = []
        self.path_prefixes: List[str] = []
        self.cmdline_patterns: List[str] = []
        self.process_names: List[str] = []
        self.forbidden_targets: List[str] = []

        for cat in (data.get('categories') or {}).values():
            if not isinstance(cat, dict):
                continue
            self.hard_paths += list(cat.get('hardPaths') or [])
            self.path_prefixes += list(cat.get('pathPrefixes') or [])
            self.cmdline_patterns += list(cat.get('cmdlinePatterns') or [])
            self.process_names += list(cat.get('processNames') or [])
        self.forbidden_targets += list(data.get('forbiddenTargets') or [])

        self.hard_paths = sorted(set(self.hard_paths))
        self.path_prefixes = sorted(set(self.path_prefixes))
        self.cmdline_patterns = sorted(set(self.cmdline_patterns))
        self.process_names = sorted(set(self.process_names))
        # 预计算的规范化集合：白名单加载后视为不可变，避免每次判定都重建集合
        self._process_norm = frozenset(_tol_norm(x) for x in self.process_names)
        self._forbidden_norm = frozenset(_tol_norm(x) for x in self.forbidden_targets)
        self._hard_paths_lower = tuple((x or '').lower() for x in self.hard_paths if x)
        self._path_prefixes_lower = tuple((x or '').lower() for x in self.path_prefixes if x)

    @property
    def degraded(self) -> bool:
        """白名单是否处于不可信状态（缺失/解析失败）。安全动作必须据此拒绝执行。"""
        return self.status != 'ok'

    @property
    def count(self) -> int:
        return (len(self.hard_paths) + len(self.path_prefixes) + len(self.cmdline_patterns)
                + len(self.process_names) + len(self.forbidden_targets))

    def to_dict(self) -> Dict[str, Any]:
        return {
            'version': self.version,
            'source': self.source,
            'processNames': self.process_names,
            'hardPaths': self.hard_paths,
            'pathPrefixes': self.path_prefixes,
            'cmdlinePatterns': self.cmdline_patterns,
            'forbiddenTargets': self.forbidden_targets,
        }
