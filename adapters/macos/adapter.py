"""macOS 平台适配器（P2，**Tier 2：只读采集，不做自动处置**）。

职责边界（与 ``docs/跨平台改造方案.md`` 的 Adapter 契约一致）：

* ``collect()``  把 OpenBSM/praudit 文本解析成 :class:`core.models.Event`；
* ``act()``      **永远干跑**（Tier 2 不生成任何处置命令）；
                 ``act(..., dry_run=False)`` 明确抛 ``NotImplementedError``；
* ``verify()``   自检数据源（praudit / /var/audit 日志）是否可用。

数据源诚实声明
--------------
* **已实现**：OpenBSM 审计日志（``/var/audit``，BSM 二进制 → ``praudit -l`` 文本）
  + 解析 ``praudit`` 文本。这是 P2 的唯一采集实现。
* **未实现**：统一日志（``log show --style json``）仅作为后续补充列在文档里，
  本适配器**不声称**支持；EndpointSecurity（ESF）需要 Apple 授权 + 签名，未做；
  FSEvents、launchd 动作同样未做。

安全边界
--------
本模块不做特权操作：真实读取 ``/var/audit`` 的 ``praudit`` 调用需要 root，由运维
用 sudo 运行采集器；``act()`` 连 ``subprocess`` 都不会碰（有单测断言）。
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.models import Event

from . import openbsm

#: OpenBSM 审计日志目录（macOS 默认；文件名形如
#: ``20261106160000.not_terminated.<host>``）
DEFAULT_AUDIT_DIR = '/var/audit'
#: 当前活动审计日志（macOS 上通常是符号链接 ``/var/audit/current``）
DEFAULT_AUDIT_LOG = '/var/audit/current'
#: 解析 BSM 二进制日志需要 praudit（随 macOS/OpenBSM 提供）
PRAUDIT = 'praudit'

_TIER_NOTE = ('Tier 2：只读采集（OpenBSM/praudit）；不做自动处置、不做自愈；'
              'ESF 需 Apple 授权且未实现；统一日志（log show --style json）未实现。')
_NO_ACTION_NOTE = ('Tier 2 只读：macOS 适配器不生成也不执行任何处置命令；'
                   '如需阻断/隔离请人工处置。act(dry_run=False) 会明确抛 '
                   'NotImplementedError。')


class MacOSAdapter:
    """OpenBSM → core.Event 的 macOS 适配器。

    参数：
        log_path: 当前活动审计日志路径，默认 ``/var/audit/current``。
        host:     事件里的主机名；留空时自动取本机主机名（OpenBSM 文本不含主机名）。
        audit_dir: 审计日志目录，默认 ``/var/audit``；当天日志不存在时从中挑最新文件。
        timeout:  ``praudit`` 子进程超时秒数。
    """

    name = 'macos'
    tier = 2

    def __init__(self, log_path: Optional[str] = None, host: Optional[str] = None,
                 audit_dir: Optional[str] = None, timeout: int = 10) -> None:
        self.log_path = log_path or DEFAULT_AUDIT_LOG
        self.audit_dir = audit_dir or DEFAULT_AUDIT_DIR
        self.host = host if host is not None else _safe_hostname()
        self.timeout = timeout
        #: 最近一次 collect 的错误摘要（不抛异常，便于采集器连续运行）
        self.last_error = ''

    # ------------------------------------------------------------ 采集
    def collect(self, path: Optional[str] = None, since: Optional[Any] = None,
                limit: Optional[int] = None) -> List[Event]:
        """读取并解析 OpenBSM 事件。

        数据源优先级：

        1. ``path='-'``：从标准输入读 praudit 文本（便于
           ``praudit -l /var/audit/current | python -m ...`` 之类的管道）；
        2. 显式传入 ``path``：按**文本**回放（``praudit`` 输出保存成的文件）；
           若探测到是 BSM 二进制，则在装有 praudit 的机器上自动转文本；
        3. 未传 ``path``（真实采集）：定位 ``/var/audit`` 里的日志并调用
           ``praudit -l``（只读命令，通常需要 sudo）。

        任一步失败都返回空列表并把原因记到 ``last_error``，不抛异常。
        ``since``（ISO8601 字符串或 datetime）与 ``limit`` 在解析后做过滤。
        """
        self.last_error = ''
        if path == '-':
            try:
                events = openbsm.parse_events(sys.stdin, host=self.host)
            except Exception as exc:  # pragma: no cover - 标准输入异常极罕见
                self.last_error = '读取标准输入失败：%s' % exc
                return []
        elif path:
            if not os.path.isfile(path):
                # 调用方显式指定了文件却不存在：明确失败，不回退到 live 采集
                self.last_error = '日志文件不存在：%s' % path
                return []
            events = self._collect_from_file(path)
        else:
            events = self._collect_live()

        events = _filter_since(events, since)
        if limit:
            try:
                count = int(limit)
            except (TypeError, ValueError):
                count = 0
            if count > 0:
                events = events[-count:]
        return events

    def _collect_from_file(self, path: str) -> List[Event]:
        """回放一个文件：文本文本直接解析，BSM 二进制尝试用 praudit 转换。"""
        try:
            is_binary = _looks_binary(path)
        except OSError as exc:
            self.last_error = '读取日志失败：%s' % exc
            return []
        if is_binary:
            lines = self._run_praudit(path)
            if not lines:
                return []
            return openbsm.parse_events(lines, host=self.host)
        try:
            with open(path, 'r', encoding='utf-8-sig', errors='replace') as handle:
                return openbsm.parse_events(handle, host=self.host)
        except OSError as exc:
            self.last_error = '读取日志失败：%s' % exc
            return []

    def _collect_live(self) -> List[Event]:
        """真实采集：定位 /var/audit 日志并用 ``praudit -l`` 转文本。"""
        praudit = shutil.which(PRAUDIT)
        if not praudit:
            self.last_error = ('未找到 praudit：macOS 的 /var/audit 日志是 BSM 二进制格式，'
                               '需要 praudit 转成文本后才能解析。')
            return []
        log_path = self._find_audit_log()
        if not log_path:
            self.last_error = ('未找到审计日志（目录 %s）：请先用 `sudo audit -s` 开启审计，'
                               '并用 `sudo praudit -l /var/audit/current` 确认有输出。'
                               % self.audit_dir)
            return []
        lines = self._run_praudit(log_path)
        if not lines:
            return []
        return openbsm.parse_events(lines, host=self.host)

    def _find_audit_log(self) -> str:
        """返回可读的审计日志路径：优先 log_path，否则挑目录里最新的文件。"""
        if self.log_path and os.path.isfile(self.log_path):
            return self.log_path
        if not self.audit_dir or not os.path.isdir(self.audit_dir):
            return ''
        try:
            names = os.listdir(self.audit_dir)
        except OSError:
            return ''
        files = []
        for name in names:
            if name.startswith('.'):
                continue
            candidate = os.path.join(self.audit_dir, name)
            if os.path.isfile(candidate):
                files.append(candidate)
        if not files:
            return ''
        try:
            files.sort(key=os.path.getmtime)
        except OSError:  # pragma: no cover - 文件刚好被轮转删除
            pass
        return files[-1]

    def _run_praudit(self, path: str) -> List[str]:
        """调用 ``praudit -l <path>``（只读命令）并返回文本行；失败返回空列表。"""
        praudit = shutil.which(PRAUDIT)
        if not praudit:
            self.last_error = '未找到 praudit：无法解析 BSM 二进制审计日志。'
            return []
        args = [praudit, '-l', path]
        try:
            proc = subprocess.run(args, capture_output=True, text=True,
                                  timeout=self.timeout, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            self.last_error = 'praudit 调用失败：%s' % exc
            return []
        if proc.returncode != 0 and not (proc.stdout or '').strip():
            self.last_error = ('praudit 退出码 %s（读取 /var/audit 通常需要 root，'
                               '请用 sudo 运行采集器）' % proc.returncode)
            return []
        return (proc.stdout or '').splitlines()

    # ------------------------------------------------------------ 执行（永远干跑）
    def act(self, action: str, params: Optional[Dict[str, Any]] = None,
            dry_run: bool = True) -> Dict[str, Any]:
        """**永远干跑**：不生成、不执行任何处置命令。

        Tier 2 的承诺是"检测 + 告警，不做自动处置"；因此这里连命令清单都不生成，
        只返回结构化说明。``dry_run=False`` 表示调用方要求真实执行——明确抛
        ``NotImplementedError``，绝不静默降级成干跑。
        """
        if not dry_run:
            raise NotImplementedError(
                'macOS 适配器是 Tier 2（只读采集），不提供任何处置执行路径：'
                'act(dry_run=False) 明确不支持。自动处置需要 ESF（Apple 授权 + 签名），'
                '本项目未实现；请人工处置。')
        return {
            'action': str(action or '').strip(),
            'dry_run': True,
            'commands': [],
            'tier': self.tier,
            'read_only': True,
            'supported': [],
            'params': dict(params or {}),
            'note': _NO_ACTION_NOTE,
        }

    # ------------------------------------------------------------ 自检
    def available(self) -> bool:
        """数据源是否可用（verify 的布尔快捷方式）。"""
        return bool(self.verify().get('available'))

    def verify(self) -> Dict[str, Any]:
        """自检 OpenBSM 数据源，返回 ``{available, source, tier, note, ...}``。

        注意：在非 macOS 机器（如 Windows 开发机）上 ``available=False``
        是**正确结果**，不是失败——解析逻辑仍可离线验证。
        """
        praudit = shutil.which(PRAUDIT)
        is_macos = sys.platform == 'darwin'
        log_exists = bool(self.log_path) and os.path.isfile(self.log_path)
        dir_exists = bool(self.audit_dir) and os.path.isdir(self.audit_dir)
        available = bool(is_macos and (praudit or log_exists))

        if available:
            parts = []
            if praudit:
                parts.append('praudit=%s' % praudit)
            if log_exists:
                parts.append('log=%s' % self.log_path)
            elif dir_exists:
                parts.append('audit_dir=%s（自动挑最新文件）' % self.audit_dir)
            note = 'OpenBSM 可用：' + '，'.join(parts) + '。' + _TIER_NOTE
        elif not is_macos:
            note = ('当前平台为 %s（非 macOS），本机没有 OpenBSM/praudit；'
                    'available=False 属预期结果。解析逻辑可用内置样例离线验证。'
                    % sys.platform)
        else:
            note = ('macOS 上未检测到 praudit 或审计日志：请用 `sudo audit -s` 开启审计，'
                    '并用 `sudo praudit -l /var/audit/current` 确认有输出。')
        return {
            'available': available,
            'source': 'openbsm',
            'tier': self.tier,
            'read_only': True,
            'note': note,
            'os': sys.platform,
            'praudit': praudit,
            'audit_dir': self.audit_dir,
            'audit_dir_exists': dir_exists,
            'log_path': self.log_path,
            'log_exists': log_exists,
            'esf': 'unavailable',
            'esf_note': 'EndpointSecurity 需要 Apple 授权与代码签名，未实现。',
            'unified_log_implemented': False,
            'unified_log_note': '统一日志（log show --style json）仅列为后续补充，当前未实现。',
            'auto_response': False,
        }


# ---------------------------------------------------------------- 辅助函数

def _looks_binary(path: str, probe: int = 4096) -> bool:
    """粗判文件是否为 BSM 二进制（含 NUL 字节即视为二进制）。"""
    with open(path, 'rb') as handle:
        chunk = handle.read(probe)
    return b'\x00' in chunk


def _to_datetime(value: Any) -> Optional[datetime]:
    """把 ISO8601 字符串 / datetime 归一成**带时区**的 datetime。"""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _filter_since(events: List[Event], since: Any) -> List[Event]:
    """按 ``since`` 过滤事件；``since`` 为空/无法解析时原样返回（不静默丢数据）。"""
    threshold = _to_datetime(since)
    if threshold is None:
        return list(events)
    kept: List[Event] = []
    for event in events:
        try:
            event_dt = datetime.fromisoformat(event.ts)
        except (TypeError, ValueError):
            kept.append(event)  # 时间戳不可解析时保守保留
            continue
        if event_dt.tzinfo is None:
            event_dt = event_dt.replace(tzinfo=timezone.utc)
        if event_dt >= threshold:
            kept.append(event)
    return kept


def _safe_hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:  # pragma: no cover - 极少见
        return ''
