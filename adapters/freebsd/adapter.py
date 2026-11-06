"""FreeBSD 平台适配器（P5，**Tier 2：只读采集，不做自动处置**）。

职责边界（与 ``docs/跨平台改造方案.md`` 的 Adapter 契约一致）：

* ``collect()``  把 FreeBSD ``audit(4)`` 的 BSM/praudit 文本解析成
  :class:`core.models.Event`（解析主体复用 ``adapters.freebsd.audit``，
  后者复用 ``adapters.macos.openbsm``）；
* ``act()``      **永远干跑**（Tier 2 不生成任何处置命令）；
                 ``act(..., dry_run=False)`` 明确抛 ``NotImplementedError``；
* ``verify()``   自检数据源（praudit / ``/var/audit`` / ``audit_control``）是否可用。

数据源诚实声明
==============

* **已实现**：FreeBSD 审计日志（``/var/audit``，BSM 二进制 → ``praudit -l`` 文本）
  与离线文本回放（文件 / 目录 / stdin）。
* **未实现**：``/dev/auditpipe`` 实时流式读取（需要长期驻留进程，本适配器用
  一次性 ``collect()`` 语义）；远程 ``auditdistd``；BSM 二进制直接解码；
  MAC / GEOM / ipfw 等 FreeBSD 专有审计类的字段级映射。这些都在
  ``docs/platforms/freebsd.md`` 里明确列为未实现，**不声称支持**。
* **未在 FreeBSD 真机验证**：本机是 Windows，``verify()`` 返回
  ``available=False`` 是预期结果；解析逻辑用内置自洽样例离线验证。

安全边界
========

本模块不做特权操作：真实读取 ``/var/audit`` 的 ``praudit`` 调用需要 root，
由运维用 sudo 运行采集器；``act()`` 连 ``subprocess`` 都不会碰（有单测断言）。
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from core.models import Event

from . import audit

#: FreeBSD 审计日志目录（默认；文件名形如
#: ``20261106160000.not_terminated.<host>``）
DEFAULT_AUDIT_DIR = '/var/audit'
#: 当前活动审计日志（FreeBSD 上通常是符号链接 ``/var/audit/current``）
DEFAULT_AUDIT_LOG = '/var/audit/current'
#: 审计策略配置文件（审计类 / 策略 / 插件）
DEFAULT_AUDIT_CONTROL = '/etc/security/audit_control'
#: 解析 BSM 二进制日志需要 praudit（FreeBSD base 自带，通常位于 /usr/sbin）
PRAUDIT = 'praudit'

_TIER_NOTE = ('Tier 2：只读采集（FreeBSD audit(4) → praudit 文本）；不做自动处置、'
              '不做自愈；未在 FreeBSD 真机验证。')
_NO_ACTION_NOTE = ('Tier 2 只读：FreeBSD 适配器不生成也不执行任何处置命令；'
                   '如需阻断/隔离请人工处置。act(dry_run=False) 会明确抛 '
                   'NotImplementedError。')


def _is_freebsd() -> bool:
    """当前解释器是否运行在 FreeBSD 上（``sys.platform`` 形如 ``freebsd13``）。"""
    return sys.platform.startswith('freebsd')


class FreeBSdAdapter:
    """FreeBSD ``audit(4)``/BSM → core.Event 的适配器。

    参数：
        log_path:     当前活动审计日志路径，默认 ``/var/audit/current``。
        host:         事件里的主机名；留空时自动取本机主机名（BSM 文本不含主机名）。
        audit_dir:    审计日志目录，默认 ``/var/audit``；当天日志不存在时挑最新文件。
        audit_control: 审计策略配置文件，默认 ``/etc/security/audit_control``（仅自检用）。
        timeout:      ``praudit`` 子进程超时秒数。
    """

    name = 'freebsd'
    tier = 2

    def __init__(self, log_path: Optional[str] = None, host: Optional[str] = None,
                 audit_dir: Optional[str] = None,
                 audit_control: Optional[str] = None, timeout: int = 10) -> None:
        self.log_path = log_path or DEFAULT_AUDIT_LOG
        self.audit_dir = audit_dir or DEFAULT_AUDIT_DIR
        self.audit_control = audit_control or DEFAULT_AUDIT_CONTROL
        self.host = host if host is not None else _safe_hostname()
        self.timeout = timeout
        #: 最近一次 collect 的错误摘要（不抛异常，便于采集器连续运行）
        self.last_error = ''

    # ------------------------------------------------------------ 采集
    def collect(self, path: Optional[str] = None, since: Optional[Any] = None,
                limit: Optional[int] = None) -> List[Event]:
        """读取并解析 FreeBSD BSM 事件。

        数据源优先级：

        1. ``path='-'``：从标准输入读 praudit 文本（便于
           ``praudit -l /var/audit/current | python -m ...`` 之类的管道）；
        2. 显式传入 ``path``：
           - 目录（如离线回放的 ``/var/audit`` 副本）→ 按文件名顺序解析其中
             所有普通文件（``current`` 符号链接与目标文件只读一次）；
           - 文件 → 按**文本**回放；若探测到是 BSM 二进制，则在装有 praudit
             的机器上自动转文本；
        3. 未传 ``path``（真实采集）：仅在 FreeBSD 上定位 ``/var/audit/current``
           （不存在则挑目录里最新文件）并调用 ``praudit -l``（只读命令，通常
           需要 sudo）；非 FreeBSD 上直接返回空列表并写 ``last_error``。

        任一步失败都返回空列表并把原因记到 ``last_error``，不抛异常。
        ``since``（ISO8601 字符串或 datetime）与 ``limit`` 在解析后做过滤。
        """
        self.last_error = ''
        if path == '-':
            try:
                events = audit.parse_events(sys.stdin, host=self.host)
            except Exception as exc:  # pragma: no cover - 标准输入异常极罕见
                self.last_error = '读取标准输入失败：%s' % exc
                return []
        elif path:
            if os.path.isdir(path):
                events = self._collect_from_dir(path)
            elif os.path.isfile(path):
                events = self._collect_from_file(path)
            else:
                # 调用方显式指定了文件却不存在：明确失败，不回退到 live 采集
                self.last_error = '日志路径不存在：%s' % path
                return []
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
        """回放单个文件：文本直接解析；BSM 二进制尝试用 ``praudit -l`` 转文本。"""
        events, error = self._events_from_file(path)
        if error:
            self.last_error = error
        return events

    def _events_from_file(self, path: str) -> Tuple[List[Event], str]:
        """读单个文件 → ``(事件列表, 错误摘要)``；错误不抛异常。"""
        try:
            is_binary = _looks_binary(path)
        except OSError as exc:
            return [], '读取日志失败：%s' % exc
        if is_binary:
            lines, error = self._run_praudit(path)
            if error:
                return [], error
            return audit.parse_events(lines, host=self.host), ''
        try:
            with open(path, 'r', encoding='utf-8-sig', errors='replace') as handle:
                return audit.parse_events(handle, host=self.host), ''
        except OSError as exc:
            return [], '读取日志失败：%s' % exc

    def _collect_from_dir(self, directory: str) -> List[Event]:
        """离线回放目录（如 ``/var/audit`` 的文本副本）：按文件名顺序解析全部文件。"""
        try:
            names = sorted(os.listdir(directory))
        except OSError as exc:
            self.last_error = '读取审计目录失败：%s' % exc
            return []
        events: List[Event] = []
        errors: List[str] = []
        seen = set()
        for name in names:
            if name.startswith('.'):
                continue
            candidate = os.path.join(directory, name)
            if not os.path.isfile(candidate):
                continue
            # /var/audit 里 current 是指向时间戳文件的符号链接：实体只读一次
            real = os.path.realpath(candidate)
            if real in seen:
                continue
            seen.add(real)
            file_events, error = self._events_from_file(candidate)
            events.extend(file_events)
            if error:
                errors.append(error)
        if errors:
            self.last_error = '；'.join(errors)
        return events

    def _collect_live(self) -> List[Event]:
        """真实采集：仅 FreeBSD；定位 ``/var/audit`` 日志并用 ``praudit -l`` 转文本。"""
        if not _is_freebsd():
            self.last_error = ('当前平台为 %s（非 FreeBSD），本机没有 audit(4)/praudit；'
                               'available=False 属预期结果。可用显式路径回放 praudit 文本。'
                               % sys.platform)
            return []
        praudit = shutil.which(PRAUDIT)
        if not praudit:
            self.last_error = ('未找到 praudit：FreeBSD 的 /var/audit 日志是 BSM 二进制格式，'
                               '需要 praudit 转成文本后才能解析（FreeBSD base 自带，'
                               '通常在 /usr/sbin）。')
            return []
        log_path = self._find_audit_log()
        if not log_path:
            self.last_error = ('未找到审计日志（目录 %s）：请先在 /etc/security/audit_control '
                               '配置审计类，再 `service auditd start` 开启审计，并用 '
                               '`praudit -l /var/audit/current` 确认有输出。' % self.audit_dir)
            return []
        lines, error = self._run_praudit(log_path)
        if error:
            self.last_error = error
            return []
        return audit.parse_events(lines, host=self.host)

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

    def _run_praudit(self, path: str) -> Tuple[List[str], str]:
        """调用 ``praudit -l <path>``（只读命令）→ ``(文本行, 错误摘要)``。"""
        praudit = shutil.which(PRAUDIT)
        if not praudit:
            return [], ('未找到 praudit：无法解析 BSM 二进制审计日志。'
                        'FreeBSD base 自带 praudit（通常在 /usr/sbin）。')
        args = [praudit, '-l', path]
        try:
            proc = subprocess.run(args, capture_output=True, text=True,
                                  timeout=self.timeout, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            return [], 'praudit 调用失败：%s' % exc
        if proc.returncode != 0 and not (proc.stdout or '').strip():
            return [], ('praudit 退出码 %s（读取 /var/audit 通常需要 root，'
                        '请用 sudo 运行采集器）' % proc.returncode)
        return (proc.stdout or '').splitlines(), ''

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
                'FreeBSD 适配器是 Tier 2（只读采集），不提供任何处置执行路径：'
                'act(dry_run=False) 明确不支持。audit(4) 只是审计日志，不具备阻断'
                '能力；自动处置需人工或另行实现的特权组件（本项目未实现）。')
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
        """自检 FreeBSD audit(4) 数据源，返回 ``{available, source, tier, note, ...}``。

        注意：在非 FreeBSD 机器（如 Windows 开发机）上 ``available=False``
        是**正确结果**，不是失败——解析逻辑仍可用内置样例离线验证。
        """
        is_freebsd = _is_freebsd()
        praudit = shutil.which(PRAUDIT)
        log_exists = bool(self.log_path) and os.path.isfile(self.log_path)
        dir_exists = bool(self.audit_dir) and os.path.isdir(self.audit_dir)
        control_exists = bool(self.audit_control) and os.path.isfile(self.audit_control)
        available = bool(is_freebsd and (praudit or log_exists))

        if available:
            parts = []
            if praudit:
                parts.append('praudit=%s' % praudit)
            if log_exists:
                parts.append('log=%s' % self.log_path)
            elif dir_exists:
                parts.append('audit_dir=%s（自动挑最新文件）' % self.audit_dir)
            note = 'FreeBSD audit(4) 可用：' + '，'.join(parts) + '。' + _TIER_NOTE
        elif not is_freebsd:
            note = ('当前平台为 %s（非 FreeBSD），本机没有 audit(4)/praudit；'
                    'available=False 属预期结果。解析逻辑可用内置样例离线验证。'
                    % sys.platform)
        else:
            note = ('FreeBSD 上未检测到 praudit 或审计日志：请检查 '
                    '/etc/security/audit_control，用 `service auditd start` 开启审计，'
                    '并用 `praudit -l /var/audit/current` 确认有输出。')
        return {
            'available': available,
            'source': 'audit(4)',
            'tier': self.tier,
            'read_only': True,
            'note': note,
            'os': sys.platform,
            'freebsd': is_freebsd,
            'praudit': praudit,
            'parser': audit.PARSER_SOURCE,
            'audit_dir': self.audit_dir,
            'audit_dir_exists': dir_exists,
            'log_path': self.log_path,
            'log_exists': log_exists,
            'audit_control': self.audit_control,
            'audit_control_exists': control_exists,
            'auto_response': False,
            'tier_note': _TIER_NOTE,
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
