"""Linux 平台适配器（P1，Tier 1 目标）。

职责边界（与 ``docs/跨平台改造方案.md`` 的 Adapter 契约一致）：

* ``collect()``  把 auditd 日志转换成 :class:`core.models.Event`；
* ``act()``      把动作翻译成 Linux 命令（**默认干跑，只返回命令不执行**）；
* ``verify()``   自检数据源是否可用（auditd/日志/journalctl）。

本模块不 import auditd 之外的系统接口，也不做特权操作：
真正的 systemctl 执行、白名单落盘都需要人工确认后由运维侧完成——
这是 P1 阶段刻意的安全边界，而不是缺陷。
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
from typing import Any, Dict, List, Optional

from core.models import Event

from . import auditd

#: 默认 auditd 日志路径（Ubuntu/Debian 与 RHEL 系列相同）
DEFAULT_AUDIT_LOG = '/var/log/audit/audit.log'

#: 本适配器支持的动作用词（含常见别名）
_ACTION_ALIASES = {
    'stop': 'stop_service',
    'service_stop': 'stop_service',
    'systemctl_stop': 'stop_service',
    'stop_service': 'stop_service',
    'start': 'start_service',
    'service_start': 'start_service',
    'systemctl_start': 'start_service',
    'start_service': 'start_service',
    'restart': 'restart_service',
    'service_restart': 'restart_service',
    'systemctl_restart': 'restart_service',
    'restart_service': 'restart_service',
    'whitelist': 'whitelist',
    'add_tolerance': 'whitelist',
    'tolerate': 'whitelist',
    'allow': 'whitelist',
}

#: systemd 单元名白名单字符集（防止生成带 shell 元字符的命令）
_UNIT_RE = re.compile(r'^[A-Za-z0-9_.@:\-]+$')

_SUPPORTED_ACTIONS = ('stop_service', 'start_service', 'restart_service', 'whitelist')

_WHITELIST_NOTE = (
    '白名单不在适配器内直接落盘：建议经人工确认后写入 '
    'computer/immune-tolerance.json（core.policy 可直接读取同一结构）。'
)
_DRY_RUN_NOTE = '干跑：未执行任何命令；systemctl 需要 root，请由运维确认后手动执行。'



def journal_export_to_audit_lines(text: str) -> List[str]:
    """把 ``journalctl -o export -t audit`` 的输出重建成 auditd 原始记录行。

    journald 把每条 audit 记录拆成字段：``_AUDIT_TYPE_NAME``（SYSCALL/EXECVE/PATH...）、
    ``_AUDIT_ID``（同一事件的多条记录共享）、``__REALTIME_TIMESTAMP``（微秒）、``MESSAGE``（记录体）。
    重建格式与 ``/var/log/audit/audit.log`` 一致：
        type=<TYPE> msg=audit(<秒>.<微秒>:<id>): <body>
    这样 ``auditd.parse_events()`` 无需改动即可解析（2026-11-07 真机修复：
    旧实现直接返回 short 格式行，parse_line 全部返回 None → 回退解析 0 条）。
    """
    records: List[Dict[str, str]] = []
    cur: Dict[str, str] = {}
    for raw in (text or '').splitlines():
        if not raw.strip():
            if cur:
                records.append(cur)
                cur = {}
            continue
        key, sep, value = raw.partition('=')
        if sep:
            cur[key] = value
    if cur:
        records.append(cur)

    lines: List[str] = []
    for rec in records:
        tname = (rec.get('_AUDIT_TYPE_NAME') or '').strip()
        message = rec.get('MESSAGE') or ''
        if not tname:
            continue
        # MESSAGE 形如 "SYSCALL arch=c000003e ..."：去掉开头的类型名，只留字段体
        body = message
        if body.startswith(tname):
            body = body[len(tname):].lstrip(' :')
        ts_us = rec.get('__REALTIME_TIMESTAMP') or '0'
        try:
            us = int(ts_us)
            ts = '%d.%06d' % (us // 1000000, us % 1000000)
        except (TypeError, ValueError):
            ts = '0.000000'
        serial = (rec.get('_AUDIT_ID') or rec.get('_AUDIT_SERIAL') or '0').strip() or '0'
        lines.append('type=%s msg=audit(%s:%s): %s' % (tname, ts, serial, body))
    return lines


class LinuxAdapter:
    """auditd → core.Event 的 Linux 适配器。

    参数：
        log_path: auditd 日志路径，默认 ``/var/log/audit/audit.log``。
        host:     事件里的主机名；留空时自动取当前主机名（真实 auditd 记录
                  带 ``node=`` 时以记录里的为准）。
        journal_limit: 回退到 journalctl 时最多读取的行数。
        journal_timeout: journalctl 超时秒数。
    """

    name = 'linux'
    tier = 1

    def __init__(self, log_path: Optional[str] = None, host: Optional[str] = None,
                 journal_limit: int = 1000, journal_timeout: int = 10) -> None:
        self.log_path = log_path or DEFAULT_AUDIT_LOG
        self.host = host or _safe_hostname()
        self.journal_limit = journal_limit
        self.journal_timeout = journal_timeout
        #: 最近一次 collect 的错误摘要（不抛异常，便于采集器连续运行）
        self.last_error = ''

    # ------------------------------------------------------------ 采集
    def collect(self, path: Optional[str] = None, since: Optional[str] = None,
                limit: Optional[int] = None) -> List[Event]:
        """读取并解析 auditd 事件。

        数据源优先级：

        1. 显式传入 ``path``（``'-'`` 表示从标准输入读，便于
           ``ausearch -i | python -m adapters.linux.adapter`` 之类的管道）；
        2. 构造参数/默认的 ``log_path``（文件存在时）；
        3. ``journalctl -t audit``（仅当发行版把 audit 事件转发到 journald）。

        任一步失败都返回空列表并把原因记到 ``last_error``，不抛异常。
        """
        self.last_error = ''
        source = path or self.log_path

        if source == '-':
            try:
                return auditd.parse_events(sys.stdin, host=self.host)
            except Exception as exc:  # pragma: no cover - 标准输入异常极罕见
                self.last_error = '读取标准输入失败：%s' % exc
                return []

        if os.path.isfile(source):
            try:
                with open(source, 'r', encoding='utf-8-sig', errors='replace') as handle:
                    return auditd.parse_events(handle, host=self.host)
            except OSError as exc:
                self.last_error = '读取日志失败：%s' % exc
                return []

        if path:
            # 调用方显式指定了文件却不存在：明确失败，不回退到 journalctl
            self.last_error = '日志文件不存在：%s' % source
            return []

        lines = self._read_journal(since=since, limit=limit)
        if not lines and not self.last_error:
            self.last_error = '未找到 auditd 日志，且 journalctl 不可用或无相关记录'
        return auditd.parse_events(lines, host=self.host)

    def _read_journal(self, since: Optional[str] = None,
                      limit: Optional[int] = None) -> List[str]:
        """从 journald 读 audit 记录（失败返回空列表，不抛异常）。"""
        journalctl = shutil.which('journalctl')
        if not journalctl:
            return []
        # 关键：必须用 -o export 拿结构化字段，再重建成 auditd 原始行。
        # 默认 short 输出带 "Nov 07 11:00:00 host audit: " 前缀，auditd.parse_line() 无法识别；
        # journald 的 _AUDIT_TYPE_NAME / _AUDIT_ID / __REALTIME_TIMESTAMP 足以重建原始记录。
        args = [journalctl, '-q', '--no-pager', '-o', 'export', '-t', 'audit',
                '-n', str(int(limit or self.journal_limit))]
        if since:
            args.extend(['--since', str(since)])
        try:
            proc = subprocess.run(args, capture_output=True, text=True,
                                  timeout=self.journal_timeout, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            self.last_error = 'journalctl 调用失败：%s' % exc
            return []
        if proc.returncode != 0 and not (proc.stdout or '').strip():
            self.last_error = 'journalctl 退出码 %s' % proc.returncode
            return []
        lines = journal_export_to_audit_lines(proc.stdout or '')
        if not lines:
            self.last_error = self.last_error or '未找到 journald 中的 audit 记录'
        return lines

    # ------------------------------------------------------------ 执行（干跑）
    def act(self, action: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """把动作翻译成 Linux 命令，**只返回不执行**（始终 ``dry_run=True``）。

        返回结构（可直接 json 序列化）::

            {'action': 'stop_service', 'dry_run': True,
             'commands': ['systemctl stop nginx.service'], 'note': '...'}

        白名单动作额外返回 ``suggestion``，给出可写入
        ``computer/immune-tolerance.json`` 的建议结构。
        不支持的动作返回空 commands + ``supported`` 列表，不抛异常。
        """
        params = dict(params or {})
        raw_action = (action or '').strip().lower().replace(' ', '_').replace('-', '_')
        normalized = _ACTION_ALIASES.get(raw_action, raw_action)

        if normalized in ('stop_service', 'start_service', 'restart_service'):
            return self._act_service(normalized, params)
        if normalized == 'whitelist':
            return self._act_whitelist(params)
        return {
            'action': raw_action,
            'dry_run': True,
            'commands': [],
            'supported': list(_SUPPORTED_ACTIONS),
            'note': '不支持的动作：%r（当前仅支持 %s）'
                    % (action, ', '.join(_SUPPORTED_ACTIONS)),
        }

    def _act_service(self, action: str, params: Dict[str, Any]) -> Dict[str, Any]:
        verb = action.split('_', 1)[0]  # stop / start / restart
        unit = params.get('unit') or params.get('service') or params.get('name') or ''
        result: Dict[str, Any] = {
            'action': action,
            'dry_run': True,
            'commands': [],
            'note': _DRY_RUN_NOTE,
        }
        if not unit:
            result['note'] = '缺少参数 unit/service/name，未生成命令。' + _DRY_RUN_NOTE
            return result
        if not _UNIT_RE.match(str(unit)):
            result['note'] = ('非法的 systemd 单元名 %r（只允许字母/数字/_.@:-），'
                              '未生成命令。' % unit)
            return result
        result['commands'] = ['systemctl %s %s' % (verb, unit)]
        return result

    def _act_whitelist(self, params: Dict[str, Any]) -> Dict[str, Any]:
        process = str(params.get('process') or params.get('name') or '').strip()
        path = str(params.get('path') or '').strip()
        command_line = str(params.get('cmdline') or params.get('command_line') or '').strip()
        category = str(params.get('category') or 'linuxAdapter').strip() or 'linuxAdapter'

        suggestion: Dict[str, Any] = {
            'version': 1,
            'categories': {
                category: {
                    'processNames': [process] if process else [],
                    'hardPaths': [path] if path else [],
                    'pathPrefixes': [],
                    'cmdlinePatterns': [command_line] if command_line else [],
                },
            },
        }
        note = _WHITELIST_NOTE
        if not (process or path or command_line):
            note = ('缺少 process/path/cmdline，无法生成有意义的白名单建议。'
                    + _WHITELIST_NOTE)
        return {
            'action': 'whitelist',
            'dry_run': True,
            'commands': [],
            'suggestion': suggestion,
            'note': note,
        }

    # ------------------------------------------------------------ 自检
    def available(self) -> bool:
        """数据源是否可用（verify 的布尔快捷方式）。"""
        return bool(self.verify().get('available'))

    def verify(self) -> Dict[str, Any]:
        """自检 auditd 数据源，返回 ``{available, source, note, ...}``。

        注意：在非 Linux 机器（如 Windows 开发机）上 ``available=False``
        是**正确结果**，不是失败——解析逻辑仍然可以离线验证。
        """
        auditctl = shutil.which('auditctl')
        ausearch = shutil.which('ausearch')
        journalctl = shutil.which('journalctl')
        log_exists = bool(self.log_path) and os.path.isfile(self.log_path)
        is_linux = sys.platform.startswith('linux')
        available = bool(is_linux and (auditctl or ausearch or log_exists or journalctl))

        if available:
            parts = []
            if auditctl:
                parts.append('auditctl=%s' % auditctl)
            if ausearch:
                parts.append('ausearch=%s' % ausearch)
            if log_exists:
                parts.append('log=%s' % self.log_path)
            if journalctl:
                parts.append('journalctl 可用（回退数据源）')
            note = 'auditd 可用：' + '，'.join(parts)
        elif not is_linux:
            note = ('当前平台为 %s（非 Linux），本机没有 auditd；'
                    'available=False 属预期结果。解析逻辑可离线运行。' % sys.platform)
        else:
            note = ('未检测到 auditd：auditctl/ausearch/日志均缺失。'
                    '请安装 auditd 并配置规则后重试。')
        return {
            'available': available,
            'source': 'auditd',
            'note': note,
            'os': sys.platform,
            'auditctl': auditctl,
            'ausearch': ausearch,
            'journalctl': journalctl,
            'log_path': self.log_path,
            'log_exists': log_exists,
        }


def _safe_hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:  # pragma: no cover - 极少见
        return ''
