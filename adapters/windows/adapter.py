"""`WindowsAdapter`：Windows 侧适配器（P0：只读采集 + 动作干跑）。

契约（见 `docs/跨平台改造方案.md` §3.2）：

    name: str            # 'windows'
    tier: int            # 1
    available() -> bool
    collect(since=None, limit=None) -> list[core.models.Event]
    act(action, params, dry_run=True) -> dict
    verify() -> dict

安全边界（**本文件不执行任何写操作**）：
  * `collect()` 只读：读 JSONL 文件，或调用只读的 `wevtutil qe` 导出事件 XML；
  * `act()` 只做**干跑**：返回“将要执行的命令”，不调用 runner、不改系统状态；
    传 ``dry_run=False`` 会直接抛 `NotImplementedError`（P0 不实现真实执行）。
"""
from __future__ import annotations

import os
import platform as _platform
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from core.models import Event

from . import sysmon

DEFAULT_CHANNEL = 'Microsoft-Windows-Sysmon/Operational'
DEFAULT_MAX_EVENTS = 2000
DEFAULT_TIMEOUT = 30.0
QUARANTINE_DIR = r'C:\Ops\quarantine'

#: runner 签名：runner(命令参数列表, 超时秒) → 带 returncode/stdout/stderr 的对象。
Runner = Callable[[Sequence[str], float], Any]


class WindowsAdapter:
    """Windows 适配器。数据源优先级：显式 JSONL 文件 > 本机 Sysmon 事件通道（只读）。"""

    name = 'windows'
    tier = 1
    ACTIONS = ('kill_process', 'quarantine_file', 'add_tolerance')

    def __init__(self, events_file: Optional[str] = None,
                 channel: str = DEFAULT_CHANNEL,
                 platform_name: Optional[str] = None,
                 runner: Optional[Runner] = None,
                 timeout: float = DEFAULT_TIMEOUT) -> None:
        self.events_file = events_file
        self.channel = channel
        # platform_name / runner 可注入：测试与离线分析不需要真实系统日志。
        self.platform_name = platform_name or _platform.system()
        self._runner = runner or self._default_runner
        self.timeout = float(timeout)

    # ------------------------------------------------------------ 可用性
    @property
    def is_windows(self) -> bool:
        return self.platform_name.strip().lower() == 'windows'

    def available(self) -> bool:
        """数据源是否可用：Windows 上优先看事件文件，否则看 `wevtutil` 是否存在。"""
        if not self.is_windows:
            return False
        if self.events_file:
            return os.path.isfile(self.events_file)
        return shutil.which('wevtutil') is not None

    def verify(self) -> Dict[str, Any]:
        """只读自检：返回结构化的检查项与 Tier 1 限制说明（不修改系统）。"""
        source_exists = bool(self.events_file) and os.path.isfile(str(self.events_file))
        wevtutil_available = shutil.which('wevtutil') is not None
        if self.events_file:
            source_ok = source_exists
            source_name = os.path.abspath(str(self.events_file))
        else:
            source_ok = self.is_windows and wevtutil_available
            source_name = 'wevtutil:' + self.channel

        checks: List[Dict[str, Any]] = [
            {'name': 'os', 'ok': self.is_windows, 'detail': self.platform_name},
            {'name': 'source', 'ok': source_ok, 'detail': source_name},
            {'name': 'event_id_map',
             'ok': len(sysmon.EVENT_ID_MAP) >= 7,
             'detail': 'EventID 映射 %d 项' % len(sysmon.EVENT_ID_MAP)},
            {'name': 'act_dry_run', 'ok': True,
             'detail': 'act() 仅生成命令清单，绝不执行系统操作'},
        ]
        return {
            'adapter': self.name,
            'tier': self.tier,
            'os': self.platform_name,
            'ok': all(check['ok'] for check in checks),
            'source': source_name,
            'source_exists': source_exists,
            'channel': self.channel,
            'wevtutil_available': wevtutil_available,
            'checks': checks,
            'limitations': [
                'Tier 1 本期只做只读采集与动作干跑，未执行真实处置',
                '依赖 Sysmon 服务与 Sysmon 事件通道；未安装时 collect() 取不到事件',
                '只覆盖 7 类 Sysmon 事件（1/3/8/10/11/13/22），其余归入 other',
                'DNS(22) 折叠为 network_connect（target.query），core 暂无独立 dns 类型',
            ],
        }

    # ------------------------------------------------------------ 采集（只读）
    def collect(self, since: Optional[datetime] = None,
                limit: Optional[int] = None) -> List[Event]:
        """采集标准事件（时间升序）。

        :param since: 只保留该时刻之后的事件；naive datetime 按 UTC 解释。
        :param limit: 最多返回多少条（返回最新的 N 条）；None 用默认上限。
        :raises RuntimeError: 本机采集（wevtutil）失败时。
        """
        max_events = DEFAULT_MAX_EVENTS if limit is None else max(1, int(limit))
        if self.events_file:
            events = list(sysmon.iter_jsonl(self.events_file))
        else:
            events = self._collect_live(since=since, limit=max_events)

        events = self._filter_since(events, since)
        if max_events > 0:
            events = events[-max_events:]
        return events

    def _collect_live(self, since: Optional[datetime],
                      limit: int) -> List[Event]:
        """用只读的 `wevtutil qe` 导出事件 XML 并解析；非 Windows 直接返回空。"""
        if not self.is_windows:
            return []
        command: List[str] = [
            'wevtutil', 'qe', self.channel,
            '/f:xml',
            '/c:%d' % max(1, int(limit)),
            '/rd:true',
        ]
        if since is not None:
            command.append(
                "/q:*[System[TimeCreated[@SystemTime>='%s']]]" % _utc_iso(since))
        completed = self._runner(command, self.timeout)
        if int(getattr(completed, 'returncode', 1)) != 0:
            stderr = str(getattr(completed, 'stderr', '') or '').strip()
            raise RuntimeError('wevtutil 读取 Sysmon 事件失败: ' + stderr[:500])
        stdout = getattr(completed, 'stdout', '') or ''
        # wevtutil /rd:true 是“新→旧”，翻转为时间升序，与文件源保持一致。
        return list(reversed(sysmon.parse_xml_events(stdout)))

    @staticmethod
    def _event_time(event: Event) -> Optional[datetime]:
        try:
            parsed = datetime.fromisoformat(str(event.ts).replace('Z', '+00:00'))
        except (TypeError, ValueError):
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed

    def _filter_since(self, events: List[Event],
                      since: Optional[datetime]) -> List[Event]:
        if since is None:
            return events
        threshold = since if since.tzinfo is not None else since.replace(tzinfo=timezone.utc)
        kept: List[Event] = []
        for event in events:
            event_time = self._event_time(event)
            # 时间无法解析的事件保守保留（不静默丢数据）
            if event_time is None or event_time >= threshold:
                kept.append(event)
        return kept

    # ------------------------------------------------------------ 动作（干跑）
    def act(self, action: str, params: Optional[Mapping[str, Any]] = None,
            dry_run: bool = True) -> Dict[str, Any]:
        """把动作翻译成 Windows 命令清单；**默认且仅支持干跑**。

        :return: ``{'action', 'dry_run': True, 'commands', 'requires_admin', 'note'}``
        :raises ValueError: 动作未知或缺少必填参数。
        :raises NotImplementedError: 显式请求真实执行（P0 不实现）。
        """
        if not dry_run:
            raise NotImplementedError(
                'P0 阶段 act() 只提供干跑；真实执行需在 Tier 1 动作层接入并经人工确认')
        if action not in self.ACTIONS:
            raise ValueError('不支持的动作: %r（支持: %s）' % (action, ', '.join(self.ACTIONS)))
        if params is not None and not isinstance(params, Mapping):
            raise ValueError('params 必须是映射（dict）')

        arguments: Mapping[str, Any] = params or {}
        if action == 'kill_process':
            commands, requires_admin, note = self._plan_kill_process(arguments)
        elif action == 'quarantine_file':
            commands, requires_admin, note = self._plan_quarantine_file(arguments)
        else:
            commands, requires_admin, note = self._plan_add_tolerance(arguments)

        return {
            'action': action,
            'dry_run': True,
            'commands': commands,
            'requires_admin': requires_admin,
            'note': note + '（干跑：未执行任何命令）',
        }

    @staticmethod
    def _plan_kill_process(params: Mapping[str, Any]) -> Tuple[List[str], bool, str]:
        pid = params.get('pid')
        if pid is None or str(pid).strip() == '':
            raise ValueError('kill_process 需要 pid 参数')
        try:
            pid_value = int(pid)
        except (TypeError, ValueError):
            raise ValueError('pid 必须是整数: %r' % (pid,)) from None
        if pid_value <= 0:
            raise ValueError('pid 必须为正整数: %r' % (pid,))
        return (['taskkill /PID %d /T /F' % pid_value], True, '终止进程及其子进程')

    @staticmethod
    def _plan_quarantine_file(params: Mapping[str, Any]) -> Tuple[List[str], bool, str]:
        path = str(params.get('path') or '').strip()
        if not path:
            raise ValueError('quarantine_file 需要 path 参数')
        destination = str(params.get('quarantine_dir') or QUARANTINE_DIR).strip()
        command = ('powershell -NoProfile -Command "Move-Item -LiteralPath %s '
                   '-Destination %s -Force"' % (_ps_quote(path), _ps_quote(destination)))
        return ([command], True, '把文件移入隔离目录')

    @staticmethod
    def _plan_add_tolerance(params: Mapping[str, Any]) -> Tuple[List[str], bool, str]:
        name = str(params.get('name') or params.get('process_name') or '').strip()
        if not name:
            raise ValueError('add_tolerance 需要 name 参数')
        category = str(params.get('category') or 'devTools').strip() or 'devTools'
        command = ('powershell -NoProfile -File "C:\\Ops\\computer\\Add-ImmuneTolerance.ps1" '
                   '-Name %s -Category %s' % (_ps_quote(name), _ps_quote(category)))
        return ([command], True, '把进程加入免疫耐受白名单')

    # ------------------------------------------------------------ 默认 runner
    @staticmethod
    def _default_runner(command: Sequence[str], timeout: float) -> Any:
        """只读子进程执行器；测试中通过构造参数注入假 runner，不触发真实调用。"""
        return subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=timeout,
            check=False,
        )


def _ps_quote(value: str) -> str:
    """PowerShell 单引号字符串转义。"""
    return "'" + str(value).replace("'", "''") + "'"


def _utc_iso(moment: datetime) -> str:
    """wevtutil 查询用的 UTC ISO 时间（毫秒 + Z）。naive 视作 UTC。"""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
