# -*- coding: utf-8 -*-
"""自愈：服务被停 → 拉起；配置被改 → 回滚；Sysmon 配置异常 → 检测 + 告警。

对标 v1 ``computer/Guardian.ps1``（第 175-190 行：``nssm install`` + ``Start-Service``
那一段「Watchdog 服务缺失/停止则重建拉起」），但落到 v2 的分层里：

* **服务被停 → 拉起**：:class:`ServiceHealer.ensure_running`（由 ``AegisWatchdog``
  服务周期调用；SCM 恢复策略只能处理「崩溃」，处理不了 ``sc stop`` 这种正常停止，
  两者互补）。
* **配置被改 → 按基线回滚**：:mod:`service.config` 的 ``check_and_rollback``。
* **Sysmon 配置异常 → 检测 + 告警**：:meth:`ServiceHealer.check_sysmon`。
  重装配置的**代码**在 :meth:`ServiceHealer.reapply_sysmon_config`，但默认永不执行：
  本机 Sysmon 是唯一检测数据源，停/改它会让 v1 生产防护与其它并行工作**同时失明**
  （红线 1）。该函数要求显式 ``confirm='APPLY-SYSMON-CONFIG'``，且只由安装验收/
  单测（mock runner）调用。

安全约定：所有外部命令都用**参数数组 + shell=False + 超时**执行，绝不拼接字符串。
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

#: 允许自愈的受管服务（白名单：拒绝拉起任意服务）。
MANAGED_SERVICES = ('AegisEngine', 'AegisWatchdog')

#: ``sc.exe query`` 的 STATE 关键字 → 归一化状态。
_STATE_PATTERN = re.compile(r'STATE\s*:\s*\d+\s+([A-Z_]+)')
_STATE_MAP = {
    'STOPPED': 'stopped',
    'START_PENDING': 'start_pending',
    'STOP_PENDING': 'stop_pending',
    'RUNNING': 'running',
    'CONTINUE_PENDING': 'continue_pending',
    'PAUSE_PENDING': 'pause_pending',
    'PAUSED': 'paused',
}

#: ``sc start`` 返回码：服务已在运行。
_WINERROR_SERVICE_ALREADY_RUNNING = 1056
#: ``sc start`` 返回码：服务不存在。
_WINERROR_SERVICE_DOES_NOT_EXIST = 1060

#: ``sysmon64 -c`` 的确认令牌（防误触发）。
SYSMON_APPLY_TOKEN = 'APPLY-SYSMON-CONFIG'  # noqa: S105 - 人工确认口令，防误触发，非凭据
#: ``sysmon64 -u`` 的确认令牌（防误触发；红线 1）。
SYSMON_UNINSTALL_TOKEN = 'REMOVE-SYSMON'  # noqa: S105 - 人工确认口令，防误触发，非凭据


@dataclass(frozen=True)
class CommandResult:
    """一次外部命令的执行结果。"""

    returncode: int
    stdout: str = ''
    stderr: str = ''

    @property
    def ok(self) -> bool:
        """返回码为 0 即成功。"""
        return self.returncode == 0


#: 命令执行器协议：参数数组 + 超时（秒），返回 :class:`CommandResult`。
Runner = Callable[[Sequence[str], float], CommandResult]


def default_runner(args: Sequence[str], timeout: float = 15.0) -> CommandResult:
    """默认执行器：``subprocess`` 参数数组、无 shell、带超时、不弹窗。

    :raises OSError: 可执行文件不存在或无权限（由调用方转成自愈失败）
    """
    import subprocess

    creationflags = 0
    if hasattr(subprocess, 'CREATE_NO_WINDOW'):
        creationflags = subprocess.CREATE_NO_WINDOW
    proc = subprocess.run(list(args), capture_output=True, text=True, timeout=timeout,
                          check=False, shell=False, creationflags=creationflags)
    return CommandResult(returncode=proc.returncode, stdout=proc.stdout or '',
                         stderr=proc.stderr or '')


@dataclass(frozen=True)
class HealResult:
    """一次自愈动作的结果。"""

    action: str = ''
    target: str = ''
    ok: bool = False
    executed: bool = False
    dry_run: bool = False
    before: str = ''
    after: str = ''
    commands: List[str] = field(default_factory=list)
    note: str = ''
    error: str = ''

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {
            'action': self.action, 'target': self.target, 'ok': self.ok,
            'executed': self.executed, 'dry_run': self.dry_run,
            'before': self.before, 'after': self.after,
            'commands': list(self.commands), 'note': self.note, 'error': self.error,
        }


@dataclass(frozen=True)
class SysmonStatus:
    """Sysmon 健康快照（只读，不修改任何东西）。"""

    service_state: str = 'unknown'
    config_path: str = ''
    config_exists: bool = False
    config_digest: str = ''
    expected_digest: str = ''
    digest_match: Optional[bool] = None
    ok: bool = False
    problems: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {
            'service_state': self.service_state,
            'config_path': self.config_path,
            'config_exists': self.config_exists,
            'config_digest': self.config_digest,
            'expected_digest': self.expected_digest,
            'digest_match': self.digest_match,
            'ok': self.ok,
            'problems': list(self.problems),
        }


def file_digest(path: Path) -> str:
    """计算文件 SHA256（十六进制小写）。

    :raises OSError: 文件不可读
    """
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


class ServiceHealer:
    """服务/配置自愈器（命令执行器可注入，便于无特权单测）。"""

    def __init__(self, *, sc_path: str = 'sc.exe', sysmon_exe: str = r'C:\Windows\Sysmon64.exe',
                 runner: Optional[Runner] = None, logger: Any = None,
                 start_timeout: float = 20.0, poll_interval: float = 1.0,
                 sleep: Optional[Callable[[float], None]] = None) -> None:
        self.sc_path = sc_path
        self.sysmon_exe = sysmon_exe
        self._runner: Runner = runner or default_runner
        self.logger = logger
        self.start_timeout = start_timeout
        self.poll_interval = poll_interval
        if sleep is None:
            import time
            sleep = time.sleep
        self._sleep = sleep

    # ------------------------------------------------------------ 查询
    def query_state(self, service_name: str) -> str:
        """查询服务状态。

        :return: ``running`` / ``stopped`` / ``start_pending`` / ``paused`` /
            ``missing``（服务不存在）/ ``unknown``（查询失败）
        """
        result = self._run([self.sc_path, 'query', service_name])
        if result is None:
            return 'unknown'
        if result.returncode == _WINERROR_SERVICE_DOES_NOT_EXIST:
            return 'missing'
        if not result.ok:
            self._log('warning', 'sc query %s 失败（rc=%d）：%s', service_name,
                      result.returncode, (result.stderr or result.stdout).strip())
            return 'unknown'
        match = _STATE_PATTERN.search(result.stdout)
        if not match:
            self._log('warning', 'sc query %s 输出无法解析：%r', service_name,
                      result.stdout.strip()[:200])
            return 'unknown'
        return _STATE_MAP.get(match.group(1), 'unknown')

    def is_running(self, service_name: str) -> bool:
        """服务是否处于 RUNNING。"""
        return self.query_state(service_name) == 'running'

    # ------------------------------------------------------------ 拉起
    def ensure_running(self, service_name: str = 'AegisEngine', *,
                       dry_run: bool = False) -> HealResult:
        """服务未运行则拉起（幂等）。

        :param service_name: 受管服务名（白名单外直接拒绝）
        :param dry_run: ``True`` 时只报告将执行的命令
        """
        if service_name not in MANAGED_SERVICES:
            return HealResult(action='start', target=service_name, ok=False,
                              error='拒绝操作白名单外的服务：%s' % service_name)
        before = self.query_state(service_name)
        if before == 'running':
            return HealResult(action='start', target=service_name, ok=True,
                              before=before, after=before, note='无需自愈：服务已在运行')
        if before == 'missing':
            message = '服务不存在，无法拉起（需重新安装）：%s' % service_name
            self._log('error', message)
            return HealResult(action='start', target=service_name, ok=False,
                              before=before, error=message)
        if before in ('start_pending', 'stop_pending', 'continue_pending'):
            return HealResult(action='start', target=service_name, ok=True,
                              before=before, after=before,
                              note='服务处于过渡状态，本轮不介入')
        if dry_run:
            return HealResult(action='start', target=service_name, ok=False, dry_run=True,
                              before=before, commands=['%s start %s' % (self.sc_path, service_name)],
                              note='干跑：未执行任何命令')

        command = [self.sc_path, 'start', service_name]
        self._log('warning', '[自愈] 服务 %s 状态=%s，执行 %s', service_name, before,
                  ' '.join(command))
        result = self._run(command)
        if result is None:
            return HealResult(action='start', target=service_name, ok=False, before=before,
                              executed=True, commands=[' '.join(command)],
                              error='sc start 执行失败（无法启动进程）')
        if not result.ok and result.returncode != _WINERROR_SERVICE_ALREADY_RUNNING:
            message = 'sc start %s 失败（rc=%d）：%s' % (
                service_name, result.returncode, (result.stderr or result.stdout).strip())
            self._log('error', message)
            return HealResult(action='start', target=service_name, ok=False, before=before,
                              executed=True, commands=[' '.join(command)], error=message)

        after = self._wait_state(service_name, 'running')
        ok = after == 'running'
        if ok:
            self._log('warning', '[自愈] 服务 %s 已拉起（%s → %s）', service_name, before, after)
        else:
            self._log('error', '服务 %s 拉起后状态仍为 %s', service_name, after)
        return HealResult(action='start', target=service_name, ok=ok, before=before,
                          after=after, executed=True, commands=[' '.join(command)],
                          note='' if ok else '拉起后未进入 RUNNING')

    def _wait_state(self, service_name: str, want: str) -> str:
        """轮询等待服务进入目标状态（超时返回最后状态，不抛异常）。"""
        waited = 0.0
        state = self.query_state(service_name)
        while state != want and waited < self.start_timeout:
            if state == 'missing':
                return state
            self._sleep(self.poll_interval)
            waited += self.poll_interval
            state = self.query_state(service_name)
        return state

    # ------------------------------------------------------------ Sysmon
    def check_sysmon(self, *, config_path: str = '',
                     expected_digest: str = '',
                     service_name: str = 'Sysmon64') -> SysmonStatus:
        """只读检查 Sysmon 服务与配置摘要（不改任何东西）。

        :param config_path: Sysmon 配置文件路径（空串表示跳过摘要比对）
        :param expected_digest: 安装时记录的配置摘要（空串表示未配置基线）
        """
        state = self.query_state(service_name)
        problems: List[str] = []
        if state != 'running':
            problems.append('Sysmon 服务状态为 %s（期望 running）' % state)

        config_exists = False
        digest = ''
        match: Optional[bool] = None
        if config_path:
            path = Path(config_path)
            config_exists = path.is_file()
            if not config_exists:
                problems.append('Sysmon 配置文件不存在：%s' % config_path)
            else:
                try:
                    digest = file_digest(path)
                except OSError as exc:
                    problems.append('Sysmon 配置不可读：%s（%s）' % (config_path, exc))
                else:
                    if expected_digest:
                        match = digest == expected_digest.lower()
                        if not match:
                            problems.append('Sysmon 配置摘要与基线不一致（%s ≠ %s）'
                                            % (digest[:16], expected_digest[:16]))
        return SysmonStatus(service_state=state, config_path=config_path,
                            config_exists=config_exists, config_digest=digest,
                            expected_digest=expected_digest, digest_match=match,
                            ok=not problems, problems=problems)

    def reapply_sysmon_config(self, xml_path: str, *, confirm: str = '') -> HealResult:
        """用指定配置重装 Sysmon 配置（**默认禁用**，红线 1）。

        只有显式传入 ``confirm='APPLY-SYSMON-CONFIG'`` 才会真的执行
        ``sysmon64 -c <xml>``；本机禁止执行（会改动唯一检测数据源）。
        单测用 mock runner 验证命令形态与确认令牌。

        :param xml_path: Sysmon 配置 XML
        :param confirm: 确认令牌
        """
        if confirm != SYSMON_APPLY_TOKEN:
            return HealResult(action='sysmon-reapply', target=xml_path, ok=False,
                              error='缺少确认令牌 %r，拒绝改动 Sysmon 配置' % SYSMON_APPLY_TOKEN)
        if not Path(xml_path).is_file():
            return HealResult(action='sysmon-reapply', target=xml_path, ok=False,
                              error='配置不存在：%s' % xml_path)
        command = [self.sysmon_exe, '-c', xml_path]
        result = self._run(command)
        commands = [' '.join(command)]
        if result is None:
            return HealResult(action='sysmon-reapply', target=xml_path, ok=False,
                              executed=True, commands=commands,
                              error='sysmon64 执行失败（无法启动进程）')
        if not result.ok:
            message = 'sysmon64 -c 失败（rc=%d）：%s' % (
                result.returncode, (result.stderr or result.stdout).strip())
            self._log('error', message)
            return HealResult(action='sysmon-reapply', target=xml_path, ok=False,
                              executed=True, commands=commands, error=message)
        self._log('warning', '[自愈] 已用 %s 重装 Sysmon 配置', xml_path)
        return HealResult(action='sysmon-reapply', target=xml_path, ok=True,
                          executed=True, commands=commands)

    def uninstall_sysmon(self, *, confirm: str = '') -> HealResult:
        """卸载 Sysmon（``sysmon64 -u``，**默认禁用**，红线 1）。

        只实现代码并用 mock 单测验证；**不在本机执行**——停了 Sysmon 会让 v1
        生产防护和所有并行工作同时失明。

        :param confirm: 确认令牌 ``REMOVE-SYSMON``
        """
        if confirm != SYSMON_UNINSTALL_TOKEN:
            return HealResult(action='sysmon-uninstall', target=self.sysmon_exe, ok=False,
                              error='缺少确认令牌 %r，拒绝卸载 Sysmon' % SYSMON_UNINSTALL_TOKEN)
        command = [self.sysmon_exe, '-u']
        result = self._run(command)
        commands = [' '.join(command)]
        if result is None:
            return HealResult(action='sysmon-uninstall', target=self.sysmon_exe, ok=False,
                              executed=True, commands=commands,
                              error='sysmon64 执行失败（无法启动进程）')
        if not result.ok:
            message = 'sysmon64 -u 失败（rc=%d）：%s' % (
                result.returncode, (result.stderr or result.stdout).strip())
            self._log('error', message)
            return HealResult(action='sysmon-uninstall', target=self.sysmon_exe, ok=False,
                              executed=True, commands=commands, error=message)
        return HealResult(action='sysmon-uninstall', target=self.sysmon_exe, ok=True,
                          executed=True, commands=commands)

    # ------------------------------------------------------------ 内部
    def _run(self, args: Sequence[str]) -> Optional[CommandResult]:
        """执行外部命令；``OSError``/超时转成 ``None`` 并记 ERROR。"""
        try:
            return self._runner(list(args), 15.0)
        except (OSError, RuntimeError) as exc:
            self._log('error', '执行 %r 失败：%s', ' '.join(args), exc)
            return None
        except Exception as exc:  # subprocess.TimeoutExpired 及第三方 runner 的异常
            self._log('error', '执行 %r 抛出异常：%r', ' '.join(args), exc)
            return None

    def _log(self, level: str, message: str, *args: Any) -> None:
        """写日志（无 logger 时写 stderr，绝不吞掉）。"""
        text = message % args if args else message
        if self.logger is not None:
            getattr(self.logger, level)(text)
        else:
            import sys
            print('[selfheal] %s: %s' % (level.upper(), text), file=sys.stderr)
