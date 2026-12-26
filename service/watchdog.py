# -*- coding: utf-8 -*-
"""看门狗循环：把「服务被停 → 拉起」做成可单测的纯逻辑。

为什么需要独立服务而不是只靠 SCM 恢复策略：

* SCM 的 **失败恢复动作**只处理「进程崩溃 / 非零退出」；
* ``sc stop AegisEngine``（正常停止）→ 退出码 0，SCM 认为这是「用户要求的停止」，
  **不会**重启；
* ``net stop`` / 控制台「停止服务」按钮走的就是后一条路，v1 用 ``Guardian.ps1``
  里的 ``Start-Service WatchdogSvc`` 兜住了它，这里用 ``AegisWatchdog`` 服务兜。

看门狗与引擎**互为独立服务**（各自 SCM 记录、各自崩溃），避免「自愈进程跟着
被监控进程一起死」。卸载时先删看门狗，并由 ``state/watchdog.disabled`` 标记
阻止它在卸载过程中把引擎拉回来。
"""
from __future__ import annotations

import os
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, Optional

from . import ENGINE_SERVICE_NAME
from .alerts import AlertSink, AlertSinkError, make_selfheal_alert, now_text, process_session_id
from .config import ConfigDrift, EngineConfig, check_and_rollback
from .paths import Layout
from .selfheal import HealResult, ServiceHealer

#: 用户态恢复的限速与熔断参数。看门狗只在自身运行期间计数，进程重启后重新开始；
#: 这是为了打断“服务起不来 → 无限拉起 → 日志/CPU 刷屏”的循环，不承诺抵御管理员。
WATCHDOG_RESTART_LIMIT = 3
WATCHDOG_RESTART_WINDOW_SECONDS = 600.0
WATCHDOG_RESTART_COOLDOWN_SECONDS = 300.0


@dataclass(frozen=True)
class WatchdogTick:
    """一轮看门狗检查的结果。"""

    at: str = ''
    disabled: bool = False
    engine_state: str = 'unknown'
    healed: bool = False
    action: str = ''
    drift_restored: bool = False
    error: str = ''
    circuit_open: bool = False
    restart_attempts: int = 0

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {
            'at': self.at, 'disabled': self.disabled,
            'engine_state': self.engine_state, 'healed': self.healed,
            'action': self.action, 'drift_restored': self.drift_restored,
            'error': self.error, 'circuit_open': self.circuit_open,
            'restart_attempts': self.restart_attempts,
        }


class WatchdogLoop:
    """看门狗主循环（命令执行器与时钟均可注入，便于无特权单测）。"""

    def __init__(self, layout: Layout, config: EngineConfig, *,
                 healer: Optional[ServiceHealer] = None,
                 logger: Any = None,
                 sink: Optional[AlertSink] = None,
                 sleep: Optional[Callable[[float], None]] = None,
                 clock: Optional[Callable[[], float]] = None,
                 restart_limit: int = WATCHDOG_RESTART_LIMIT,
                 restart_window_seconds: float = WATCHDOG_RESTART_WINDOW_SECONDS,
                 restart_cooldown_seconds: float = WATCHDOG_RESTART_COOLDOWN_SECONDS) -> None:
        self.layout = layout
        self.config = config
        self.healer = healer or ServiceHealer(logger=logger)
        self.logger = logger
        self.sink = sink or AlertSink(layout.alert_path(config.alert_file))
        self._session_id = process_session_id()
        if restart_limit < 1:
            raise ValueError('restart_limit must be >= 1')
        if restart_window_seconds <= 0 or restart_cooldown_seconds <= 0:
            raise ValueError('restart window/cooldown must be > 0')
        self._clock = clock or time.monotonic
        self._restart_limit = int(restart_limit)
        self._restart_window_seconds = float(restart_window_seconds)
        self._restart_cooldown_seconds = float(restart_cooldown_seconds)
        self._restart_attempts: Deque[float] = deque()
        self._circuit_open_until = 0.0
        if sleep is None:
            sleep = time.sleep
        self._sleep = sleep

    def _prune_restart_attempts(self, now: float) -> None:
        while (self._restart_attempts and
               now - self._restart_attempts[0] >= self._restart_window_seconds):
            self._restart_attempts.popleft()

    # ------------------------------------------------------------ 单轮
    def tick(self) -> WatchdogTick:
        """执行一轮：禁用标记 → 服务拉起 → 配置回滚。"""
        at = now_text()
        if self.layout.watchdog_disable_flag.exists():
            self._log('info', '看门狗已禁用（%s），本轮跳过', self.layout.watchdog_disable_flag)
            return WatchdogTick(at=at, disabled=True, engine_state='skipped')

        state = self.healer.query_state(ENGINE_SERVICE_NAME)

        now = self._clock()
        if self._circuit_open_until and now >= self._circuit_open_until:
            self._circuit_open_until = 0.0
            self._restart_attempts.clear()
            self._emit(action='restart-circuit-closed',
                       detail='服务 %s 的重启熔断冷却 %.0f 秒结束，恢复自动拉起' % (
                           ENGINE_SERVICE_NAME, self._restart_cooldown_seconds),
                       level='warning')
        elif not self._circuit_open_until:
            self._prune_restart_attempts(now)

        circuit_open = self._circuit_open_until > now
        heal: Optional[HealResult] = None
        error = ''
        if state != 'running':
            if circuit_open:
                self._log('warning', '服务 %s 仍在重启熔断中（剩余 %.0f 秒），本轮不拉起',
                          ENGINE_SERVICE_NAME, self._circuit_open_until - now)
            else:
                heal = self.healer.ensure_running(ENGINE_SERVICE_NAME)
                if heal.executed:
                    self._emit(action='service-restart',
                               detail='服务 %s 从 %s 拉起为 %s（%s）' % (
                                   ENGINE_SERVICE_NAME, heal.before, heal.after, heal.note or 'ok'),
                               level='warning' if heal.ok else 'error')
                self._restart_attempts.append(now)
                if len(self._restart_attempts) >= self._restart_limit:
                    attempts = len(self._restart_attempts)
                    self._circuit_open_until = now + self._restart_cooldown_seconds
                    self._restart_attempts.clear()
                    circuit_open = True
                    self._emit(
                        action='restart-circuit-open',
                        detail='服务 %s 在 %.0f 秒内自动拉起/恢复尝试达到 %d 次，熔断 %.0f 秒；请人工检查' % (
                            ENGINE_SERVICE_NAME, self._restart_window_seconds,
                            attempts, self._restart_cooldown_seconds),
                        level='error')
                if heal.error:
                    error = heal.error

        drift: Optional[ConfigDrift] = None
        if self.config.config_rollback:
            drift = check_and_rollback(self.layout, self.logger)
            if drift.drifted:
                detail = '配置漂移（%s）：%s' % (drift.reason, drift.detail)
                if drift.error:
                    detail += '；回滚失败：%s' % drift.error
                    error = drift.error or error
                self._emit(action='config-rollback', detail=detail,
                           level='warning' if drift.restored else 'error')

        return WatchdogTick(
            at=at,
            disabled=False,
            engine_state=self.healer.query_state(ENGINE_SERVICE_NAME),
            healed=bool(heal and heal.executed and heal.ok),
            action='service-restart' if heal and heal.executed else '',
            drift_restored=bool(drift and drift.restored),
            error=error,
            circuit_open=circuit_open,
            restart_attempts=len(self._restart_attempts),
        )

    # ------------------------------------------------------------ 循环
    def run(self, stop_event: Any = None, max_ticks: int = 0) -> int:
        """按 ``watchdog_interval_seconds`` 循环调用 :meth:`tick`。

        :param stop_event: ``threading.Event``（``wait`` 负责休眠与唤醒）
        :param max_ticks: ``>0`` 时执行这么多轮后返回（单测/调试用）
        :return: 实际执行轮数
        """
        ticks = 0
        while stop_event is None or not stop_event.is_set():
            tick = self.tick()
            ticks += 1
            if tick.error:
                self._log('error', '看门狗本轮存在问题：%s', tick.error)
            if max_ticks and ticks >= max_ticks:
                break
            if stop_event is not None:
                stop_event.wait(self.config.watchdog_interval_seconds)
            else:
                self._sleep(self.config.watchdog_interval_seconds)
        return ticks

    # ------------------------------------------------------------ 工具
    def _emit(self, *, action: str, detail: str, level: str) -> None:
        """写一条自愈告警（失败记 ERROR，不中断看门狗）。"""
        try:
            self.sink.write(make_selfheal_alert(action=action, detail=detail, level=level,
                                                session_id=self._session_id, pid=os.getpid()))
        except AlertSinkError as exc:
            self._log('error', '自愈告警落盘失败：%s', exc)

    def _log(self, level: str, message: str, *args: Any) -> None:
        """写日志（无 logger 时写 stderr）。"""
        text = message % args if args else message
        if self.logger is not None:
            getattr(self.logger, level)(text)
        else:
            import sys
            print('[watchdog] %s: %s' % (level.upper(), text), file=sys.stderr)
