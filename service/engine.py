# -*- coding: utf-8 -*-
"""检测主循环：Sysmon 采集 → 19 条规则 → 告警落盘 + 自检/心跳。

进程模型（对应硬性设计约束 1、2）：

* 本循环跑在 **SCM 启动的服务进程**（``AegisEngine.exe``，LocalSystem，
  Session 0）里，**不是** Electron 的子进程。UI 关闭、用户注销、无人登录，
  它都继续跑——这是「Session 0 仍产生告警」的实现基础。
* 进程本身不监听任何端口：HTTP 接口与 Token 鉴权属于 UI/接口层（S4/S5），
  引擎只把告警写进 JSONL、把存活写进心跳文件，由上层按 Token 读取。

线程模型：采集在**守护线程**里跑（``collector.sysmon.subscribe`` 是阻塞生成器），
主线程用队列 + 超时驱动心跳、自检与优雅停止。采集流断开不致命：记录 ERROR、
按指数退避重连，**不静默**（每次失败都有日志与计数）。
"""
from __future__ import annotations

import json
import os
import queue
import threading
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from core import rules_win
from core.rules_win import RuleHit, SysmonEvent
from collector.models import NormalizedEvent

from .alerts import (Alert, AlertCounters, AlertSink, AlertSinkError, KIND_DETECTION,
                     KIND_SELFHEAL, make_selfheal_alert, now_text, process_session_id)
from .config import EngineConfig, check_and_rollback
from .paths import Layout
from .selfheal import ServiceHealer

#: 采集线程首次失败后的重连等待（秒），指数增长到上限。
INITIAL_BACKOFF_SECONDS = 1.0
MAX_BACKOFF_SECONDS = 30.0
#: 主循环单次等待队列的上限（秒），保证心跳/自检不被无事件期间饿死。
QUEUE_POLL_SECONDS = 0.5
#: 心跳文件结构版本。
HEARTBEAT_SCHEMA = 'aegis-engine-heartbeat/v1'


@dataclass
class EngineStats:
    """运行统计（心跳、日志、验收报告共用）。"""

    started_at: str = ''
    updated_at: str = ''
    events: int = 0
    stream_failures: int = 0
    self_checks: int = 0
    config_rollbacks: int = 0
    sysmon_problems: int = 0
    sink_errors: int = 0
    last_event_at: str = ''
    last_error: str = ''

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return asdict(self)


@dataclass(frozen=True)
class _ProducerFailure:
    """采集线程向主线程回报的失败（不抛异常跨线程，避免丢失栈）。"""

    message: str


def to_rules_event(event: NormalizedEvent) -> SysmonEvent:
    """把采集层的 :class:`NormalizedEvent` 转成规则层的 :class:`SysmonEvent`。

    两个数据类字段一一对应（同名同义）。这里**逐字段显式映射**而不是
    ``**asdict``：字段一旦增减，显式映射会在构造时报错，而 ``**`` 会静默丢字段。
    """
    return SysmonEvent(
        time_created=event.time_created,
        event_id=event.event_id,
        image=event.image,
        command_line=event.command_line,
        cmd_scan=event.cmd_scan,
        parent_image=event.parent_image,
        parent_command_line=event.parent_command_line,
        user=event.user,
        integrity_level=event.integrity_level,
        process_id=event.process_id,
        parent_process_id=event.parent_process_id,
        target_filename=event.target_filename,
        target_object=event.target_object,
        source_image=event.source_image,
        target_image=event.target_image,
        granted_access=event.granted_access,
        call_trace=event.call_trace,
        tamper_type=event.tamper_type,
        image_loaded=event.image_loaded,
        destination_ip=event.destination_ip,
        destination_port=event.destination_port,
        query_name=event.query_name,
        hashes=event.hashes,
    )


def _default_stream_factory(engine: 'Engine') -> Callable[[threading.Event], Any]:
    """默认采集流：实时订阅 Sysmon 通道（延迟导入 pywin32 相关模块）。"""
    def factory(stop_event: threading.Event) -> Any:
        """返回 ``collector.sysmon.subscribe`` 的实时事件生成器。"""
        from collector import sysmon as collector_sysmon
        return collector_sysmon.subscribe(
            include_image_load=engine.config.include_image_load,
            stop_event=stop_event,
        )
    return factory


class Engine:
    """Aegis 引擎主循环。

    :param layout: 安装布局
    :param config: 引擎配置
    :param logger: ``logging.Logger``（服务里必填，单测可用内存 logger）
    :param sink: 告警写入器（默认按配置的 ``alert_file`` 落到 ``home`` 下）
    :param healer: 自愈器（默认 :class:`ServiceHealer`）
    :param stream_factory: 采集流工厂（单测注入假流）
    :param evaluator: 规则评估函数（单测注入假规则）
    :param clock: 单调时钟（单测注入假时钟）
    :param session_id: 覆盖会话号（默认调用 Win32 API 真实取）
    """

    def __init__(self, layout: Layout, config: EngineConfig, *,
                 logger: Any = None,
                 sink: Optional[AlertSink] = None,
                 healer: Optional[ServiceHealer] = None,
                 stream_factory: Optional[Callable[[threading.Event], Any]] = None,
                 evaluator: Optional[Callable[[Any], List[RuleHit]]] = None,
                 clock: Optional[Callable[[], float]] = None,
                 session_id: Optional[int] = None) -> None:
        self.layout = layout
        self.config = config
        self.logger = logger
        self.sink = sink or AlertSink(layout.alert_path(config.alert_file))
        self.healer = healer or ServiceHealer(logger=logger)
        self._stream_factory = stream_factory or _default_stream_factory(self)
        self._evaluator = evaluator or (lambda collected: rules_win.evaluate(
            to_rules_event(collected.event)))
        if clock is None:
            import time
            clock = time.monotonic
        self._clock = clock
        self._session_id = process_session_id() if session_id is None else int(session_id)

        self._queue: 'queue.Queue[Any]' = queue.Queue()
        self._producer: Optional[threading.Thread] = None
        self._producer_opened = False
        self._backoff = INITIAL_BACKOFF_SECONDS
        self._next_producer_at = 0.0
        self._counters = AlertCounters()
        self._last_sysmon_signature = ''

    # ------------------------------------------------------------ 主循环
    def run(self, stop_event: Optional[threading.Event] = None,
            max_events: int = 0) -> EngineStats:
        """运行主循环，直到 ``stop_event`` 置位（或达到 ``max_events``，供测试/调试）。

        :param stop_event: 停止信号；``None`` 时内部新建（只能靠 ``max_events`` 结束）
        :param max_events: ``>0`` 时处理够这么多事件就正常返回
        :return: 运行统计
        """
        stop = stop_event if stop_event is not None else threading.Event()
        stats = EngineStats(started_at=now_text())
        stats.updated_at = stats.started_at
        self._log('info', '引擎启动：repo=%s home=%s session_id=%s alerts=%s',
                  self.layout.repo_root, self.layout.home, self._session_id, self.sink.path)
        self._write_heartbeat(stats, 'running')

        next_heartbeat = self._clock() + self.config.heartbeat_seconds
        next_check = self._clock() + self.config.self_check_seconds
        try:
            while not stop.is_set():
                if max_events and stats.events >= max_events:
                    break
                self._ensure_producer(stop)
                item = self._queue_get(next_heartbeat, next_check)
                if isinstance(item, _ProducerFailure):
                    stats.stream_failures += 1
                    stats.last_error = item.message
                    self._log('error', '采集流中断（第 %d 次）：%s',
                              stats.stream_failures, item.message)
                elif item is not None:
                    self._handle(item, stats)

                now = self._clock()
                if now >= next_check:
                    self._run_self_check(stats)
                    next_check = self._clock() + self.config.self_check_seconds
                if now >= next_heartbeat:
                    self._write_heartbeat(stats, 'running')
                    next_heartbeat = self._clock() + self.config.heartbeat_seconds
        finally:
            self._stop_producer()
            self._write_heartbeat(stats, 'stopped')
            self._log('info',
                      '引擎停止：events=%d stream_failures=%d self_checks=%d '
                      'rollbacks=%d sysmon_problems=%d sink_errors=%d alerts=%s',
                      stats.events, stats.stream_failures, stats.self_checks,
                      stats.config_rollbacks, stats.sysmon_problems, stats.sink_errors,
                      json.dumps(self._counters.to_dict(), ensure_ascii=False))
        return stats

    # ------------------------------------------------------------ 采集线程
    def _ensure_producer(self, stop: threading.Event) -> None:
        """按需启动/重启采集线程（指数退避，不静默）。"""
        if self._producer is not None and self._producer.is_alive():
            return
        if self._producer is not None:
            self._producer.join(timeout=0)
            self._producer = None
            if self._producer_opened:
                # 采到过事件说明链路可用：退避重置，尽快恢复实时性。
                self._backoff = INITIAL_BACKOFF_SECONDS
                self._producer_opened = False
            else:
                self._next_producer_at = self._clock() + self._backoff
                self._log('warning', '采集线程退出，%.1f 秒后重连', self._backoff)
                self._backoff = min(MAX_BACKOFF_SECONDS, self._backoff * 2)
        if self._clock() < self._next_producer_at:
            return
        thread = threading.Thread(target=self._produce, args=(stop,),
                                  name='aegis-collector', daemon=True)
        thread.start()
        self._producer = thread
        self._producer_opened = False

    def _produce(self, stop: threading.Event) -> None:
        """采集线程主体：把事件塞进队列，失败时回报 ``_ProducerFailure``。"""
        stream: Any = None
        try:
            stream = self._stream_factory(stop)
            self._producer_opened = True
            for item in stream:
                if stop.is_set():
                    break
                self._queue.put(item)
        except Exception as exc:  # 线程边界：异常必须转成主线程可见的 ERROR
            self._queue.put(_ProducerFailure('%r: %s' % (type(exc).__name__, exc)))
            self._log('error', '采集线程异常退出：%r', exc)
        finally:
            close = getattr(stream, 'close', None)
            if callable(close):
                close()

    def _stop_producer(self) -> None:
        """等待采集线程收敛（最多 5 秒）；超时记 WARNING。"""
        thread = self._producer
        if thread is None:
            return
        thread.join(timeout=5.0)
        if thread.is_alive():
            self._log('warning', '采集线程 5 秒内未退出（守护线程，随进程结束）')
        self._producer = None

    def _queue_get(self, next_heartbeat: float, next_check: float) -> Any:
        """带超时的队列读取；超时返回 ``None``（让主循环有机会写心跳/自检）。"""
        now = self._clock()
        deadlines = [d - now for d in (next_heartbeat, next_check) if d > now]
        timeout = max(0.05, min(QUEUE_POLL_SECONDS, min(deadlines) if deadlines else QUEUE_POLL_SECONDS))
        try:
            return self._queue.get(timeout=timeout)
        except queue.Empty:
            return None

    # ------------------------------------------------------------ 事件/告警
    def _handle(self, collected: Any, stats: EngineStats) -> None:
        """处理一条采集事件：跑规则、落告警。"""
        stats.events += 1
        stats.last_event_at = now_text()
        stats.updated_at = stats.last_event_at
        hits = self._evaluator(collected)
        for hit in hits:
            alert = Alert(
                kind=KIND_DETECTION,
                time=now_text(),
                session_id=self._session_id,
                pid=os.getpid(),
                rule=hit.rule,
                rule_name=hit.rule_name,
                level=hit.level,
                technique=hit.technique,
                detail=hit.detail,
                event_id=int(collected.event.event_id),
                record_id=int(collected.record_id),
                image=collected.event.image,
                command_line=collected.event.command_line,
                user=collected.event.user,
            )
            self._emit(alert, stats)

    def _emit(self, alert: Alert, stats: EngineStats) -> None:
        """写一条告警；写入失败记 ERROR 并计数（不中断检测）。"""
        try:
            self.sink.write(alert)
        except AlertSinkError as exc:
            stats.sink_errors += 1
            stats.last_error = str(exc)
            self._log('error', '告警落盘失败：%s', exc)
            return
        self._counters.add(alert)
        if alert.kind == KIND_SELFHEAL:
            self._log('warning', '自愈告警：%s — %s', alert.action, alert.detail)

    # ------------------------------------------------------------ 自检/心跳
    def _run_self_check(self, stats: EngineStats) -> None:
        """周期自检：配置按基线回滚 + Sysmon 健康（只读，异常即告警）。"""
        stats.self_checks += 1
        now = now_text()
        stats.updated_at = now
        if self.config.config_rollback:
            drift = check_and_rollback(self.layout, self.logger)
            if drift.drifted:
                stats.config_rollbacks += 1
                detail = '配置漂移（%s）：%s' % (drift.reason, drift.detail)
                if drift.error:
                    detail += '；回滚失败：%s' % drift.error
                    stats.last_error = drift.error
                self._emit(make_selfheal_alert(
                    action='config-rollback', detail=detail,
                    session_id=self._session_id, pid=os.getpid(),
                    level='warning' if drift.restored else 'error'), stats)

        if self.config.sysmon_check:
            status = self.healer.check_sysmon(
                config_path=self.config.sysmon_config_path,
                expected_digest=self.config.sysmon_config_sha256)
            if status.ok:
                self._last_sysmon_signature = ''
                return
            stats.sysmon_problems += 1
            signature = '|'.join(status.problems)
            if signature != self._last_sysmon_signature:
                self._last_sysmon_signature = signature
                self._emit(make_selfheal_alert(
                    action='sysmon-check',
                    detail='Sysmon 异常：%s' % '; '.join(status.problems),
                    session_id=self._session_id, pid=os.getpid(), level='error'), stats)
            else:
                self._log('error', 'Sysmon 仍异常：%s', signature)

    def _write_heartbeat(self, stats: EngineStats, state: str) -> None:
        """原子写心跳文件（验收/UI 读它判断引擎是否活着）。"""
        stats.updated_at = now_text()
        payload = {
            'schema': HEARTBEAT_SCHEMA,
            'service': 'AegisEngine',
            'state': state,
            'pid': os.getpid(),
            'session_id': self._session_id,
            'repo_root': str(self.layout.repo_root),
            'alert_file': str(self.sink.path),
            'stats': stats.to_dict(),
            'alerts': self._counters.to_dict(),
        }
        target: Path = self.layout.heartbeat_path
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            temp = target.with_name(target.name + '.tmp')
            with open(temp, 'w', encoding='utf-8') as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2)
                handle.write('\n')
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(str(temp), str(target))
        except OSError as exc:
            stats.last_error = '心跳写入失败：%s' % exc
            self._log('error', '心跳写入失败：%s（%s）', target, exc)

    # ------------------------------------------------------------ 工具
    def _log(self, level: str, message: str, *args: Any) -> None:
        """写日志（无 logger 时写 stderr，不吞）。"""
        text = message % args if args else message
        if self.logger is not None:
            getattr(self.logger, level)(text)
        else:
            import sys
            print('[engine] %s: %s' % (level.upper(), text), file=sys.stderr)


def read_heartbeat(layout: Layout) -> Optional[Dict[str, Any]]:
    """读取心跳文件；不存在返回 ``None``，损坏抛 ``ValueError``（不静默）。"""
    path = layout.heartbeat_path
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise ValueError('心跳文件不可读或损坏：%s（%s）' % (path, exc)) from exc
    if not isinstance(raw, dict):
        raise ValueError('心跳文件根节点不是对象：%s' % path)
    return raw


def heartbeat_age_seconds(layout: Layout, now: Optional[datetime] = None) -> Optional[float]:
    """心跳距今秒数；无心跳返回 ``None``。

    心跳里的 ``stats.updated_at`` 用本地时间文本，解析失败抛 ``ValueError``。
    """
    raw = read_heartbeat(layout)
    if raw is None:
        return None
    stats = raw.get('stats') or {}
    text = str(stats.get('updated_at') or '')
    if not text:
        return None
    try:
        stamp = datetime.strptime(text, '%Y-%m-%dT%H:%M:%S')
    except ValueError as exc:
        raise ValueError('心跳时间格式非法：%r' % text) from exc
    return ((now or datetime.now()) - stamp).total_seconds()


def rule_field_contract() -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    """返回 ``(NormalizedEvent 字段, SysmonEvent 字段)``，供契约测试比对。"""
    from dataclasses import fields
    return (tuple(f.name for f in fields(NormalizedEvent)),
            tuple(f.name for f in fields(SysmonEvent)))
