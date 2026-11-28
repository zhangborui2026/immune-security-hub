# -*- coding: utf-8 -*-
"""service.engine 单测：采集→规则→告警→心跳→自检（全部依赖注入，不触真机）。"""
from __future__ import annotations

import json
import logging
import sys
import tempfile
import threading
import unittest
from datetime import datetime
from pathlib import Path
from typing import Any, List

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collector.models import NormalizedEvent  # noqa: E402
from core.rules_win import RuleHit, SysmonEvent  # noqa: E402
from collector.sysmon import CollectedEvent  # noqa: E402
from service import config as cfg_mod  # noqa: E402
from service.alerts import AlertSink, AlertSinkError, KIND_SELFHEAL, process_session_id  # noqa: E402
from service.engine import (Engine, EngineStats, rule_field_contract, to_rules_event)  # noqa: E402
from service.paths import Layout  # noqa: E402


def _logger() -> logging.Logger:
    logger = logging.getLogger('test.service.engine')
    logger.handlers = [logging.NullHandler()]
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    return logger


def _event(event_id: int = 1, command_line: str = 'powershell -enc SQBFAFgA',
           image: str = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
           ) -> CollectedEvent:
    return CollectedEvent(record_id=7, event=NormalizedEvent(
        time_created=datetime(2026, 11, 28, 12, 0, 0), event_id=event_id,
        image=image, command_line=command_line, cmd_scan=command_line,
        user='NT AUTHORITY\\SYSTEM'))


def _hit(rule: str = 'R2') -> RuleHit:
    return RuleHit(rule=rule, rule_name='编码命令', level='high',
                   technique='T1059.001', detail='-enc 载荷')


class SteppingClock:
    """每次读取前进固定步长的假时钟（让退避/心跳/自检可确定推进）。"""

    def __init__(self, step: float = 0.5, start: float = 1000.0) -> None:
        self.value = start
        self.step = step

    def __call__(self) -> float:
        self.value += self.step
        return self.value


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.layout = Layout(repo_root=ROOT, home=Path(self._tmp.name))
        self.layout.ensure_dirs()
        self.config = cfg_mod.default_config(poll_seconds=0.5, heartbeat_seconds=1.0,
                                             self_check_seconds=5.0)
        cfg_mod.install_config(self.layout, self.config)
        self.logger = _logger()


class TestContract(Base):
    def test_normalized_and_rule_field_sets_match(self):
        normalized, rules = rule_field_contract()
        self.assertEqual(normalized, rules,
                         '采集层与规则层字段集合必须逐字段一致，否则显式映射会漏字段')

    def test_to_rules_event_maps_every_field(self):
        collected = _event(command_line='x' * 700)
        mapped = to_rules_event(collected.event)
        self.assertIsInstance(mapped, SysmonEvent)
        for name in rule_field_contract()[1]:
            self.assertEqual(getattr(mapped, name), getattr(collected.event, name), name)

    def test_r2_matches_mapped_event(self):
        from core import rules_win
        hits = rules_win.evaluate(to_rules_event(_event().event))
        self.assertIn('R2', [hit.rule for hit in hits])


class TestRunLoop(Base):
    def test_events_produce_alerts_and_heartbeat(self):
        events = [_event(), _event(event_id=3)]
        stats = Engine(
            self.layout, self.config, logger=self.logger,
            stream_factory=lambda stop: iter(events),
            evaluator=lambda collected: [_hit()],
            clock=SteppingClock(), session_id=0,
        ).run(max_events=2)
        self.assertEqual(stats.events, 2)
        self.assertEqual(stats.sink_errors, 0)
        records = AlertSink(self.layout.alert_path(self.config.alert_file)).read_all()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]['rule'], 'R2')
        self.assertEqual(records[0]['session_id'], 0)
        self.assertEqual(records[0]['source'], 'aegis-engine')
        self.assertEqual(records[0]['event_id'], 1)
        heartbeat = json.loads(self.layout.heartbeat_path.read_text(encoding='utf-8'))
        self.assertEqual(heartbeat['schema'], 'aegis-engine-heartbeat/v1')
        self.assertEqual(heartbeat['state'], 'stopped')
        self.assertEqual(heartbeat['session_id'], 0)
        self.assertEqual(heartbeat['stats']['events'], 2)

    def test_sink_failure_is_counted_not_fatal(self):
        class BrokenSink:
            path = Path('broken.jsonl')

            def write(self, alert: Any) -> None:
                raise AlertSinkError('磁盘满')

        stats = Engine(
            self.layout, self.config, logger=self.logger, sink=BrokenSink(),
            stream_factory=lambda stop: iter([_event()]),
            evaluator=lambda collected: [_hit()],
            clock=SteppingClock(), session_id=0,
        ).run(max_events=1)
        self.assertEqual(stats.sink_errors, 1)
        self.assertIn('磁盘满', stats.last_error)

    def test_stream_failure_then_recovery(self):
        attempts = {'count': 0}

        def factory(stop: threading.Event):
            attempts['count'] += 1
            if attempts['count'] == 1:
                raise RuntimeError('通道不可读')
            return iter([_event()])

        stats = Engine(
            self.layout, self.config, logger=self.logger, stream_factory=factory,
            evaluator=lambda collected: [_hit()],
            clock=SteppingClock(step=1.0), session_id=0,
        ).run(max_events=1)
        self.assertGreaterEqual(stats.stream_failures, 1)
        self.assertEqual(stats.events, 1)
        self.assertEqual(attempts['count'], 2, '应当重连一次后成功')

    def test_stop_event_exits_loop(self):
        stop = threading.Event()

        def factory(_stop: threading.Event):
            # 空流：生产者立刻结束，主循环靠 stop_event 退出
            return iter([])

        stop.set()
        stats = Engine(self.layout, self.config, logger=self.logger,
                       stream_factory=factory, clock=SteppingClock(), session_id=0).run(
            stop_event=stop)
        self.assertEqual(stats.events, 0)


class TestSelfCheck(Base):
    def _engine(self, healer: Any = None) -> Engine:
        return Engine(self.layout, self.config, logger=self.logger,
                      stream_factory=lambda stop: iter([]), healer=healer,
                      clock=SteppingClock(), session_id=0)

    def test_config_drift_emits_selfheal_alert(self):
        cfg_mod.write_config_file(self.layout.config_path,
                                  cfg_mod.default_config(log_level='DEBUG'))
        engine = self._engine(healer=_FakeHealer())
        stats = EngineStats()
        engine._run_self_check(stats)
        self.assertEqual(stats.config_rollbacks, 1)
        records = AlertSink(self.layout.alert_path(self.config.alert_file)).read_all()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]['kind'], KIND_SELFHEAL)
        self.assertEqual(records[0]['action'], 'config-rollback')
        self.assertEqual(cfg_mod.load_config_file(self.layout.config_path), self.config)

    def test_sysmon_problem_emits_alert_once_per_signature(self):
        engine = self._engine(healer=_FakeHealer(problems=['Sysmon 服务状态为 stopped']))
        stats = EngineStats()
        engine._run_self_check(stats)
        engine._run_self_check(stats)
        self.assertEqual(stats.sysmon_problems, 2)
        records = AlertSink(self.layout.alert_path(self.config.alert_file)).read_all()
        self.assertEqual(len(records), 1, '同一异常不应重复刷告警')
        self.assertEqual(records[0]['action'], 'sysmon-check')

    def test_sysmon_ok_emits_nothing(self):
        engine = self._engine(healer=_FakeHealer())
        stats = EngineStats()
        engine._run_self_check(stats)
        self.assertEqual(stats.sysmon_problems, 0)
        self.assertFalse(self.layout.alert_path(self.config.alert_file).exists())


class _FakeHealer:
    """假的 Sysmon 检查器（不执行任何外部命令）。"""

    def __init__(self, problems: List[str] = ()) -> None:
        self.problems = list(problems)

    def check_sysmon(self, *, config_path: str = '', expected_digest: str = '') -> Any:
        class Status:
            def __init__(self, problems: List[str]) -> None:
                self.ok = not problems
                self.problems = problems

        return Status(self.problems)


class TestAlerts(Base):
    def test_alert_sink_appends_jsonl(self):
        sink = AlertSink(self.layout.alert_path())
        from service.alerts import Alert
        sink.write(Alert(kind='detection', rule='R2', detail='a'))
        sink.write(Alert(kind='selfheal', action='x', detail='b'))
        lines = self.layout.alert_path().read_text(encoding='utf-8').splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[1])['kind'], 'selfheal')

    def test_alert_sink_rejects_unwritable_path(self):
        sink = AlertSink(self.layout.home / 'no-such-dir' / 'x.jsonl')
        (self.layout.home / 'no-such-dir').write_text('我是文件不是目录', encoding='utf-8')
        from service.alerts import Alert
        with self.assertRaises(AlertSinkError):
            sink.write(Alert())

    def test_process_session_id_returns_int(self):
        self.assertIsInstance(process_session_id(), int)


if __name__ == '__main__':
    unittest.main(verbosity=2)
