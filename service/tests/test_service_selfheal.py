# -*- coding: utf-8 -*-
"""service.selfheal / service.watchdog 单测：全部用假命令执行器，不碰真机服务。"""
from __future__ import annotations

import logging
import sys
import tempfile
import unittest
from pathlib import Path
from typing import List, Sequence

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from service import config as cfg_mod
from service.alerts import AlertSink
from service.paths import Layout
from service.selfheal import (
    SYSMON_APPLY_TOKEN,
    SYSMON_UNINSTALL_TOKEN,
    CommandResult,
    HealResult,
    ServiceHealer,
)
from service.watchdog import WatchdogLoop

RUNNING = '''
SERVICE_NAME: AegisEngine
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 4  RUNNING
'''
STOPPED = '''
SERVICE_NAME: AegisEngine
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 1  STOPPED
'''


def _logger() -> logging.Logger:
    logger = logging.getLogger('test.service.selfheal')
    logger.handlers = [logging.NullHandler()]
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    return logger


class ScriptedRunner:
    """按顺序返回预设结果，并记录全部调用。"""

    def __init__(self, results: Sequence[CommandResult]) -> None:
        self.results = list(results)
        self.calls: List[List[str]] = []

    def __call__(self, args: Sequence[str], timeout: float = 15.0) -> CommandResult:
        self.calls.append(list(args))
        if not self.results:
            return CommandResult(1, '', 'no more scripted results')
        return self.results.pop(0)


class TestQueryState(unittest.TestCase):
    def _healer(self, result: CommandResult) -> ServiceHealer:
        return ServiceHealer(runner=ScriptedRunner([result]), logger=_logger(),
                             sleep=lambda seconds: None)

    def test_running(self):
        self.assertEqual(self._healer(CommandResult(0, RUNNING)).query_state('AegisEngine'),
                         'running')

    def test_stopped(self):
        self.assertEqual(self._healer(CommandResult(0, STOPPED)).query_state('AegisEngine'),
                         'stopped')

    def test_missing(self):
        self.assertEqual(self._healer(CommandResult(1060, '', '不存在')).query_state('X'),
                         'missing')

    def test_unparsable_output(self):
        healer = self._healer(CommandResult(0, 'garbage'))
        self.assertEqual(healer.query_state('AegisEngine'), 'unknown')

    def test_runner_exception_returns_unknown(self):
        def boom(args: Sequence[str], timeout: float = 15.0) -> CommandResult:
            raise OSError('sc.exe 不存在')

        healer = ServiceHealer(runner=boom, logger=_logger(), sleep=lambda s: None)
        self.assertEqual(healer.query_state('AegisEngine'), 'unknown')


class TestEnsureRunning(unittest.TestCase):
    def setUp(self):
        self.calls: List[List[str]] = []

    def _healer(self, script: Sequence[CommandResult]) -> ServiceHealer:
        runner = ScriptedRunner(script)
        original = runner.__call__

        def wrapped(args: Sequence[str], timeout: float = 15.0) -> CommandResult:
            self.calls.append(list(args))
            return original(args, timeout)

        return ServiceHealer(runner=wrapped, logger=_logger(), sleep=lambda s: None)

    def test_already_running_does_nothing(self):
        healer = self._healer([CommandResult(0, RUNNING)])
        result = healer.ensure_running('AegisEngine')
        self.assertTrue(result.ok)
        self.assertFalse(result.executed)
        self.assertEqual(len(self.calls), 1, '只应查询一次')

    def test_stopped_service_started(self):
        healer = self._healer([CommandResult(0, STOPPED), CommandResult(0, 'started'),
                               CommandResult(0, RUNNING)])
        result = healer.ensure_running('AegisEngine')
        self.assertTrue(result.ok)
        self.assertTrue(result.executed)
        self.assertEqual(result.before, 'stopped')
        self.assertEqual(result.after, 'running')
        self.assertEqual(self.calls[1], ['sc.exe', 'start', 'AegisEngine'])

    def test_missing_service_reports_error(self):
        healer = self._healer([CommandResult(1060, '', '不存在')])
        result = healer.ensure_running('AegisEngine')
        self.assertFalse(result.ok)
        self.assertIn('不存在', result.error)
        self.assertEqual(len(self.calls), 1, '服务不存在时不应尝试 start')

    def test_whitelist_rejects_other_services(self):
        healer = self._healer([])
        result = healer.ensure_running('Spooler')
        self.assertFalse(result.ok)
        self.assertIn('白名单', result.error)
        self.assertEqual(self.calls, [])

    def test_dry_run_does_not_execute(self):
        healer = self._healer([CommandResult(0, STOPPED)])
        result = healer.ensure_running('AegisEngine', dry_run=True)
        self.assertTrue(result.dry_run)
        self.assertFalse(result.executed)
        self.assertEqual(self.calls, [['sc.exe', 'query', 'AegisEngine']])

    def test_start_failure_is_reported(self):
        healer = self._healer([CommandResult(0, STOPPED), CommandResult(5, '', '拒绝访问')])
        result = healer.ensure_running('AegisEngine')
        self.assertFalse(result.ok)
        self.assertIn('拒绝访问', result.error)

    def test_already_running_rc_is_tolerated(self):
        healer = self._healer([CommandResult(0, STOPPED), CommandResult(1056, '', '已在运行'),
                               CommandResult(0, RUNNING)])
        result = healer.ensure_running('AegisEngine')
        self.assertTrue(result.ok)


class TestSysmon(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.xml = Path(self._tmp.name) / 'sysmon.xml'
        self.xml.write_text('<Sysmon/>', encoding='utf-8')

    def test_check_sysmon_all_good(self):
        from service.selfheal import file_digest
        digest = file_digest(self.xml)
        healer = ServiceHealer(runner=ScriptedRunner([CommandResult(0, RUNNING)]),
                               logger=_logger(), sleep=lambda s: None)
        status = healer.check_sysmon(config_path=str(self.xml), expected_digest=digest)
        self.assertTrue(status.ok)
        self.assertEqual(status.service_state, 'running')
        self.assertTrue(status.digest_match)

    def test_check_sysmon_detects_stopped_and_digest_mismatch(self):
        healer = ServiceHealer(runner=ScriptedRunner([CommandResult(0, STOPPED)]),
                               logger=_logger(), sleep=lambda s: None)
        status = healer.check_sysmon(config_path=str(self.xml), expected_digest='0' * 64)
        self.assertFalse(status.ok)
        self.assertEqual(status.service_state, 'stopped')
        self.assertFalse(status.digest_match)
        self.assertTrue(any('摘要' in problem for problem in status.problems))

    def test_check_sysmon_missing_config(self):
        healer = ServiceHealer(runner=ScriptedRunner([CommandResult(0, RUNNING)]),
                               logger=_logger(), sleep=lambda s: None)
        status = healer.check_sysmon(config_path=str(self.xml) + '.nope')
        self.assertFalse(status.ok)
        self.assertFalse(status.config_exists)

    def test_reapply_requires_token(self):
        runner = ScriptedRunner([])
        healer = ServiceHealer(runner=runner, logger=_logger(), sleep=lambda s: None)
        result = healer.reapply_sysmon_config(str(self.xml))
        self.assertFalse(result.ok)
        self.assertIn(SYSMON_APPLY_TOKEN, result.error)
        self.assertEqual(runner.calls, [], '没有确认令牌时绝不能执行 sysmon64')

    def test_reapply_executes_with_token(self):
        runner = ScriptedRunner([CommandResult(0, 'ok')])
        healer = ServiceHealer(sysmon_exe=r'C:\Windows\Sysmon64.exe', runner=runner,
                               logger=_logger(), sleep=lambda s: None)
        result = healer.reapply_sysmon_config(str(self.xml), confirm=SYSMON_APPLY_TOKEN)
        self.assertTrue(result.ok)
        self.assertEqual(runner.calls, [[r'C:\Windows\Sysmon64.exe', '-c', str(self.xml)]])

    def test_reapply_failure_reported(self):
        runner = ScriptedRunner([CommandResult(1, '', '配置非法')])
        healer = ServiceHealer(runner=runner, logger=_logger(), sleep=lambda s: None)
        result = healer.reapply_sysmon_config(str(self.xml), confirm=SYSMON_APPLY_TOKEN)
        self.assertFalse(result.ok)
        self.assertIn('配置非法', result.error)

    def test_uninstall_requires_token(self):
        runner = ScriptedRunner([])
        healer = ServiceHealer(runner=runner, logger=_logger(), sleep=lambda s: None)
        result = healer.uninstall_sysmon()
        self.assertFalse(result.ok)
        self.assertIn(SYSMON_UNINSTALL_TOKEN, result.error)
        self.assertEqual(runner.calls, [], '没有确认令牌时绝不能卸载 Sysmon（红线 1）')

    def test_uninstall_command_shape_with_token(self):
        runner = ScriptedRunner([CommandResult(0, 'ok')])
        healer = ServiceHealer(sysmon_exe=r'C:\Windows\Sysmon64.exe', runner=runner,
                               logger=_logger(), sleep=lambda s: None)
        result = healer.uninstall_sysmon(confirm=SYSMON_UNINSTALL_TOKEN)
        self.assertTrue(result.ok)
        self.assertEqual(runner.calls, [[r'C:\Windows\Sysmon64.exe', '-u']])


class _FakeHealer:
    def __init__(self, state: str = 'stopped', heal_ok: bool = True) -> None:
        self.state = state
        self.heal_ok = heal_ok
        self.ensured: List[str] = []

    def query_state(self, name: str) -> str:
        return self.state

    def ensure_running(self, name: str, dry_run: bool = False) -> HealResult:
        self.ensured.append(name)
        ok = self.heal_ok
        self.state = 'running' if ok else self.state
        return HealResult(action='start', target=name, ok=ok, executed=True,
                          before='stopped', after=self.state)


class TestWatchdog(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.layout = Layout(repo_root=ROOT, home=Path(self._tmp.name))
        self.layout.ensure_dirs()
        self.config = cfg_mod.default_config(watchdog_interval_seconds=2.0)
        cfg_mod.install_config(self.layout, self.config)
        self.logger = _logger()

    def test_stopped_engine_is_restarted(self):
        healer = _FakeHealer(state='stopped')
        loop = WatchdogLoop(self.layout, self.config, healer=healer, logger=self.logger,
                            sleep=lambda s: None)
        tick = loop.tick()
        self.assertEqual(healer.ensured, ['AegisEngine'])
        self.assertTrue(tick.healed)
        self.assertEqual(tick.action, 'service-restart')
        records = AlertSink(self.layout.alert_path(self.config.alert_file)).read_all()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]['action'], 'service-restart')

    def test_running_engine_is_left_alone(self):
        healer = _FakeHealer(state='running')
        loop = WatchdogLoop(self.layout, self.config, healer=healer, logger=self.logger,
                            sleep=lambda s: None)
        tick = loop.tick()
        self.assertEqual(healer.ensured, [])
        self.assertFalse(tick.healed)
        self.assertFalse(self.layout.alert_path(self.config.alert_file).exists())

    def test_disabled_flag_skips_everything(self):
        self.layout.watchdog_disable_flag.write_text('x', encoding='utf-8')
        healer = _FakeHealer(state='stopped')
        loop = WatchdogLoop(self.layout, self.config, healer=healer, logger=self.logger,
                            sleep=lambda s: None)
        tick = loop.tick()
        self.assertTrue(tick.disabled)
        self.assertEqual(healer.ensured, [])
        self.assertFalse(self.layout.alert_path(self.config.alert_file).exists())

    def test_config_drift_restored_by_watchdog(self):
        cfg_mod.write_config_file(self.layout.config_path,
                                  cfg_mod.default_config(log_level='DEBUG'))
        healer = _FakeHealer(state='running')
        loop = WatchdogLoop(self.layout, self.config, healer=healer, logger=self.logger,
                            sleep=lambda s: None)
        tick = loop.tick()
        self.assertTrue(tick.drift_restored)
        self.assertEqual(cfg_mod.load_config_file(self.layout.config_path), self.config)

    def test_run_stops_after_max_ticks(self):
        healer = _FakeHealer(state='running')
        loop = WatchdogLoop(self.layout, self.config, healer=healer, logger=self.logger,
                            sleep=lambda s: None)
        self.assertEqual(loop.run(max_ticks=3), 3)

    def test_repeated_restarts_open_circuit_and_resume_after_cooldown(self):
        healer = _FakeHealer(state='stopped')
        now = [100.0]
        loop = WatchdogLoop(self.layout, self.config, healer=healer, logger=self.logger,
                            sleep=lambda s: None, clock=lambda: now[0],
                            restart_limit=3, restart_window_seconds=60,
                            restart_cooldown_seconds=120)
        tick = None
        for _ in range(3):
            tick = loop.tick()
            self.assertTrue(tick.healed)
            healer.state = 'stopped'
        self.assertIsNotNone(tick)
        self.assertTrue(tick.circuit_open)
        self.assertEqual(healer.ensured, ['AegisEngine'] * 3)

        skipped = loop.tick()
        self.assertFalse(skipped.healed)
        self.assertEqual(healer.ensured, ['AegisEngine'] * 3)

        now[0] += 121
        resumed = loop.tick()
        self.assertTrue(resumed.healed)
        self.assertEqual(healer.ensured, ['AegisEngine'] * 4)
        self.assertFalse(resumed.circuit_open)

        records = AlertSink(self.layout.alert_path(self.config.alert_file)).read_all()
        actions = [record['action'] for record in records]
        self.assertEqual(actions.count('service-restart'), 4)
        self.assertEqual(actions.count('restart-circuit-open'), 1)
        self.assertEqual(actions.count('restart-circuit-closed'), 1)

    def test_restart_attempts_outside_window_do_not_open_circuit(self):
        healer = _FakeHealer(state='stopped')
        now = [0.0]
        loop = WatchdogLoop(self.layout, self.config, healer=healer, logger=self.logger,
                            sleep=lambda s: None, clock=lambda: now[0],
                            restart_limit=2, restart_window_seconds=60,
                            restart_cooldown_seconds=300)
        first = loop.tick()
        self.assertTrue(first.healed)
        healer.state = 'stopped'
        now[0] = 61.0
        second = loop.tick()
        self.assertTrue(second.healed)
        self.assertFalse(second.circuit_open)
        self.assertEqual(healer.ensured, ['AegisEngine'] * 2)


if __name__ == '__main__':
    unittest.main(verbosity=2)
