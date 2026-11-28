# -*- coding: utf-8 -*-
"""S10 告警链路单测：免疫耐受压制 + 速率限制（全部假后端，不碰真机服务）。

对齐 v1 ``computer/Sysmon-Collector.ps1``：

* 耐受压制 —— ``Invoke-RuleEngine`` 第 487-503 行；
* 速率限制 —— ``Test-RateLimited`` 第 585-632 行 + ``Write-Alert`` 第 633-641 行；
* 白名单轮询 —— ``Invoke-Follow`` 第 761 行（2 秒 × 30 ≈ 60 秒）。

其中「engine 必须经过 service.policy_adapter」用 ``unittest.mock`` 监视，链路被摘掉时立即变红。
"""
from __future__ import annotations

import json
import logging
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collector.models import NormalizedEvent  # noqa: E402
from collector.sysmon import CollectedEvent  # noqa: E402
from core import policy  # noqa: E402
from core.rules_win import RuleHit  # noqa: E402
from service import config as cfg_mod  # noqa: E402
from service import policy_adapter  # noqa: E402
from service.alerts import Alert, AlertCounters, AlertSink  # noqa: E402
from service.engine import (RATE_SUMMARY_DETAIL, RATE_SUMMARY_RULE_SUFFIX,  # noqa: E402
                            TOLERANCE_REFRESH_SECONDS, Engine, EngineStats,
                            RateLimiter, rate_key, read_heartbeat)
from service.paths import Layout  # noqa: E402


def _logger() -> logging.Logger:
    logger = logging.getLogger('test.service.pipeline')
    logger.handlers = [logging.NullHandler()]
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    return logger


class ManualClock:
    """可手动推进的假单调时钟（限速窗口/刷新周期用）。"""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = float(now)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


def _event(*, image: str = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
           command_line: str = 'powershell.exe -NoProfile',
           parent_image: str = '', target_filename: str = '', image_loaded: str = '',
           event_id: int = 1) -> CollectedEvent:
    """构造一条采集事件（只填本卡链路需要的字段）。"""
    return CollectedEvent(record_id=7, event=NormalizedEvent(
        time_created=datetime(2026, 11, 28, 12, 0, 0),
        event_id=event_id,
        image=image,
        command_line=command_line,
        cmd_scan=command_line,
        parent_image=parent_image,
        target_filename=target_filename,
        image_loaded=image_loaded,
        user='NT AUTHORITY\\SYSTEM',
    ))


def _hit(rule: str = 'R2', rule_name: str = '编码命令', level: str = 'high') -> RuleHit:
    return RuleHit(rule=rule, rule_name=rule_name, level=level,
                   technique='T1059.001', detail='测试命中')


class _FakeHealer:
    """假 Sysmon 检查器：自检永远 OK，绝不触碰真实服务。"""

    def check_sysmon(self, *, config_path: str = '', expected_digest: str = '') -> Any:
        class Status:
            ok = True
            problems: List[str] = []

        return Status()


class PipelineBase(unittest.TestCase):
    """临时 home + 临时白名单（真实仓库路径为 ``repo_root`` 只用于布局）。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.layout = Layout(repo_root=ROOT, home=Path(self._tmp.name))
        self.layout.ensure_dirs()
        self.config = cfg_mod.default_config(poll_seconds=0.5, heartbeat_seconds=1.0,
                                             self_check_seconds=5.0)
        cfg_mod.install_config(self.layout, self.config)
        self.logger = _logger()
        self.clock = ManualClock()
        self.tolerance_path = self._write_tolerance(
            {'categories': {'devTools': {'processNames': ['Code', 'cmd']}}})

    # ------------------------------------------------------------ 工具
    def _write_tolerance(self, data: Dict[str, Any], name: str = 'immune-tolerance.json') -> str:
        path = Path(self._tmp.name) / name
        path.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
        return str(path)

    def _engine(self, *, evaluator: Any = None, tolerance_path: Optional[str] = None,
                tolerance_enabled: bool = True, events: Optional[List[Any]] = None,
                clock: Optional[ManualClock] = None) -> Engine:
        if evaluator is None:
            evaluator = lambda collected: [_hit()]  # noqa: E731
        stream = events if events is not None else []
        return Engine(
            self.layout, self.config, logger=self.logger,
            healer=_FakeHealer(),
            stream_factory=lambda stop: iter(stream),
            evaluator=evaluator, clock=clock or self.clock,
            session_id=0, tolerance_enabled=tolerance_enabled,
            tolerance_path=self.tolerance_path if tolerance_path is None else tolerance_path,
        )

    def _alerts(self) -> List[Dict[str, Any]]:
        path = self.layout.alert_path(self.config.alert_file)
        if not path.exists():
            return []
        return AlertSink(path).read_all()


# ======================================================================
# A. 免疫耐受压制（PS Invoke-RuleEngine 第 487-503 行）
# ======================================================================

class TestToleranceSuppression(PipelineBase):
    def test_null_immunity_does_not_suppress(self) -> None:
        """``$null`` 免疫（等价回放口径）→ 不压制，也不得去查适配器。"""
        event = _event(image=r'C:\Program Files\Microsoft VS Code\Code.exe',
                       command_line='Code.exe --disable-gpu')
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator, tolerance_enabled=False)
        with mock.patch.object(policy_adapter, 'is_suppressed',
                               wraps=policy_adapter.is_suppressed) as spy:
            engine._handle(event, EngineStats())
        evaluator.assert_called_once()
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(engine._counters.suppressed, 0)
        self.assertEqual(len(self._alerts()), 1)

    def test_whitelisted_process_is_suppressed_whole_event(self) -> None:
        """普通白名单命中：整条事件丢弃（不跑规则、不落告警），suppressed++。"""
        event = _event(image=r'C:\Program Files\Microsoft VS Code\Code.exe',
                       command_line='Code.exe --disable-gpu')
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator)
        engine._handle(event, EngineStats())
        evaluator.assert_not_called()
        self.assertEqual(engine._counters.suppressed, 1)
        self.assertEqual(self._alerts(), [])

    def test_strong_r2_is_not_suppressed_even_when_whitelisted(self) -> None:
        """高置信 R2 优先于白名单：cmd 在白名单，但 ``-enc`` 仍必须告警。"""
        event = _event(image=r'C:\Windows\System32\cmd.exe',
                       command_line='cmd /c powershell -enc SQBFAFgA')
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator)
        engine._handle(event, EngineStats())
        evaluator.assert_called_once()
        self.assertEqual(engine._counters.suppressed, 0)
        records = self._alerts()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]['rule'], 'R2')

    def test_weak_r2_hidden_window_alone_is_still_suppressed(self) -> None:
        """``-w hidden`` 不是强指示（PS R2StrongPattern），白名单可压制。"""
        event = _event(image=r'C:\Windows\System32\cmd.exe',
                       command_line=r'cmd /c powershell -w hidden -File C:\Ops\tools\x.ps1')
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator)
        engine._handle(event, EngineStats())
        evaluator.assert_not_called()
        self.assertEqual(engine._counters.suppressed, 1)

    def test_non_script_host_does_not_get_r2_priority(self) -> None:
        """R2 优先只对脚本宿主生效（PS 第 491-495 行），普通进程仍按白名单压制。"""
        self.tolerance_path = self._write_tolerance(
            {'categories': {'devTools': {'processNames': ['notepad']}}})
        event = _event(image=r'C:\Windows\System32\notepad.exe',
                       command_line='notepad.exe -enc not-a-real-payload')
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator)
        engine._handle(event, EngineStats())
        evaluator.assert_not_called()
        self.assertEqual(engine._counters.suppressed, 1)

    def test_path_and_command_line_whitelist_are_honored(self) -> None:
        """白名单的路径前缀与命令行模式同样生效（经 S13 适配器 = Test-ImmuneSuppressed）。"""
        self.tolerance_path = self._write_tolerance({'categories': {
            'devTools': {
                'pathPrefixes': ['D:\\Work\\'],
                'cmdlinePatterns': ['*C:\\Ops\\*.ps1*'],
            }}})
        engine = self._engine()
        by_path = _event(image=r'D:\Work\build\tool.exe', command_line='tool.exe')
        by_cmd = _event(image=r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
                        command_line=r'powershell -File C:\Ops\computer\Guardian.ps1')
        engine._handle(by_path, EngineStats())
        engine._handle(by_cmd, EngineStats())
        self.assertEqual(engine._counters.suppressed, 2)
        self.assertEqual(self._alerts(), [])


class TestToleranceLoading(PipelineBase):
    def test_first_load_missing_degrades_to_empty_without_suppression(self) -> None:
        """PS Get-ImmuneTolerance 降级口径：缺失 → 空表继续检测（不压制）。"""
        missing = str(Path(self._tmp.name) / 'no-such-tolerance.json')
        event = _event(image=r'C:\Program Files\Microsoft VS Code\Code.exe',
                       command_line='Code.exe --disable-gpu')
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator, tolerance_path=missing)
        engine._handle(event, EngineStats())
        self.assertIsNotNone(engine._tolerance)
        self.assertEqual(engine._tolerance.status, 'missing')
        evaluator.assert_called_once()
        self.assertEqual(engine._counters.suppressed, 0)

    def test_refresh_reloads_changed_file(self) -> None:
        engine = self._engine()
        engine._ensure_tolerance()
        first = engine._tolerance
        self.assertIsNotNone(first)
        self.assertEqual(first.status, 'ok')
        self.tolerance_path = self._write_tolerance(
            {'categories': {'devTools': {'processNames': ['Code', 'cmd', 'notepad']}}})
        engine._tolerance_path = self.tolerance_path
        engine._load_tolerance()
        self.assertIsNot(engine._tolerance, first)
        self.assertTrue(policy.is_tolerated(engine._tolerance, process_name='notepad'))

    def test_refresh_failure_keeps_previous_whitelist(self) -> None:
        """刷新失败保留上一份，绝不静默变成空白名单。"""
        engine = self._engine()
        engine._ensure_tolerance()
        previous = engine._tolerance
        self.assertIsNotNone(previous)

        bad = Path(self._tmp.name) / 'immune-tolerance.json'
        bad.write_text('{not json', encoding='utf-8')
        engine._load_tolerance()
        self.assertIs(engine._tolerance, previous, '损坏时必须保留上一份')

        engine._tolerance_path = str(Path(self._tmp.name) / 'gone.json')
        engine._load_tolerance()
        self.assertIs(engine._tolerance, previous, '缺失时必须保留上一份')

    def test_run_refreshes_tolerance_after_interval(self) -> None:
        """run() 启动加载一次，之后按 ``TOLERANCE_REFRESH_SECONDS``（60s）周期刷新。"""
        self.assertEqual(TOLERANCE_REFRESH_SECONDS, 60.0)
        clock = ManualClock(1000.0)

        def evaluator(collected: Any) -> List[RuleHit]:
            clock.advance(TOLERANCE_REFRESH_SECONDS + 1.0)
            return []

        engine = Engine(
            self.layout, self.config, logger=self.logger, healer=_FakeHealer(),
            stream_factory=lambda stop: iter([_event()]), evaluator=evaluator,
            clock=clock, session_id=0, tolerance_path=self.tolerance_path,
        )
        with mock.patch.object(engine, '_load_tolerance',
                               wraps=engine._load_tolerance) as spy:
            engine.run(max_events=1)
        self.assertGreaterEqual(spy.call_count, 2,
                                '启动加载 1 次 + 到期刷新 1 次以上')


# ======================================================================
# B. 速率限制（PS Test-RateLimited 第 585-632 行）
# ======================================================================

class TestRateLimiterSemantics(unittest.TestCase):
    @staticmethod
    def _alert(level: str = 'high', rule: str = 'R5',
               image: str = r'C:\Windows\System32\a.exe') -> Alert:
        return Alert(kind='detection', rule=rule, rule_name='规则', level=level, image=image)

    def test_eleventh_hit_emits_summary_and_twelfth_is_muted(self) -> None:
        limiter = RateLimiter()
        alert = self._alert()
        now = 0.0
        for _ in range(10):
            decision = limiter.check(alert, parent=r'C:\p.exe', now=now)
            self.assertFalse(decision.limited)
            self.assertFalse(decision.mute)
            self.assertIsNone(decision.summary)
            now += 1.0

        summary = limiter.check(alert, parent=r'C:\p.exe', now=now)
        self.assertTrue(summary.limited, '第 11 次（> 10）必须触发限速')
        self.assertFalse(summary.mute)
        self.assertIsNotNone(summary.summary)
        self.assertEqual(summary.summary.level, 'low')
        self.assertEqual(summary.summary.rule_name, '规则' + RATE_SUMMARY_RULE_SUFFIX)
        self.assertEqual(summary.summary.rule_name, '规则（已进入静默模式）')
        self.assertEqual(summary.summary.detail, RATE_SUMMARY_DETAIL)
        self.assertEqual(summary.summary.detail,
                         '同一维度 5 分钟内命中超过 10 次，判定为正常开发行为，转入静默')

        muted = limiter.check(alert, parent=r'C:\p.exe', now=now + 1.0)
        self.assertTrue(muted.limited)
        self.assertTrue(muted.mute, '同 key 摘要之后必须永久静默（v1 RateMuted 从不重置）')
        self.assertIsNone(muted.summary)

    def test_low_level_does_not_participate(self) -> None:
        limiter = RateLimiter()
        alert = self._alert(level='low')
        for i in range(50):
            decision = limiter.check(alert, parent=r'C:\p.exe', now=float(i))
            self.assertFalse(decision.limited)
            self.assertFalse(decision.mute)
        self.assertEqual(limiter._buckets, {}, 'low 级别不应进入限速桶')

    def test_window_slides_after_five_minutes(self) -> None:
        limiter = RateLimiter()
        alert = self._alert()
        for i in range(10):
            limiter.check(alert, parent='p', now=float(i))
        # 恰好 300 秒仍在窗口内（PS 是 -gt，不是 -ge）→ 第 11 次触发
        self.assertTrue(limiter.check(alert, parent='p', now=300.0).limited)

        for i in range(10):
            limiter.check(alert, parent='q', now=float(i))
        # 310 秒后旧记录（0..9 秒）全部超过 5 分钟 → 滑窗剔除，本次只算第 1 次
        decision = limiter.check(alert, parent='q', now=310.0)
        self.assertFalse(decision.limited, '超过 5 分钟的旧记录必须被剔除')
        self.assertEqual(len(limiter._buckets['R5|parent:q']), 1)

    def test_dimension_priority_parent_target_dir_then_image(self) -> None:
        alert = self._alert(rule='R5', image=r'C:\a.exe')
        self.assertEqual(rate_key(alert, parent=r'C:\p.exe', target=r'C:\d\f.bin'),
                         r'R5|parent:C:\p.exe')
        self.assertEqual(rate_key(alert, target=r'C:\d\f.bin'), r'R5|dir:C:\d')
        self.assertEqual(rate_key(alert, target='f.bin'), 'R5|target:f.bin')
        self.assertEqual(rate_key(alert), r'R5|image:C:\a.exe')

    def test_counters_expose_suppressed_and_rate_limited(self) -> None:
        counters = AlertCounters()
        counters.add(Alert(kind='detection'))
        counters.note_suppressed()
        counters.note_rate_limited()
        self.assertEqual(counters.to_dict(), {
            'detection': 1, 'selfheal': 0, 'suppressed': 1, 'rate_limited': 1})


# ======================================================================
# C. 链路接线：engine 必须经过 S13 免疫耐受适配器 + 计数器进心跳
# ======================================================================

class TestPolicyWiring(PipelineBase):
    def test_engine_consults_policy_on_every_event(self) -> None:
        events = [_event(event_id=1), _event(event_id=2), _event(event_id=3)]
        engine = self._engine(evaluator=lambda collected: [], events=events)
        with mock.patch.object(policy_adapter, 'is_suppressed',
                               wraps=policy_adapter.is_suppressed) as spy:
            stats = engine.run(max_events=3)
        self.assertEqual(stats.events, 3)
        self.assertEqual(spy.call_count, 3,
                         '每个事件都必须经过 service.policy_adapter.is_suppressed'
                         '（链路被摘掉即变红）')

    def test_suppressed_alert_never_reaches_sink(self) -> None:
        events = [_event(image=r'C:\Program Files\Microsoft VS Code\Code.exe',
                         command_line='Code.exe --disable-gpu')]
        engine = self._engine(evaluator=lambda collected: [_hit()], events=events)
        stats = engine.run(max_events=1)
        self.assertEqual(stats.events, 1)
        self.assertEqual(self._alerts(), [])
        heartbeat = read_heartbeat(self.layout)
        assert heartbeat is not None
        self.assertEqual(heartbeat['alerts']['suppressed'], 1)
        self.assertEqual(heartbeat['alerts']['detection'], 0)


class TestPipelineIntegration(PipelineBase):
    def test_heartbeat_reports_suppressed_and_rate_limited(self) -> None:
        events = [_event(image=r'C:\Windows\System32\cmd.exe',
                         command_line='cmd /c dir', event_id=1)]
        events += [_event(image=r'C:\Windows\System32\notepad.exe',
                          command_line='notepad.exe f.txt', event_id=10 + i)
                   for i in range(12)]
        engine = self._engine(evaluator=lambda collected: [_hit()], events=events)
        stats = engine.run(max_events=len(events))
        self.assertEqual(stats.events, 13)

        records = self._alerts()
        self.assertEqual(len(records), 11, '前 10 条 + 第 11 条摘要；第 12 条静默')
        summary = records[-1]
        self.assertEqual(summary['level'], 'low')
        self.assertEqual(summary['rule_name'], '编码命令（已进入静默模式）')
        self.assertEqual(summary['detail'], RATE_SUMMARY_DETAIL)

        heartbeat = read_heartbeat(self.layout)
        assert heartbeat is not None
        counters = heartbeat['alerts']
        self.assertEqual(counters['detection'], 11)
        self.assertEqual(counters['selfheal'], 0)
        self.assertEqual(counters['suppressed'], 1)
        self.assertEqual(counters['rate_limited'], 2)


if __name__ == '__main__':
    unittest.main(verbosity=2)
