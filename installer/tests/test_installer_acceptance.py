# -*- coding: utf-8 -*-
"""installer.acceptance 单测：8 项验收的解析与判定（依赖全部注入）。"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Sequence

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from service import config as cfg_mod  # noqa: E402
from service.paths import Layout  # noqa: E402
from installer import acceptance  # noqa: E402

QC_GOOD = '''
SERVICE_NAME: AegisEngine
        TYPE               : 10  WIN32_OWN_PROCESS
        START_TYPE         : 2   AUTO_START
        ERROR_CONTROL      : 1   NORMAL
        BINARY_PATH_NAME   : "C:\\ProgramData\\Aegis-Immune\\engine\\AegisEngine.exe" "C:\\Ops-wt\\S3\\service\\winservice.py"
        DISPLAY_NAME       : Aegis-Immune Engine
        SERVICE_START_NAME : LocalSystem
'''
QFAILURE_GOOD = '''
SERVICE_NAME: AegisEngine
        RESET_PERIOD (in seconds)    : 86400
        REBOOT_MESSAGE               :
        COMMAND_LINE                 :
        FAILURE_ACTIONS              : RESTART -- Delay = 5000 milliseconds.
                                       RESTART -- Delay = 10000 milliseconds.
                                       RESTART -- Delay = 30000 milliseconds.
'''


def _completed(args: Sequence[str], rc: int = 0, out: str = '', err: str = ''
               ) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(list(args), rc, out, err)


class FakeRunner:
    """按 sc 子命令分派输出的假执行器。"""

    def __init__(self, *, qc: str = QC_GOOD, qfailure: str = QFAILURE_GOOD,
                 tests_rc: int = 0, tests_out: str = 'OK') -> None:
        self.qc = qc
        self.qfailure = qfailure
        self.tests_rc = tests_rc
        self.tests_out = tests_out
        self.calls: List[List[str]] = []

    def __call__(self, args: Sequence[str]) -> subprocess.CompletedProcess:
        self.calls.append(list(args))
        if 'qc' in args:
            return _completed(args, 0, self.qc)
        if 'qfailure' in args:
            return _completed(args, 0, self.qfailure)
        return _completed(args, self.tests_rc, self.tests_out, '')


class FakeHealer:
    def __init__(self, state: str = 'running', problems: Sequence[str] = ()) -> None:
        self.state = state
        self.problems = list(problems)

    def query_state(self, name: str) -> str:
        return self.state

    def check_sysmon(self, *, config_path: str = '', expected_digest: str = '') -> Any:
        class Status:
            def __init__(self, problems: List[str]) -> None:
                self.ok = not problems
                self.problems = problems
                self.service_state = 'running' if not problems else 'stopped'
                self.config_path = config_path
                self.config_exists = True
                self.config_digest = 'a' * 64
                self.expected_digest = expected_digest
                self.digest_match = not problems

            def to_dict(self) -> Dict[str, Any]:
                return {'service_state': self.service_state, 'problems': self.problems,
                        'digest_match': self.digest_match,
                        'config_digest': self.config_digest}

        return Status(self.problems)


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.layout = Layout(repo_root=ROOT, home=Path(self._tmp.name))
        self.layout.ensure_dirs()
        self.config = cfg_mod.default_config(sysmon_config_path=r'C:\Ops\tools\sysmon\aegis-sysmon.xml',
                                             sysmon_config_sha256='a' * 64)
        cfg_mod.install_config(self.layout, self.config)

    def _write_heartbeat(self, *, session_id: Any = 0, age_seconds: float = 1.0,
                         pid: int = None) -> None:
        stamp = (datetime.now() - timedelta(seconds=age_seconds)).strftime('%Y-%m-%dT%H:%M:%S')
        payload = {
            'schema': 'aegis-engine-heartbeat/v1',
            'service': 'AegisEngine',
            'state': 'running',
            'pid': os.getpid() if pid is None else pid,
            'session_id': session_id,
            'stats': {'updated_at': stamp},
        }
        self.layout.heartbeat_path.write_text(json.dumps(payload), encoding='utf-8')


class TestParsers(unittest.TestCase):
    def test_parse_start_type(self):
        self.assertIn('AUTO_START', acceptance.parse_start_type(QC_GOOD))

    def test_parse_start_name(self):
        self.assertIn('LocalSystem', acceptance.parse_start_name(QC_GOOD))

    def test_parse_recovery_delays_english(self):
        self.assertEqual(acceptance.parse_recovery_delays(QFAILURE_GOOD),
                         [5000, 10000, 30000])

    def test_parse_recovery_delays_localized_chinese(self):
        """中文 Windows 的 sc 输出是「重新启动 -- 延迟 = 5000 毫秒」。"""
        text = ('        FAILURE_ACTIONS              : 重新启动 -- 延迟 = 5000 毫秒。\n'
                '                                       重新启动 -- 延迟 = 10000 毫秒。\n')
        self.assertEqual(acceptance.parse_recovery_delays(text), [5000, 10000])

    def test_parse_missing_lines(self):
        self.assertEqual(acceptance.parse_start_type('无'), '')
        self.assertEqual(acceptance.parse_start_name('无'), '')
        self.assertEqual(acceptance.parse_recovery_delays('无'), [])


class TestCheckServiceConfig(unittest.TestCase):
    def test_good_config_passes(self):
        result = acceptance.check_service_config(
            runner=FakeRunner(),
            recovery_reader=lambda name: [5000, 10000, 30000])
        self.assertTrue(result.ok, result.evidence)
        self.assertEqual(result.detail['recovery_delays_ms'], [5000, 10000, 30000])
        self.assertEqual(result.detail['recovery_source'], 'pywin32')

    def test_on_demand_start_fails(self):
        bad = QC_GOOD.replace('2   AUTO_START', '3   DEMAND_START').replace(
            'LocalSystem', 'NT AUTHORITY\\LocalService')
        result = acceptance.check_service_config(
            runner=FakeRunner(qc=bad), recovery_reader=lambda name: [5000])
        self.assertFalse(result.ok)
        self.assertIn('AUTO_START', result.evidence)
        self.assertIn('LocalService', result.evidence)

    def test_slow_recovery_fails(self):
        result = acceptance.check_service_config(
            runner=FakeRunner(), recovery_reader=lambda name: [60000])
        self.assertFalse(result.ok)
        self.assertIn('超过 30s', result.evidence)

    def test_empty_recovery_fails(self):
        result = acceptance.check_service_config(
            runner=FakeRunner(), recovery_reader=lambda name: [])
        self.assertFalse(result.ok)
        self.assertIn('未读到失败恢复动作', result.evidence)

    def test_recovery_reader_failure_falls_back_to_sc_text(self):
        def boom(name: str) -> List[int]:
            raise OSError('pywin32 不可用')

        localized = ('        FAILURE_ACTIONS              : 重新启动 -- 延迟 = 5000 毫秒。\n'
                     '                                       重新启动 -- 延迟 = 30000 毫秒。\n')
        result = acceptance.check_service_config(
            runner=FakeRunner(qfailure=localized), recovery_reader=boom)
        self.assertTrue(result.ok, result.evidence)
        self.assertEqual(result.detail['recovery_delays_ms'], [5000, 30000])
        self.assertIn('sc qfailure', result.detail['recovery_source'])


class TestCheckEngineService(Base):
    def test_healthy_service_passes(self):
        self._write_heartbeat()
        result = acceptance.check_engine_service(self.layout, healer=FakeHealer())
        self.assertTrue(result.ok, result.evidence)
        self.assertEqual(result.detail['session_id'], 0)

    def test_stopped_service_fails(self):
        self._write_heartbeat()
        result = acceptance.check_engine_service(self.layout, healer=FakeHealer('stopped'))
        self.assertFalse(result.ok)
        self.assertIn('stopped', result.evidence)

    def test_stale_heartbeat_fails(self):
        self._write_heartbeat(age_seconds=600)
        result = acceptance.check_engine_service(self.layout, healer=FakeHealer())
        self.assertFalse(result.ok)
        self.assertIn('滞后', result.evidence)

    def test_missing_heartbeat_fails(self):
        result = acceptance.check_engine_service(self.layout, healer=FakeHealer())
        self.assertFalse(result.ok)
        self.assertIn('心跳', result.evidence)

    def test_nonzero_session_fails(self):
        self._write_heartbeat(session_id=1)
        result = acceptance.check_engine_service(self.layout, healer=FakeHealer())
        self.assertFalse(result.ok)
        self.assertIn('session_id=1', result.evidence)


class TestCheckSysmon(Base):
    def test_ok(self):
        result = acceptance.check_sysmon(self.layout, healer=FakeHealer(),
                                         channel_probe=lambda: 1234, config=self.config)
        self.assertTrue(result.ok, result.evidence)
        self.assertEqual(result.detail['max_record_id'], 1234)

    def test_channel_error_fails(self):
        def boom() -> int:
            raise RuntimeError('通道不可读')

        result = acceptance.check_sysmon(self.layout, healer=FakeHealer(),
                                         channel_probe=boom, config=self.config)
        self.assertFalse(result.ok)
        self.assertIn('通道不可读', result.evidence)

    def test_empty_channel_fails(self):
        result = acceptance.check_sysmon(self.layout, healer=FakeHealer(),
                                         channel_probe=lambda: 0, config=self.config)
        self.assertFalse(result.ok)
        self.assertIn('没有任何事件', result.evidence)

    def test_sysmon_problem_fails(self):
        result = acceptance.check_sysmon(self.layout,
                                         healer=FakeHealer(problems=['Sysmon 服务状态为 stopped']),
                                         channel_probe=lambda: 99, config=self.config)
        self.assertFalse(result.ok)


class TestCheckRuleSelftest(Base):
    def test_real_fixture_matches_baseline(self):
        result = acceptance.check_rule_selftest(self.layout)
        self.assertTrue(result.ok, result.evidence)
        self.assertEqual(result.detail['by_rule']['R2'], 3)

    def test_wrong_baseline_fails(self):
        baseline = Path(self._tmp.name) / 'baseline.json'
        baseline.write_text(json.dumps({'events': 41, 'by_rule': {'R1': 999}}), encoding='utf-8')
        result = acceptance.check_rule_selftest(self.layout, baseline=baseline)
        self.assertFalse(result.ok)
        self.assertIn('不一致', result.evidence)

    def test_missing_fixture_fails(self):
        result = acceptance.check_rule_selftest(
            self.layout, fixture=Path(self._tmp.name) / 'nope.xml')
        self.assertFalse(result.ok)
        self.assertIn('缺少文件', result.evidence)


class TestCheckDetection(unittest.TestCase):
    class _Record:
        def __init__(self, event_id: int) -> None:
            class Event:
                pass
            self.event = Event()
            self.event.event_id = event_id

    def test_events_present_passes(self):
        reader = lambda minutes: [self._Record(1), self._Record(1), self._Record(3)]
        result = acceptance.check_detection(reader=reader)
        self.assertTrue(result.ok)
        self.assertEqual(result.detail['count'], 3)
        self.assertEqual(result.detail['by_event_id'], {1: 2, 3: 1})

    def test_no_events_fails(self):
        result = acceptance.check_detection(reader=lambda minutes: [])
        self.assertFalse(result.ok)

    def test_reader_error_fails(self):
        def boom(minutes: int) -> List[Any]:
            raise RuntimeError('通道不可读')

        result = acceptance.check_detection(reader=boom)
        self.assertFalse(result.ok)
        self.assertIn('采集失败', result.evidence)


class TestCheckRegression(unittest.TestCase):
    def test_pass(self):
        result = acceptance.check_regression(runner=FakeRunner(tests_rc=0, tests_out='OK'),
                                             repo_root=ROOT)
        self.assertTrue(result.ok, result.evidence)

    def test_failure(self):
        result = acceptance.check_regression(
            runner=FakeRunner(tests_rc=1, tests_out='FAILED (failures=2)'),
            repo_root=ROOT)
        self.assertFalse(result.ok)
        self.assertIn('rc=1', result.evidence)

    def test_skip_is_marked_skip(self):
        result = acceptance.check_regression(skip=True, repo_root=ROOT)
        self.assertTrue(result.skipped)
        self.assertEqual(result.status, 'SKIP')
        self.assertFalse(result.ok)

    def test_missing_directory_is_problem(self):
        result = acceptance.check_regression(runner=FakeRunner(), repo_root=ROOT,
                                            directories=('no-such-dir',))
        self.assertFalse(result.ok)
        self.assertIn('目录不存在', result.evidence)


class TestCheckConsole(Base):
    def test_listening_passes(self):
        result = acceptance.check_console(self.layout, port_probe=lambda: True)
        self.assertTrue(result.ok)
        self.assertIn('已监听', result.evidence)

    def test_script_present_falls_back(self):
        result = acceptance.check_console(self.layout, port_probe=lambda: False)
        self.assertTrue(result.ok, result.evidence)
        self.assertIn('启动脚本存在', result.evidence)


class TestSbom(unittest.TestCase):
    def _sha(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest().upper()

    def test_verify_clean_and_tampered(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'a.txt').write_text('hello', encoding='utf-8')
            manifest = {'files': [{'path': 'a.txt', 'size': 5,
                                   'sha256': self._sha(root / 'a.txt')}]}
            (root / 'sbom.json').write_text(json.dumps(manifest), encoding='utf-8')
            report = acceptance.verify_sbom(root, list_untracked=False)
            self.assertTrue(report['ok'], report)
            self.assertEqual(report['good'], 1)

            (root / 'a.txt').write_text('changed', encoding='utf-8')
            report = acceptance.verify_sbom(root, list_untracked=False)
            self.assertFalse(report['ok'])
            self.assertEqual(report['tampered'], ['a.txt'])

    def test_missing_file_and_broken_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = {'files': [{'path': 'gone.txt', 'size': 1, 'sha256': 'A' * 64}]}
            (root / 'sbom.json').write_text(json.dumps(manifest), encoding='utf-8')
            report = acceptance.verify_sbom(root, list_untracked=False)
            self.assertFalse(report['ok'])
            self.assertEqual(report['missing'], ['gone.txt'])

            (root / 'sbom.json').write_text('{broken', encoding='utf-8')
            report = acceptance.verify_sbom(root, list_untracked=False)
            self.assertFalse(report['ok'])
            self.assertIn('损坏', report['error'])

    def test_real_repo_sbom_counts_are_consistent(self):
        """对真实仓库复算：分类计数自洽，且与 v1 工具的口径一致。

        注意：本工作副本的 ``sbom.json`` 停留在基线提交（v1 工具同样报 213 项
        「篡改」），因此这里断言的是**实现一致性**而不是「篡改数为 0」。
        """
        report = acceptance.verify_sbom(ROOT, list_untracked=False)
        self.assertEqual(report['error'], '')
        manifest = json.loads((ROOT / 'sbom.json').read_text(encoding='utf-8-sig'))
        total = len(manifest['files'])
        self.assertEqual(report['good'] + len(report['tampered'])
                         + len(report['missing']), total)
        self.assertEqual(report['missing'], [])
        # 每个「篡改」项都必须真的对不上清单里的摘要
        entries = {entry['path']: entry['sha256'].upper() for entry in manifest['files']}
        for rel in report['tampered'][:10]:
            self.assertNotEqual(acceptance.file_sha256(ROOT / rel), entries[rel], rel)


class TestRunAcceptance(Base):
    def _clean_sbom(self) -> Dict[str, Any]:
        """注入一份干净的 SBOM 结果（真实仓库的 sbom.json 早于 S1/S2/S4，见上面说明）。"""
        return {'ok': True, 'good': 175, 'tampered': [], 'missing': [],
                'added': ['service/__init__.py'], 'error': ''}

    def test_all_eight_checks_pass_with_injected_probes(self):
        self._write_heartbeat()
        self.layout.watchdog_disable_flag.unlink(missing_ok=True)
        report = acceptance.run_acceptance(
            self.layout,
            healer=FakeHealer(),
            channel_probe=lambda: 4321,
            reader=lambda minutes: [TestCheckDetection._Record(1)],
            port_probe=lambda: True,
            runner=FakeRunner(),
            config=self.config,
            sbom_report=self._clean_sbom(),
            recovery_reader=lambda name: [5000, 10000, 30000],
        )
        self.assertEqual(len(report.checks), 8)
        self.assertEqual([check.name for check in report.checks],
                         list(acceptance.CHECK_NAMES))
        self.assertEqual(report.verdict, 'PASS',
                         '\n'.join(check.evidence for check in report.checks))
        self.assertIn('Aegis-Immune v2 安装验收报告', report.to_markdown())

    def test_dirty_sbom_makes_verdict_fail(self):
        self._write_heartbeat()
        dirty = {'ok': False, 'good': 1, 'tampered': ['a.txt'], 'missing': [],
                 'added': [], 'error': ''}
        report = acceptance.run_acceptance(
            self.layout, healer=FakeHealer(), channel_probe=lambda: 1,
            reader=lambda minutes: [TestCheckDetection._Record(1)],
            port_probe=lambda: True, runner=FakeRunner(), config=self.config,
            sbom_report=dirty,
            recovery_reader=lambda name: [5000, 10000, 30000])
        self.assertEqual(report.verdict, 'FAIL')
        self.assertIn('篡改 1', [check.evidence for check in report.checks
                                 if check.name == 'SBOM 完整性'][0])

    def test_skip_tests_makes_verdict_incomplete(self):
        self._write_heartbeat()
        report = acceptance.run_acceptance(
            self.layout, skip_tests=True, healer=FakeHealer(),
            channel_probe=lambda: 4321,
            reader=lambda minutes: [TestCheckDetection._Record(1)],
            port_probe=lambda: True, runner=FakeRunner(), config=self.config,
            sbom_report=self._clean_sbom(),
            recovery_reader=lambda name: [5000, 10000, 30000])
        self.assertEqual(report.verdict, 'INCOMPLETE')
        self.assertEqual(len(report.skipped), 1)

    def test_report_written_to_disk(self):
        self._write_heartbeat()
        report = acceptance.run_acceptance(
            self.layout, healer=FakeHealer(), channel_probe=lambda: 1,
            reader=lambda minutes: [TestCheckDetection._Record(1)],
            port_probe=lambda: True, runner=FakeRunner(), config=self.config,
            sbom_report=self._clean_sbom(),
            recovery_reader=lambda name: [5000, 10000, 30000])
        target = Path(self._tmp.name) / 'report.md'
        acceptance.write_report(report, target)
        self.assertTrue(target.is_file())
        self.assertTrue(target.with_suffix('.json').is_file())
        self.assertIn('安装验收报告', target.read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
