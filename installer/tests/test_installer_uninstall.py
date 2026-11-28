# -*- coding: utf-8 -*-
"""installer.install / uninstall / tasks / probe_session0 单测。

全部依赖注入：假服务后端、假任务执行器、假自愈器；**不注册任何真实服务、
不创建任何真实计划任务、不触碰本机 Sysmon**。
"""
from __future__ import annotations

import json
import logging
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from installer import install as install_mod
from installer import probe_session0, runtime, tasks
from installer import uninstall as uninstall_mod
from service import ENGINE_SERVICE_NAME, WATCHDOG_SERVICE_NAME
from service import config as cfg_mod
from service.paths import Layout
from service.selfheal import HealResult


def _logger() -> logging.Logger:
    logger = logging.getLogger('test.installer')
    logger.handlers = [logging.NullHandler()]
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    return logger


def _completed(args: Sequence[str], rc: int = 0, out: str = '', err: str = ''
               ) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(list(args), rc, out, err)


class FakeBackend:
    """假服务后端：记录调用，不碰 SCM。"""

    def __init__(self, states: Optional[Dict[str, str]] = None) -> None:
        self.states: Dict[str, str] = dict(states or {})
        self.calls: List[Any] = []

    def exists(self, name: str) -> bool:
        return self.states.get(name, 'missing') != 'missing'

    def query_state(self, name: str) -> str:
        return self.states.get(name, 'missing')

    def install(self, spec: Any, layout: Layout) -> None:
        self.calls.append(('install', spec.name))
        self.states[spec.name] = 'stopped'

    def update(self, spec: Any, layout: Layout) -> None:
        self.calls.append(('update', spec.name))

    def set_recovery(self, name: str, delays_ms: Any = None, reset_seconds: int = 0) -> None:
        self.calls.append(('recovery', name))

    def start(self, name: str) -> None:
        self.calls.append(('start', name))
        self.states[name] = 'running'

    def stop(self, name: str) -> None:
        self.calls.append(('stop', name))
        self.states[name] = 'stopped'

    def delete(self, name: str) -> None:
        self.calls.append(('delete', name))
        self.states[name] = 'missing'


class FakeTaskRunner:
    """假计划任务执行器：按 PowerShell 脚本内容区分「枚举」与「删除」。"""

    def __init__(self, names: Optional[Sequence[str]] = None) -> None:
        self.names = list(names or [])
        self.calls: List[Any] = []

    def __call__(self, args: Sequence[str], env: Optional[Dict[str, str]] = None
                 ) -> subprocess.CompletedProcess:
        self.calls.append((list(args), dict(env or {})))
        if args[0] == 'schtasks.exe':
            # S17：实现改为 schtasks.exe；fake 按同一协议应答（首列带前导反斜杠）。
            verb = args[1]
            if verb == '/query':
                return _completed(args, 0, '\n'.join(
                    '"\\%s","Ready","N/A"' % name for name in self.names))
            if verb == '/delete':
                target = args[args.index('/tn') + 1] if '/tn' in args else ''
                self.names = [name for name in self.names if name != target]
                return _completed(args, 0, '')
            return _completed(args, 1, '', 'unexpected verb')
        script = args[-1]
        if 'Select-Object -ExpandProperty TaskName' in script:
            return _completed(args, 0, '\n'.join(self.names))
        if 'Unregister-ScheduledTask' in script:
            target = (env or {}).get('AEGIS_TASK_NAME')
            self.names = [name for name in self.names if name != target]
            return _completed(args, 0, '')
        return _completed(args, 1, '', 'unexpected script')


class FakeSchtasksRunner:
    """假 schtasks + PowerShell：用于 Session 0 探针。

    ``on_run`` 在 ``schtasks /run`` 被调用时触发，用来模拟「SYSTEM 任务真的跑起来，
    引擎因此写了一条告警」。
    """

    def __init__(self, *, create_rc: int = 0, run_rc: int = 0, delete_rc: int = 0,
                 tasks: Optional[Sequence[str]] = None,
                 on_run: Optional[Any] = None) -> None:
        self.create_rc = create_rc
        self.run_rc = run_rc
        self.delete_rc = delete_rc
        self.names = list(tasks or [])
        self.on_run = on_run
        self.calls: List[Any] = []

    def __call__(self, args: Sequence[str], env: Optional[Dict[str, str]] = None
                 ) -> subprocess.CompletedProcess:
        self.calls.append((list(args), dict(env or {})))
        if args[0] == 'schtasks.exe':
            verb = args[1]
            if verb == '/create':
                return _completed(args, self.create_rc, '')
            if verb == '/run':
                if self.on_run is not None and self.run_rc == 0:
                    self.on_run()
                return _completed(args, self.run_rc)
            if verb == '/delete':
                target = args[args.index('/tn') + 1] if '/tn' in args else ''
                self.names = [name for name in self.names if name != target]
                return _completed(args, self.delete_rc)
            if verb == '/query':
                # S17：tasks.list_own_tasks 已改为 schtasks 查询。
                return _completed(args, 0, '\n'.join(
                    '"\\%s","Ready","N/A"' % name for name in self.names))
            return _completed(args, 1, '', 'unexpected verb')
        script = args[-1]
        if 'Select-Object -ExpandProperty TaskName' in script:
            return _completed(args, 0, '\n'.join(self.names))
        return _completed(args, 1, '', 'unexpected script')


class FakeHealer:
    """假自愈器（卸载/探针用）。"""

    def __init__(self, sysmon_state: str = 'running', uninstall_ok: bool = True) -> None:
        self.sysmon_state = sysmon_state
        self.uninstall_ok = uninstall_ok
        self.uninstall_calls: List[str] = []

    def query_state(self, name: str) -> str:
        return self.sysmon_state if name == 'Sysmon64' else 'unknown'

    def uninstall_sysmon(self, *, confirm: str = '') -> HealResult:
        self.uninstall_calls.append(confirm)
        return HealResult(action='sysmon-uninstall', ok=self.uninstall_ok,
                          executed=True, error='' if self.uninstall_ok else '令牌缺失')


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.layout = Layout(repo_root=ROOT, home=Path(self._tmp.name))
        self.layout.ensure_dirs()
        self.config = cfg_mod.default_config()
        cfg_mod.install_config(self.layout, self.config)


class TestTaskHelpers(unittest.TestCase):
    def test_refuses_non_own_task(self):
        with self.assertRaises(ValueError):
            tasks.delete_own_task('AegisGuardian', runner=FakeTaskRunner())

    def test_cleanup_deletes_only_own_tasks(self):
        runner = FakeTaskRunner(names=['AegisV2R2Probe', 'AegisV2Foo'])
        actions = tasks.cleanup_own_tasks(runner=runner)
        self.assertEqual([action.name for action in actions],
                         ['AegisV2R2Probe', 'AegisV2Foo'])
        deleted = [args[args.index('/tn') + 1] for args, _ in runner.calls
                   if args[0] == 'schtasks.exe' and args[1] == '/delete']
        self.assertEqual(deleted, ['AegisV2R2Probe', 'AegisV2Foo'])
        self.assertEqual(runner.names, [])

    def test_list_filters_foreign_names(self):
        runner = FakeTaskRunner(names=['AegisV2A', 'SomethingElse'])
        # 枚举脚本只会返回前缀匹配项；这里模拟 PowerShell 输出多一行的情况
        self.assertEqual(tasks.list_own_tasks(runner=runner), ['AegisV2A'])

    def test_list_failure_raises(self):
        def boom(args: Sequence[str], env: Optional[Dict[str, str]] = None
                 ) -> subprocess.CompletedProcess:
            return _completed(args, 1, '', '拒绝访问')

        with self.assertRaises(RuntimeError):
            tasks.list_own_tasks(runner=boom)


class TestInstall(Base):
    def _fake_build(self) -> runtime.HostBuild:
        return runtime.HostBuild(python_exe='python.exe',
                                 engine_exe=str(self.layout.engine_exe),
                                 watchdog_exe=str(self.layout.watchdog_exe),
                                 pth_path=str(self.layout.python_pth),
                                 dlls=['python313.dll', 'zlib.dll'],
                                 python_version='3.13.11',
                                 built_at='2026-11-28T00:00:00',
                                 smoke_stdout='host-ok 3.13.11 python.exe')

    def test_install_registers_and_starts_services(self):
        backend = FakeBackend()
        with mock.patch.object(install_mod, 'is_admin', return_value=True), \
             mock.patch.object(install_mod.runtime, 'build_host',
                               return_value=self._fake_build()), \
             mock.patch.object(install_mod.runtime, 'run_entry_version',
                               return_value=_completed(['x'], 0, 'Aegis-Immune v1.4.8')):
            result = install_mod.install(self.layout, backend=backend, logger=_logger())
        self.assertTrue(result.ok, result.errors)
        self.assertTrue(self.layout.config_path.is_file())
        self.assertTrue(self.layout.baseline_path.is_file())
        self.assertEqual([call[1] for call in backend.calls if call[0] == 'start'],
                         [ENGINE_SERVICE_NAME, WATCHDOG_SERVICE_NAME])
        self.assertEqual(result.steps[-1].name, 'verify')
        self.assertTrue(result.steps[-1].ok)

    def test_install_without_admin_refuses(self):
        with mock.patch.object(install_mod, 'is_admin', return_value=False):
            result = install_mod.install(self.layout, backend=FakeBackend(), logger=_logger())
        self.assertFalse(result.ok)
        self.assertEqual(result.steps[0].name, 'admin')
        self.assertFalse(result.steps[0].ok)
        self.assertIn('管理员', ' '.join(result.errors))

    def test_install_host_failure_stops_early(self):
        with mock.patch.object(install_mod, 'is_admin', return_value=True), \
             mock.patch.object(install_mod.runtime, 'build_host',
                               side_effect=runtime.HostBuildError('缺少 DLL')):
            result = install_mod.install(self.layout, backend=FakeBackend(), logger=_logger())
        self.assertFalse(result.ok)
        self.assertIn('宿主构建失败', ' '.join(result.errors))

    def test_install_is_idempotent_for_config(self):
        backend = FakeBackend()
        with mock.patch.object(install_mod, 'is_admin', return_value=True), \
             mock.patch.object(install_mod.runtime, 'build_host',
                               return_value=self._fake_build()), \
             mock.patch.object(install_mod.runtime, 'run_entry_version',
                               return_value=_completed(['x'], 0, 'v')):
            first = install_mod.install(self.layout, backend=backend, logger=_logger())
            digest_before = first.config['digest']
            second = install_mod.install(self.layout, backend=backend, logger=_logger())
        self.assertTrue(first.ok and second.ok)
        self.assertEqual(second.config['digest'], digest_before)
        config_step = next(step for step in second.steps if step.name == 'config')
        self.assertIn('保留已有配置', config_step.detail)

    def test_broken_config_is_backed_up(self):
        self.layout.config_path.write_text('{broken', encoding='utf-8')
        config = install_mod.build_install_config(self.layout, logger=_logger())
        self.assertTrue(self.layout.config_path.with_suffix('.json.broken').is_file())
        self.assertEqual(len(config.to_dict()), len(cfg_mod.default_config().to_dict()))


class TestUninstall(Base):
    def _prepare(self) -> FakeBackend:
        self.layout.engine_exe.write_text('host', encoding='utf-8')
        return FakeBackend(states={ENGINE_SERVICE_NAME: 'running',
                                   WATCHDOG_SERVICE_NAME: 'running'})

    def test_default_uninstall_keeps_sysmon_and_data(self):
        backend = self._prepare()
        healer = FakeHealer()
        with mock.patch.object(uninstall_mod, 'is_admin', return_value=True):
            result = uninstall_mod.uninstall(
                self.layout, backend=backend, task_runner=FakeTaskRunner(),
                healer=healer, logger=_logger())
        self.assertTrue(result.ok, result.errors)
        sysmon_steps = [step for step in result.steps if step.name == 'sysmon-uninstall']
        self.assertEqual(len(sysmon_steps), 1)
        self.assertTrue(sysmon_steps[0].skipped)
        self.assertFalse(sysmon_steps[0].executed)
        self.assertEqual(healer.uninstall_calls, [], '默认绝不能卸载 Sysmon（红线 1）')
        self.assertTrue(self.layout.home.is_dir(), '默认保留数据目录')
        self.assertFalse(self.layout.engine_dir.exists(), '宿主目录应被删除')
        self.assertEqual(result.final_state['services'],
                         {ENGINE_SERVICE_NAME: 'missing', WATCHDOG_SERVICE_NAME: 'missing'})
        self.assertEqual(result.final_state['sysmon64'], 'running')
        deleted = [call[1] for call in backend.calls if call[0] == 'delete']
        self.assertEqual(deleted, [WATCHDOG_SERVICE_NAME, ENGINE_SERVICE_NAME])

    def test_remove_data_deletes_home(self):
        backend = self._prepare()
        with mock.patch.object(uninstall_mod, 'is_admin', return_value=True):
            result = uninstall_mod.uninstall(
                self.layout, remove_data=True, backend=backend,
                task_runner=FakeTaskRunner(), healer=FakeHealer(), logger=_logger())
        self.assertTrue(result.ok, result.errors)
        self.assertFalse(self.layout.home.exists())
        steps = {step.name: step for step in result.steps}
        self.assertIn('已删除数据目录', steps['data-cleanup'].detail)

    def test_dry_run_changes_nothing(self):
        backend = self._prepare()
        with mock.patch.object(uninstall_mod, 'is_admin', return_value=True):
            result = uninstall_mod.uninstall(
                self.layout, dry_run=True, backend=backend,
                task_runner=FakeTaskRunner(), healer=FakeHealer(), logger=_logger())
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(backend.calls, [], '干跑不得调用服务后端')
        self.assertTrue(self.layout.engine_exe.is_file())

    def test_dry_run_never_deletes_own_tasks(self):
        """S17 安全修复：dry-run 只读枚举，不得发出任何 /delete。"""
        backend = self._prepare()
        runner = FakeTaskRunner(names=['AegisV2KeepMe'])
        with mock.patch.object(uninstall_mod, 'is_admin', return_value=True):
            result = uninstall_mod.uninstall(
                self.layout, dry_run=True, backend=backend,
                task_runner=runner, healer=FakeHealer(), logger=_logger())
        self.assertTrue(result.ok, result.errors)
        verbs = [args[1] for args, _ in runner.calls if args[0] == 'schtasks.exe']
        self.assertNotIn('/delete', verbs, '干跑绝不能删除计划任务')
        self.assertEqual(verbs, ['/query'], '干跑只允许只读枚举')
        self.assertEqual(runner.names, ['AegisV2KeepMe'], '任务必须原样保留')
        step = next(s for s in result.steps if s.name == 'task-cleanup')
        self.assertFalse(step.executed)
        self.assertIn('干跑：将删除本体系计划任务 1 个', step.detail)
        self.assertIn('AegisV2KeepMe', step.detail)

    def test_sysmon_removal_requires_token(self):
        backend = self._prepare()
        healer = FakeHealer(uninstall_ok=False)
        with mock.patch.object(uninstall_mod, 'is_admin', return_value=True):
            result = uninstall_mod.uninstall(
                self.layout, remove_sysmon=True, backend=backend,
                task_runner=FakeTaskRunner(), healer=healer, logger=_logger())
        self.assertEqual(healer.uninstall_calls, [''], '无令牌不得执行 sysmon64 -u')
        self.assertFalse(result.ok)

    def test_sysmon_removal_with_token(self):
        backend = self._prepare()
        healer = FakeHealer()
        with mock.patch.object(uninstall_mod, 'is_admin', return_value=True):
            result = uninstall_mod.uninstall(
                self.layout, remove_sysmon=True, confirm_sysmon='REMOVE-SYSMON',
                backend=backend, task_runner=FakeTaskRunner(), healer=healer,
                logger=_logger())
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(healer.uninstall_calls, ['REMOVE-SYSMON'])

    def test_cleans_own_tasks_only(self):
        backend = self._prepare()
        task_runner = FakeTaskRunner(names=['AegisV2R2Probe'])
        with mock.patch.object(uninstall_mod, 'is_admin', return_value=True):
            result = uninstall_mod.uninstall(
                self.layout, backend=backend, task_runner=task_runner,
                healer=FakeHealer(), logger=_logger())
        self.assertTrue(result.ok, result.errors)
        cleaned = [args[args.index('/tn') + 1] for args, _ in task_runner.calls
                   if args[0] == 'schtasks.exe' and args[1] == '/delete']
        self.assertEqual(cleaned, ['AegisV2R2Probe'])

    def test_sysmon_not_running_fails_final_check(self):
        backend = self._prepare()
        with mock.patch.object(uninstall_mod, 'is_admin', return_value=True):
            result = uninstall_mod.uninstall(
                self.layout, backend=backend, task_runner=FakeTaskRunner(),
                healer=FakeHealer(sysmon_state='stopped'), logger=_logger())
        self.assertFalse(result.ok)
        self.assertIn('sysmon-still-running', ' '.join(result.errors))


class TestProbeSession0(Base):
    def _alert_path(self) -> Path:
        return self.layout.alert_path(self.config.alert_file)

    def _write_alert(self, *, rule: str = 'R2', command_line: str | None = None,
                     session_id: int = 0, kind: str = 'detection',
                     image: str = r'C:\Windows\System32\cmd.exe',
                     user: str = 'NT AUTHORITY\\SYSTEM',
                     record_id: int = 2347000) -> None:
        record = {
            'kind': kind,
            'rule': rule,
            'command_line': command_line if command_line is not None
            else ('cmd.exe /c echo -enc %s' % probe_session0.PROBE_MARKER),
            'image': image,
            'user': user,
            'session_id': session_id,
            'record_id': record_id,
            'source': 'aegis-engine',
        }
        path = self._alert_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, 'a', encoding='utf-8') as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + '\n')

    def test_probe_finds_alert_and_deletes_task(self):
        runner = FakeSchtasksRunner(on_run=self._write_alert)
        result = probe_session0.probe_session0(
            self.layout, timeout=1.0, runner=runner, sleep=lambda s: None,
            alert_path=self._alert_path())
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.alert['rule'], 'R2')
        self.assertEqual(result.alert['user'], 'NT AUTHORITY\\SYSTEM')
        verbs = [args[1] for args, _ in runner.calls if args[0] == 'schtasks.exe']
        # S17 起清理后复核改走 schtasks /query（不再是对 PowerShell 的调用）。
        self.assertEqual(verbs[:3], ['/create', '/run', '/delete'])
        self.assertEqual(verbs[3:], ['/query'])
        created = next(args for args, _ in runner.calls if args[0] == 'schtasks.exe')
        self.assertIn('/ru', created)
        self.assertEqual(created[created.index('/ru') + 1], 'SYSTEM')
        self.assertNotIn('/rl', created, '不得使用 /rl HIGHEST')
        self.assertIn('echo', ' '.join(created))

    def test_probe_without_alert_reports_error(self):
        runner = FakeSchtasksRunner()
        result = probe_session0.probe_session0(
            self.layout, timeout=0.2, runner=runner, sleep=lambda s: None,
            alert_path=self._alert_path())
        self.assertFalse(result.ok)
        self.assertTrue(result.task_deleted, '失败时也必须删除探针任务')
        self.assertTrue(any('未在告警文件中找到' in error for error in result.errors))

    def test_probe_create_failure_reports_error(self):
        runner = FakeSchtasksRunner(create_rc=1)
        result = probe_session0.probe_session0(
            self.layout, timeout=0.2, runner=runner, sleep=lambda s: None,
            alert_path=self._alert_path())
        self.assertFalse(result.ok)
        self.assertFalse(result.created)
        self.assertTrue(any('创建探针任务失败' in error for error in result.errors))

    def test_probe_reports_leftover_tasks(self):
        self._write_alert()
        runner = FakeSchtasksRunner(tasks=['AegisV2SomethingElse'])
        result = probe_session0.probe_session0(
            self.layout, timeout=1.0, runner=runner, sleep=lambda s: None,
            alert_path=self._alert_path())
        self.assertFalse(result.ok)
        self.assertFalse(result.task_list_clean)

    def test_find_probe_alert_filters_other_records(self):
        records = [
            {'kind': 'selfheal', 'action': 'config-rollback'},
            {'kind': 'detection', 'rule': 'R1', 'command_line': 'cmd -enc X',
             'image': r'C:\Windows\System32\cmd.exe', 'user': 'SYSTEM'},
            {'kind': 'detection', 'rule': 'R2', 'command_line': 'other -enc Y',
             'image': r'C:\Windows\System32\cmd.exe', 'user': 'SYSTEM'},
            # 创建探针任务时 schtasks 自己也带 -enc，不能被当成 SYSTEM 执行事件
            {'kind': 'detection', 'rule': 'R2',
             'command_line': 'schtasks.exe /create /tr "cmd.exe /c echo -enc %s"' % probe_session0.PROBE_MARKER,
             'image': r'C:\Windows\System32\schtasks.exe', 'user': 'Administrator'},
            # 管理员手工跑同样的命令也不能算（不是 SYSTEM 任务）
            {'kind': 'detection', 'rule': 'R2',
             'command_line': 'cmd.exe /c echo -enc %s' % probe_session0.PROBE_MARKER,
             'image': r'C:\Windows\System32\cmd.exe', 'user': r'PC\Administrator'},
        ]
        self.assertIsNone(probe_session0.find_probe_alert(records))
        records.append({'kind': 'detection', 'rule': 'R2',
                        'command_line': 'cmd.exe /c echo -enc %s' % probe_session0.PROBE_MARKER,
                        'image': r'C:\Windows\System32\cmd.exe',
                        'user': 'NT AUTHORITY\\SYSTEM',
                        'record_id': 100})
        found = probe_session0.find_probe_alert(records)
        self.assertIsNotNone(found)
        self.assertIn('SYSTEM', found['user'])
        # 历史记录（record_id 小于本轮下限）不算
        self.assertIsNone(probe_session0.find_probe_alert(records, min_record_id=101))
        self.assertIsNotNone(probe_session0.find_probe_alert(records, min_record_id=100))

    def test_probe_action_is_benign_echo(self):
        self.assertIn('echo', probe_session0.PROBE_ACTION)
        self.assertNotIn('powershell', probe_session0.PROBE_ACTION.lower())
        self.assertTrue(probe_session0.PROBE_TASK_NAME.startswith(tasks.OWN_TASK_PREFIX))


if __name__ == '__main__':
    unittest.main(verbosity=2)
