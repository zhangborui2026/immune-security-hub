# -*- coding: utf-8 -*-
"""installer.runtime / installer.services 单测：宿主构建的纯函数 + 服务编排（假后端）。"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from installer import runtime, services
from service import ENGINE_SERVICE_NAME, WATCHDOG_SERVICE_NAME
from service.paths import Layout


class TestRuntimeHelpers(unittest.TestCase):
    def test_pth_text_contains_stdlib_and_site(self):
        text = runtime.build_pth_text(Path(r'C:\Tools\Miniconda3'))
        lines = text.strip().splitlines()
        self.assertIn(r'C:\Tools\Miniconda3\Lib', lines)
        self.assertIn(r'C:\Tools\Miniconda3\DLLs', lines)
        self.assertEqual(lines[-1], 'import site')
        self.assertTrue(any('site-packages' in line for line in lines))

    def test_versioned_dlls_match_interpreter(self):
        major, minor = sys.version_info.major, sys.version_info.minor
        dll, pth = runtime.python_versioned_dlls(Path(sys.executable))
        self.assertEqual(dll, 'python%d%d.dll' % (major, minor))
        self.assertEqual(pth, 'python%d%d._pth' % (major, minor))

    def test_smoke_test_requires_existing_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = Layout(repo_root=ROOT, home=Path(tmp))
            with self.assertRaises(runtime.HostBuildError):
                runtime.smoke_test(layout)

    def test_cleanup_host_removes_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = Layout(repo_root=ROOT, home=Path(tmp))
            layout.engine_dir.mkdir(parents=True)
            (layout.engine_dir / 'AegisEngine.exe').write_text('x', encoding='utf-8')
            (layout.engine_dir / 'sub').mkdir()
            removed = runtime.cleanup_host(layout)
            self.assertIn('AegisEngine.exe', removed)
            self.assertIn('sub', removed)
            self.assertFalse(layout.engine_dir.exists())

    def test_cleanup_host_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = Layout(repo_root=ROOT, home=Path(tmp))
            self.assertEqual(runtime.cleanup_host(layout), [])

    def test_build_host_rejects_missing_interpreter(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = Layout(repo_root=ROOT, home=Path(tmp))
            with self.assertRaises(runtime.HostBuildError):
                runtime.build_host(layout, Path(tmp) / 'nope.exe')


class FakeBackend:
    """记录调用的假服务后端（不需要管理员、不碰 SCM）。"""

    def __init__(self, *, states: Optional[Dict[str, str]] = None,
                 running_after_start: bool = True) -> None:
        self.states: Dict[str, str] = dict(states or {})
        self.calls: List[Any] = []
        self.running_after_start = running_after_start

    def exists(self, name: str) -> bool:
        return self.states.get(name, 'missing') != 'missing'

    def query_state(self, name: str) -> str:
        return self.states.get(name, 'missing')

    def install(self, spec: services.ServiceSpec, layout: Layout) -> None:
        self.calls.append(('install', spec.name))
        if not spec.exe_path(layout).is_file():
            raise services.ServiceError('宿主不存在：%s' % spec.exe_path(layout))
        self.states[spec.name] = 'stopped'

    def update(self, spec: services.ServiceSpec, layout: Layout) -> None:
        self.calls.append(('update', spec.name))

    def set_recovery(self, name: str, delays_ms: Any = services.RECOVERY_DELAYS_MS,
                     reset_seconds: int = services.RECOVERY_RESET_SECONDS) -> None:
        self.calls.append(('recovery', name))

    def start(self, name: str) -> None:
        self.calls.append(('start', name))
        self.states[name] = 'running' if self.running_after_start else 'stopped'

    def stop(self, name: str) -> None:
        self.calls.append(('stop', name))
        self.states[name] = 'stopped'

    def delete(self, name: str) -> None:
        self.calls.append(('delete', name))
        self.states[name] = 'missing'


class TestSpecs(unittest.TestCase):
    def test_specs_use_expected_names_and_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = Layout(repo_root=ROOT, home=Path(tmp))
            engine, watchdog = services.specs(layout)
            self.assertEqual(engine.name, ENGINE_SERVICE_NAME)
            self.assertEqual(watchdog.name, WATCHDOG_SERVICE_NAME)
            self.assertTrue(engine.entry_path(layout).is_file())
            self.assertTrue(watchdog.entry_path(layout).is_file())
            self.assertEqual(engine.class_string, 'service.winservice.AegisEngineService')
            self.assertEqual(watchdog.class_string,
                             'service.watchdog_service.AegisWatchdogService')
            self.assertEqual(engine.exe_path(layout).name, 'AegisEngine.exe')
            self.assertEqual(watchdog.exe_path(layout).name, 'AegisWatchdog.exe')

    def test_recovery_delays_are_second_level(self):
        self.assertEqual(services.RECOVERY_DELAYS_MS, (1000, 2000, 5000))
        self.assertTrue(all(delay <= 30000 for delay in services.RECOVERY_DELAYS_MS))
        self.assertEqual(len(services.RECOVERY_DELAYS_MS), 3)


class TestServiceOrchestration(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.layout = Layout(repo_root=ROOT, home=Path(self._tmp.name))
        self.layout.ensure_dirs()
        self.layout.engine_exe.write_text('fake host', encoding='utf-8')
        self.layout.watchdog_exe.write_text('fake watchdog host', encoding='utf-8')

    def test_register_fresh_services(self):
        backend = FakeBackend()
        actions = services.register_services(self.layout, backend)
        self.assertEqual([call[0] for call in backend.calls],
                         ['install', 'recovery', 'install', 'recovery'])
        self.assertEqual([call[1] for call in backend.calls],
                         [ENGINE_SERVICE_NAME, ENGINE_SERVICE_NAME,
                          WATCHDOG_SERVICE_NAME, WATCHDOG_SERVICE_NAME])
        self.assertTrue(all(action.ok for action in actions))

    def test_register_existing_service_updates(self):
        backend = FakeBackend(states={ENGINE_SERVICE_NAME: 'running',
                                      WATCHDOG_SERVICE_NAME: 'running'})
        services.register_services(self.layout, backend)
        self.assertEqual([call[0] for call in backend.calls],
                         ['update', 'recovery', 'update', 'recovery'])

    def test_register_without_host_fails_loudly(self):
        self.layout.engine_exe.unlink()
        with self.assertRaises(services.ServiceError):
            services.register_services(self.layout, FakeBackend())

    def test_start_order_engine_then_watchdog(self):
        backend = FakeBackend(states={ENGINE_SERVICE_NAME: 'stopped',
                                      WATCHDOG_SERVICE_NAME: 'stopped'})
        actions = services.start_services(self.layout, backend)
        self.assertEqual([call[1] for call in backend.calls if call[0] == 'start'],
                         [ENGINE_SERVICE_NAME, WATCHDOG_SERVICE_NAME])
        self.assertTrue(all(action.ok for action in actions))

    def test_start_failure_raises(self):
        backend = FakeBackend(states={ENGINE_SERVICE_NAME: 'stopped',
                                      WATCHDOG_SERVICE_NAME: 'stopped'},
                              running_after_start=False)
        with self.assertRaises(services.ServiceError):
            services.start_services(self.layout, backend)

    def test_remove_order_watchdog_then_engine(self):
        backend = FakeBackend(states={ENGINE_SERVICE_NAME: 'running',
                                      WATCHDOG_SERVICE_NAME: 'running'})
        actions = services.remove_services(self.layout, backend)
        self.assertEqual([call[1] for call in backend.calls if call[0] == 'delete'],
                         [WATCHDOG_SERVICE_NAME, ENGINE_SERVICE_NAME])
        self.assertTrue(all(action.ok for action in actions))

    def test_remove_when_absent_is_noop(self):
        backend = FakeBackend()
        actions = services.remove_services(self.layout, backend)
        self.assertEqual(backend.calls, [])
        self.assertTrue(all(action.ok and not action.executed for action in actions))

    def test_remove_failure_raises(self):
        class StuckBackend(FakeBackend):
            def delete(self, name: str) -> None:
                self.calls.append(('delete', name))

        with self.assertRaises(services.ServiceError):
            services.remove_services(self.layout, StuckBackend(
                states={ENGINE_SERVICE_NAME: 'running', WATCHDOG_SERVICE_NAME: 'running'}))


if __name__ == '__main__':
    unittest.main(verbosity=2)
