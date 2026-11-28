# -*- coding: utf-8 -*-
"""S13 · 引擎接线回归：``Engine._is_suppressed`` 必须走 v1 ``Test-ImmuneSuppressed`` 语义。

S10 接入的是 ``core.policy.is_tolerated``（= ``Test-ImmuneTolerance``），它对
``powershell`` / ``pwsh`` 会按进程名整体放行；v1 规则引擎实际用的是
``Test-ImmuneSuppressed``（``Sysmon-Collector.ps1`` 第 152-182 行）。本文件从
``Engine._handle`` 入口验证接线，而不是只测适配器函数本身。

复用 ``test_service_pipeline`` 的假后端（临时 home / 假采集流 / 假自愈器），
不触碰真实服务、事件日志或白名单。
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from service.engine import EngineStats  # noqa: E402
from service.tests.test_service_pipeline import (  # noqa: E402
    PipelineBase,
    _event,
    _hit,
)

STD_X64 = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
FOREIGN_PS = r'D:\Tools\Portable\powershell.exe'
PWSH = r'C:\Program Files\PowerShell\7\pwsh.exe'
DSH_PREFIX = 'C:\\Users\\Administrator\\.dsh\\'


class S13SuppressionBase(PipelineBase):
    def _tol(self, *, names=(), hard=(), prefixes=(), cmds=()) -> str:
        """按 ``Tolerance`` 的真实 JSON 结构写一份临时白名单，返回路径。"""
        return self._write_tolerance({'categories': {'s13': {
            'processNames': list(names),
            'hardPaths': list(hard),
            'pathPrefixes': list(prefixes),
            'cmdlinePatterns': list(cmds),
        }}})


class TestEngineSuppressionSemantics(S13SuppressionBase):
    def test_non_standard_powershell_not_suppressed_end_to_end(self) -> None:
        """v1 关键修正：非标准路径 powershell + 进程名/命令行都命中 → 仍不压制。"""
        self.tolerance_path = self._tol(
            names=['powershell'], cmds=['*C:\\Ops\\*.ps1*'])
        event = _event(image=FOREIGN_PS,
                       command_line=r'powershell -File C:\Ops\computer\Guardian.ps1')
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator)
        engine._handle(event, EngineStats())
        evaluator.assert_called_once()
        self.assertEqual(engine._counters.suppressed, 0)
        self.assertEqual(len(self._alerts()), 1)

    def test_standard_powershell_managed_cmdline_is_suppressed(self) -> None:
        self.tolerance_path = self._tol(cmds=['*C:\\Ops\\computer\\*.ps1*'])
        event = _event(image=STD_X64,
                       command_line=r'powershell.exe -NoProfile -File C:\Ops\computer\Guardian.ps1')
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator)
        engine._handle(event, EngineStats())
        evaluator.assert_not_called()
        self.assertEqual(engine._counters.suppressed, 1)
        self.assertEqual(self._alerts(), [])

    def test_standard_powershell_unmatched_cmdline_not_suppressed(self) -> None:
        """标准路径 + 进程名命中，但命令行不匹配 → 走规则引擎。"""
        self.tolerance_path = self._tol(
            names=['powershell'], cmds=['*C:\\Ops\\computer\\*.ps1*'])
        event = _event(image=STD_X64, command_line='powershell.exe -Command Get-Process')
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator)
        engine._handle(event, EngineStats())
        evaluator.assert_called_once()
        self.assertEqual(engine._counters.suppressed, 0)

    def test_trusted_dsh_prefix_suppresses_non_standard_powershell(self) -> None:
        """PS 第 165-167 行：受信宿主目录前缀优先，非标准路径也放行。"""
        self.tolerance_path = self._tol(prefixes=[DSH_PREFIX])
        event = _event(image=DSH_PREFIX + 'runtime\\powershell.exe',
                       command_line='powershell.exe -Command Get-Process')
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator)
        engine._handle(event, EngineStats())
        evaluator.assert_not_called()
        self.assertEqual(engine._counters.suppressed, 1)

    def test_pwsh_non_standard_not_suppressed_end_to_end(self) -> None:
        self.tolerance_path = self._tol(
            names=['pwsh'], cmds=['*C:\\Ops\\*.ps1*'])
        event = _event(image=PWSH, command_line=r'pwsh -File C:\Ops\computer\Guardian.ps1')
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator)
        engine._handle(event, EngineStats())
        evaluator.assert_called_once()
        self.assertEqual(engine._counters.suppressed, 0)

    def test_strong_r2_still_bypasses_whitelist_for_powershell(self) -> None:
        """A 段（S10）不动：高置信 R2 优先于白名单，标准路径 + 命令行命中也不压制。"""
        self.tolerance_path = self._tol(cmds=['*C:\\Ops\\computer\\*.ps1*'])
        event = _event(image=STD_X64,
                       command_line=(r'powershell.exe -enc SQBFAFgA '
                                     r'-File C:\Ops\computer\Guardian.ps1'))
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator)
        engine._handle(event, EngineStats())
        evaluator.assert_called_once()
        self.assertEqual(engine._counters.suppressed, 0)
        self.assertEqual(len(self._alerts()), 1)

    def test_non_powershell_process_name_still_suppressed(self) -> None:
        """非 PowerShell 分支不受影响：进程名命中即压制整条事件。"""
        self.tolerance_path = self._tol(names=['notepad'])
        event = _event(image=r'C:\Windows\System32\notepad.exe', command_line='notepad.exe')
        evaluator = mock.Mock(return_value=[_hit()])
        engine = self._engine(evaluator=evaluator)
        engine._handle(event, EngineStats())
        evaluator.assert_not_called()
        self.assertEqual(engine._counters.suppressed, 1)


if __name__ == '__main__':  # pragma: no cover
    unittest.main()
