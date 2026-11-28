# -*- coding: utf-8 -*-
"""S13 · 免疫耐受语义适配器单测。

逐条对齐 v1 ``computer/Sysmon-Collector.ps1``：

* ``Test-CmdlinePatternMatch``    第 115-129 行；
* ``Test-StandardPowerShellPath`` 第 131-137 行；
* ``Test-ImmuneSuppressed``       第 152-182 行。

核心回归点：``powershell`` / ``pwsh`` **不得**按进程名整体放行——这是 v1
2026-11-14 修正的「自白名单冲突」（PS 第 103-113 行注释）。
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.models import Tolerance  # noqa: E402
from service.policy_adapter import (  # noqa: E402
    cmdline_pattern_match,
    is_standard_powershell_path,
    is_suppressed,
)

STD_X64 = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
STD_X86 = r'C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
FOREIGN_PS = r'D:\Tools\Portable\powershell.exe'
DSH_PREFIX = 'C:\\Users\\Administrator\\.dsh\\'


def _tol(*, process_names=(), hard_paths=(), path_prefixes=(),
         cmdline_patterns=()) -> Tolerance:
    """构造一份白名单（走 ``Tolerance`` 真实解析路径，不手搓内部集合）。"""
    return Tolerance(
        {'categories': {'test': {
            'processNames': list(process_names),
            'hardPaths': list(hard_paths),
            'pathPrefixes': list(path_prefixes),
            'cmdlinePatterns': list(cmdline_patterns),
        }}},
        source='tests/test_s13_policy_adapter.py', status='ok')


def _ev(image: str, command_line: str = '') -> SimpleNamespace:
    return SimpleNamespace(image=image, command_line=command_line)


# ======================================================================
# A. Test-StandardPowerShellPath（PS 第 131-137 行）
# ======================================================================

class TestStandardPowerShellPath(unittest.TestCase):
    def test_both_standard_paths_are_accepted(self) -> None:
        self.assertTrue(is_standard_powershell_path(STD_X64))
        self.assertTrue(is_standard_powershell_path(STD_X86))

    def test_comparison_is_case_insensitive(self) -> None:
        self.assertTrue(is_standard_powershell_path(STD_X64.upper()))
        self.assertTrue(is_standard_powershell_path(
            r'c:\windows\system32\windowspowershell\v1.0\POWERSHELL.EXE'))

    def test_non_standard_paths_are_rejected(self) -> None:
        for image in (
                FOREIGN_PS,
                r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell2.exe',
                r'C:\Program Files\PowerShell\7\pwsh.exe',
                r'C:\Windows\System32\powershell.exe',
                STD_X64 + '.bak',      # 整串比较，不是前缀
                STD_X64 + ' ',
        ):
            self.assertFalse(is_standard_powershell_path(image), image)

    def test_empty_or_whitespace_is_false(self) -> None:
        for image in ('', '   ', '\t', None):
            self.assertFalse(is_standard_powershell_path(image), repr(image))


# ======================================================================
# B. PowerShell 分支（PS 第 163-172 行）
# ======================================================================

class TestPowerShellBranch(unittest.TestCase):
    def test_non_standard_powershell_is_never_suppressed_by_process_name(self) -> None:
        """v1 关键修正点：非标准路径的 powershell 即使进程名/命令行都命中也不放行。"""
        tolerance = _tol(process_names=['powershell'],
                         cmdline_patterns=['*C:\\Ops\\*.ps1*'])
        event = _ev(FOREIGN_PS, r'powershell -File C:\Ops\computer\Guardian.ps1')
        self.assertFalse(is_suppressed(event, tolerance))

    def test_standard_powershell_with_managed_cmdline_is_suppressed(self) -> None:
        tolerance = _tol(cmdline_patterns=['*C:\\Ops\\computer\\*.ps1*'])
        event = _ev(STD_X64,
                    r'powershell.exe -NoProfile -File C:\Ops\computer\Guardian.ps1')
        self.assertTrue(is_suppressed(event, tolerance))

    def test_standard_powershell_without_cmdline_match_is_not_suppressed(self) -> None:
        """标准路径 + 进程名命中，但命令行不匹配任何模式 → 不压制。"""
        tolerance = _tol(process_names=['powershell'],
                         cmdline_patterns=['*C:\\Ops\\computer\\*.ps1*'])
        event = _ev(STD_X64, 'powershell.exe -Command Get-Process')
        self.assertFalse(is_suppressed(event, tolerance))

    def test_trusted_host_prefix_wins_before_standard_path_check(self) -> None:
        """PS 第 165-167 行：受信宿主目录优先于标准路径判定。"""
        tolerance = _tol(path_prefixes=[DSH_PREFIX],
                         cmdline_patterns=['*C:\\Ops\\*.ps1*'])
        event = _ev(DSH_PREFIX + 'runtime\\powershell.exe',
                    'powershell.exe -Command Get-Process')
        self.assertTrue(is_suppressed(event, tolerance))

    def test_hard_paths_are_used_as_prefixes_in_suppression(self) -> None:
        """``$Immune.paths`` = HardPaths + PathPrefixes，二者都按 StartsWith 使用。"""
        tolerance = _tol(hard_paths=[STD_X64])
        self.assertTrue(is_suppressed(_ev(STD_X64, 'powershell.exe'), tolerance))
        self.assertTrue(is_suppressed(_ev(STD_X64 + '.bak', 'powershell.exe'), tolerance))

    def test_pwsh_variants_behave_like_powershell(self) -> None:
        """pwsh 同样走 PowerShell 特殊分支：非标准路径不按进程名放行。"""
        tolerance = _tol(process_names=['pwsh'],
                         cmdline_patterns=['*C:\\Ops\\*.ps1*'])
        for image in (r'C:\Program Files\PowerShell\7\pwsh.exe',
                      r'c:\program files\powershell\7\PWSH.EXE',
                      'C:/Program Files/PowerShell/7/Pwsh.ExE',
                      r'D:\Tools\pwsh.exe'):
            event = _ev(image, r'pwsh -File C:\Ops\computer\Guardian.ps1')
            self.assertFalse(is_suppressed(event, tolerance), image)

    def test_pwsh_under_trusted_prefix_is_suppressed(self) -> None:
        tolerance = _tol(path_prefixes=[DSH_PREFIX])
        self.assertTrue(is_suppressed(_ev(DSH_PREFIX + 'pwsh.exe', 'pwsh -c 1'),
                                      tolerance))

    def test_pwsh_is_never_a_standard_path(self) -> None:
        """``Test-StandardPowerShellPath`` 只认 powershell.exe，pwsh 不是标准路径。"""
        tolerance = _tol(cmdline_patterns=['*'])
        self.assertFalse(is_suppressed(
            _ev(r'C:\Windows\System32\WindowsPowerShell\v1.0\pwsh.exe', 'pwsh -File x'),
            tolerance))

    def test_empty_image_uses_non_powershell_branch(self) -> None:
        tolerance = _tol(process_names=['powershell'],
                         cmdline_patterns=['*Guardian.ps1*'])
        self.assertFalse(is_suppressed(_ev(''), tolerance))
        self.assertTrue(is_suppressed(
            _ev('', r'powershell -File C:\Ops\computer\Guardian.ps1'), tolerance))

    def test_null_tolerance_is_not_suppressed(self) -> None:
        event = _ev(STD_X64, r'powershell -File C:\Ops\computer\Guardian.ps1')
        self.assertFalse(is_suppressed(event, None))


# ======================================================================
# C. 非 PowerShell 分支（PS 第 174-181 行）
# ======================================================================

class TestNonPowerShellBranch(unittest.TestCase):
    def test_process_name_hit_suppresses(self) -> None:
        tolerance = _tol(process_names=['cmd'])
        self.assertTrue(is_suppressed(_ev(r'C:\Windows\System32\cmd.exe', 'cmd /c dir'),
                                      tolerance))
        self.assertTrue(is_suppressed(_ev(r'D:\Tools\CMD.EXE', 'cmd /c dir'),
                                      tolerance))

    def test_path_prefix_hit_suppresses(self) -> None:
        tolerance = _tol(path_prefixes=['D:\\Work\\'])
        self.assertTrue(is_suppressed(_ev(r'D:\Work\build\tool.exe', 'tool'), tolerance))

    def test_command_line_hit_suppresses(self) -> None:
        tolerance = _tol(cmdline_patterns=['*C:\\Ops\\tools\\*.ps1*'])
        self.assertTrue(is_suppressed(
            _ev(r'C:\Windows\System32\notepad.exe',
                r'notepad -File C:\Ops\tools\x.ps1'), tolerance))

    def test_no_rule_hit_is_not_suppressed(self) -> None:
        tolerance = _tol(process_names=['cmd'], path_prefixes=['D:\\Work\\'],
                         cmdline_patterns=['*C:\\Ops\\*.ps1*'])
        self.assertFalse(is_suppressed(
            _ev(r'C:\Windows\System32\notepad.exe', 'notepad'), tolerance))

    def test_cmd_and_mshta_are_not_subject_to_powershell_constraints(self) -> None:
        """cmd/mshta 走非 PowerShell 分支：非标准路径 + 进程名命中即压制。"""
        tolerance = _tol(process_names=['cmd', 'mshta'])
        for image in (r'D:\Tools\cmd.exe', r'D:\Tools\mshta.exe'):
            self.assertTrue(is_suppressed(_ev(image, 'anything'), tolerance), image)

    def test_uses_display_commandline_not_cmd_scan(self) -> None:
        """PS 白名单用 ``$Event.CommandLine``（展示/截断字段），不是 ``CmdScan``。"""
        event = SimpleNamespace(image=r'C:\Windows\System32\notepad.exe',
                                command_line='notepad',
                                cmd_scan=r'notepad -File C:\Ops\tools\x.ps1')
        tolerance = _tol(cmdline_patterns=['*C:\\Ops\\*.ps1*'])
        self.assertFalse(is_suppressed(event, tolerance))


# ======================================================================
# D. Test-CmdlinePatternMatch（PS 第 115-129 行）——与 fnmatch 的口径差异
# ======================================================================

class TestCmdlinePatternMatch(unittest.TestCase):
    def test_empty_or_whitespace_commandline_is_false(self) -> None:
        for text in ('', '   ', '\t '):
            self.assertFalse(cmdline_pattern_match(text, ['*', '.*']), repr(text))

    def test_wildcard_is_anchored(self) -> None:
        """含 '*' → WildcardPattern，整串匹配；不是 fnmatch 的锚定？fnmatch 也锚定，
        但 PS 的 'abc' 正则分支才是子串搜索（见下）。"""
        self.assertTrue(cmdline_pattern_match('ABC', ['abc*']))
        self.assertFalse(cmdline_pattern_match('xxabcxx', ['abc*']))
        self.assertTrue(cmdline_pattern_match(
            r'powershell -File C:\Ops\x.ps1', ['*C:\\Ops\\*.ps1*']))

    def test_no_asterisk_pattern_is_regex_search_case_insensitive(self) -> None:
        """不含 '*' → 走 .NET 正则（-match）：非锚定子串 + 忽略大小写。"""
        self.assertTrue(cmdline_pattern_match('xxABCxx', ['abc']))
        self.assertTrue(cmdline_pattern_match(
            r'powershell -File "C:\Ops\x.ps1"', [r'-File\s+"?C:\\Ops\\']))
        self.assertFalse(cmdline_pattern_match('C:/Ops/x.ps1', [r'C:\\Ops\\']))

    def test_bang_and_caret_are_not_negation_in_wildcards(self) -> None:
        """fnmatch 的 ``[!x]`` 是取反；PowerShell WildcardPattern 里 ``!``/``^`` 是普通字符。"""
        self.assertTrue(cmdline_pattern_match('!bc', ['*[!x]bc*']))
        self.assertTrue(cmdline_pattern_match('xbc', ['*[!x]bc*']))
        self.assertFalse(cmdline_pattern_match('abc', ['*[!x]bc*']))
        self.assertTrue(cmdline_pattern_match('^', ['*[^a]*']))
        self.assertTrue(cmdline_pattern_match('a', ['*[^a]*']))
        self.assertFalse(cmdline_pattern_match('b', ['*[^a]*']))

    def test_ranges_and_literal_brackets(self) -> None:
        self.assertTrue(cmdline_pattern_match('bx', ['*[a-c]x*']))
        self.assertFalse(cmdline_pattern_match('dx', ['*[a-c]x*']))
        self.assertTrue(cmdline_pattern_match('a]b', ['*[]]*']))
        self.assertFalse(cmdline_pattern_match('ab', ['*[]]*']))
        self.assertTrue(cmdline_pattern_match('a[b', ['*[[]*']))

    def test_question_mark_matches_exactly_one_char(self) -> None:
        self.assertTrue(cmdline_pattern_match('abc', ['a?c*']))
        self.assertFalse(cmdline_pattern_match('ac', ['a?c*']))
        self.assertFalse(cmdline_pattern_match('abbc', ['a?c*']))

    def test_backtick_escapes_wildcard_meta(self) -> None:
        """PowerShell 转义用反引号（``[[]`` 那套是 fnmatch 的口径）。"""
        self.assertTrue(cmdline_pattern_match('a*c', ['a`*c']))
        self.assertFalse(cmdline_pattern_match('abc', ['a`*c']))
        self.assertTrue(cmdline_pattern_match('a?c', ['a`?c*']))
        self.assertFalse(cmdline_pattern_match('abc', ['a`?c*']))

    def test_single_string_pattern_is_accepted(self) -> None:
        """PS ``@($Patterns)`` 会把单个字符串包成数组。"""
        self.assertTrue(cmdline_pattern_match(r'C:\Ops\x', r'*C:\Ops\*'))

    def test_empty_pattern_entries_are_skipped(self) -> None:
        self.assertFalse(cmdline_pattern_match('abc', ['', None, 0]))
        self.assertTrue(cmdline_pattern_match('abc', ['', '*abc*']))

    def test_invalid_pattern_is_treated_as_no_match(self) -> None:
        """v1 对非法通配符/正则会抛异常；适配器按「不匹配」处理（不压制）。

        这是本适配器**已知且有意**的边界（详见模块 docstring）：``is_suppressed``
        返回 bool，不能让一个坏配置把检测循环打死。
        """
        self.assertFalse(cmdline_pattern_match('a[c', ['a[c*']))
        self.assertFalse(cmdline_pattern_match('abc', ['[']))


if __name__ == '__main__':  # pragma: no cover
    unittest.main()
