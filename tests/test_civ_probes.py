# -*- coding: utf-8 -*-
"""CIV 三个既有探针缺陷的回归测试（``adapters/windows/civ.py``）。

缺陷与判据（全部**只测取数/解析**，不碰 ``core/civ.py`` 的诊断算法）：

1. ``audit`` 恒为「未知」：命令字面量把拼接表达式当字符串写进了参数数组
   （``'/subcategory:" + GUID + "'``），``auditpol`` 永远只回「用法」。
   修好后要求：GUID **真正**拼进参数项；中/英输出都能判开启（成功/Success）与关闭
   （无审核/No Auditing/失败/Failure）。
2. ``firewall`` 中文系统恒为 ``False``：判据只认英文 ``on``，且只读域档一行。
   修好后要求：域/专用/公用三档都解析，中文 ``启用``/``关闭`` 与英文 ``ON``/``OFF`` 都认；
   三档全开 → ``True``，任一关闭 → ``False``，缺档位/解析不到 → ``None``（不猜）。
3. ``integrity`` 恒为「未知」：依赖 PATH 上的 ``git``。
   修好后要求：PATH 没有时按「标准安装路径 → 注册表 InstallPath」定位（测试用 mock，
   不依赖本机真实安装）；完全找不到 → ``None`` 且不抛异常。

本文件同时被 ``pytest`` 与 ``unittest discover`` 收集：只用标准库 ``unittest`` + ``mock``。
"""
import os
import subprocess
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from adapters.windows import civ as wciv

#: 真实 ``auditpol /get /subcategory:{...}`` 的英文输出（进程创建 = Success）。
AUDIT_EN_SUCCESS = """System audit policy

Category/Subcategory                      Setting

  Process Creation                        Success
"""

#: 中文 Windows 的同一条输出（子类别名与设置值都被本地化）。
AUDIT_ZH_SUCCESS = """系统审核策略

类别/子类别                               设置

  进程创建                                成功
"""

AUDIT_ZH_DISABLED = """系统审核策略

类别/子类别                               设置

  进程创建                                无审核
"""

AUDIT_EN_DISABLED = """System audit policy

Category/Subcategory                      Setting

  Process Creation                        No Auditing
"""

#: 参数写错时 auditpol 只回用法（修复前的真实症状）。
AUDIT_USAGE = """用法: AuditPol command [<sub-command><options>]

命令:
  /get            显示当前的审核策略。
"""

#: 真实 ``netsh advfirewall show allprofiles state`` 的中文输出（三档全开）。
FIREWALL_ZH_ALL_ON = """域配置文件设置:
----------------------------------------------------------------------
状态                                  启用

专用配置文件设置:
----------------------------------------------------------------------
状态                                  启用

公用配置文件设置:
----------------------------------------------------------------------
状态                                  启用

确定。
"""

#: 英文输出（三档全开）。
FIREWALL_EN_ALL_ON = """
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON

Public Profile Settings:
----------------------------------------------------------------------
State                                 ON
Ok.
"""


class TestAuditCommandLiteral(unittest.TestCase):
    """缺陷 1 的**命令字面量**：GUID 必须真的成为参数项。"""

    def test_guid_is_really_interpolated_into_the_argument(self):
        cmd = wciv.PROBES['audit']['command']
        self.assertEqual(cmd[:2], ['auditpol', '/get'])
        self.assertEqual(len(cmd), 3, '应为三个独立参数：auditpol /get /subcategory:<GUID>')
        self.assertEqual(cmd[2], '/subcategory:' + wciv.AUDIT_PROCESS_CREATION_GUID)
        self.assertIn('{0CCE922B-69AE-11D9-BED3-505054503030}', cmd[2])

    def test_no_python_concat_expression_leaked_into_arguments(self):
        """修复前是 ``'/subcategory:" + GUID + "'``：整段表达式被当成字符串。"""
        cmd = wciv.PROBES['audit']['command']
        for arg in cmd:
            self.assertNotIn('" + GUID + "', arg)
            self.assertNotIn('GUID +', arg)
            self.assertNotIn('+ GUID', arg)

    def test_audit_command_has_no_argument_split_at_space(self):
        """带空格的名字会被 auditpol 拆成两个参数 —— 用 GUID 就不会。"""
        cmd = wciv.PROBES['audit']['command']
        self.assertFalse(any('Process Creation' in a for a in cmd))
        self.assertFalse(any(a.startswith('/subcategory:') and ' ' in a.split(':', 1)[1]
                             for a in cmd))


class TestAuditParsing(unittest.TestCase):
    """缺陷 1 的**解析**：中/英输出都要能判开启/关闭，用法输出 → 未知。"""

    def test_english_success_is_enabled(self):
        self.assertIs(wciv._audit_ok(AUDIT_EN_SUCCESS), True)

    def test_english_no_auditing_is_disabled(self):
        self.assertIs(wciv._audit_ok(AUDIT_EN_DISABLED), False)

    def test_chinese_success_is_enabled(self):
        self.assertIs(wciv._audit_ok(AUDIT_ZH_SUCCESS), True)

    def test_chinese_no_auditing_is_disabled(self):
        self.assertIs(wciv._audit_ok(AUDIT_ZH_DISABLED), False)

    def test_chinese_failure_only_is_disabled(self):
        """只开失败审计：进程创建的成功事件看不到 → 不算健康。"""
        text = AUDIT_ZH_SUCCESS.replace('成功', '失败')
        self.assertIs(wciv._audit_ok(text), False)

    def test_english_failure_only_is_disabled(self):
        text = AUDIT_EN_SUCCESS.replace('Success', 'Failure')
        self.assertIs(wciv._audit_ok(text), False)

    def test_success_and_failure_counts_as_enabled(self):
        self.assertIs(wciv._audit_ok(AUDIT_ZH_SUCCESS.replace('成功', '成功和失败')), True)
        self.assertIs(wciv._audit_ok(AUDIT_EN_SUCCESS.replace('Success', 'Success and Failure')),
                      True)

    def test_usage_output_is_unknown_not_disabled(self):
        """参数写错时 auditpol 只回用法；不能把「没查成」读成「审计被关」。"""
        self.assertIsNone(wciv._audit_ok(AUDIT_USAGE))

    def test_empty_and_unparseable_output_is_unknown(self):
        self.assertIsNone(wciv._audit_ok(''))
        self.assertIsNone(wciv._audit_ok('   \r\n'))
        self.assertIsNone(wciv._audit_ok('System audit policy\r\nCategory/Subcategory  Setting\r\n'))

    def test_mojibake_is_unknown_not_healthy(self):
        self.assertIsNone(wciv._audit_ok('进程创建 \ufffd\ufffd'))

    def test_csv_output_with_guid_is_enabled(self):
        """``/r`` 的 CSV 形式（Inclusion Setting 本地化）也要能判。"""
        zh = ('PC,系统,,{0CCE922B-69AE-11D9-BED3-505054503030},成功,\r\n')
        en = ('PC,System,,{0CCE922B-69AE-11D9-BED3-505054503030},Success,\r\n')
        self.assertIs(wciv._audit_ok(zh), True)
        self.assertIs(wciv._audit_ok(en), True)

    def test_csv_output_with_no_auditing_is_disabled(self):
        row = 'PC,System,,{0CCE922B-69AE-11D9-BED3-505054503030},No Auditing,\r\n'
        self.assertIs(wciv._audit_ok(row), False)


class TestFirewallParsing(unittest.TestCase):
    """缺陷 2：三档配置文件的本地化解析。"""

    def test_english_all_on_is_healthy(self):
        self.assertIs(wciv._check_firewall(FIREWALL_EN_ALL_ON), True)

    def test_chinese_all_enabled_is_healthy(self):
        self.assertIs(wciv._check_firewall(FIREWALL_ZH_ALL_ON), True)

    def test_chinese_any_disabled_is_unhealthy(self):
        text = FIREWALL_ZH_ALL_ON.replace('状态                                  启用',
                                          '状态                                  关闭', 1)
        self.assertIs(wciv._check_firewall(text), False)

    def test_chinese_public_disabled_is_unhealthy(self):
        """只读域档一行是修复前的缺陷：公用档关闭必须能判出来。"""
        head, _sep, tail = FIREWALL_ZH_ALL_ON.rpartition('启用')
        text = head + '关闭' + tail
        self.assertIs(wciv._check_firewall(text), False)

    def test_english_any_off_is_unhealthy(self):
        text = FIREWALL_EN_ALL_ON.replace('State                                 ON',
                                          'State                                 OFF', 1)
        self.assertIs(wciv._check_firewall(text), False)

    def test_mixed_localized_values_are_supported(self):
        text = FIREWALL_ZH_ALL_ON.replace(
            '状态                                  启用',
            'State                                 ON', 1)
        self.assertIs(wciv._check_firewall(text), True)

    def test_missing_profile_is_unknown(self):
        text = FIREWALL_ZH_ALL_ON.split('公用配置文件设置:')[0]
        self.assertIsNone(wciv._check_firewall(text))

    def test_unparseable_state_is_unknown(self):
        text = FIREWALL_ZH_ALL_ON.replace('状态                                  启用',
                                          '状态                                  未知', 1)
        self.assertIsNone(wciv._check_firewall(text))

    def test_empty_or_arbitrary_output_is_unknown(self):
        self.assertIsNone(wciv._check_firewall(''))
        self.assertIsNone(wciv._check_firewall('RUNNING'))
        self.assertIsNone(wciv._check_firewall('Ok.'))

    def test_mojibake_is_unknown_not_healthy(self):
        self.assertIsNone(wciv._check_firewall('域配置文件设置: \ufffd\ufffd 启用'))


class TestGitLocator(unittest.TestCase):
    """缺陷 3：git 定位不依赖 PATH（全部 mock，不依赖本机真实安装）。"""

    def test_path_hit_wins(self):
        target = r'D:\SomeWhere\Git\cmd\git.exe'
        with mock.patch.object(wciv.shutil, 'which', return_value=target), \
                mock.patch.object(wciv.os.path, 'isfile',
                                  side_effect=lambda p: os.path.normcase(p) ==
                                  os.path.normcase(target)):
            self.assertEqual(wciv._find_git(), target)

    def test_standard_install_path_when_path_missing(self):
        program_files = os.environ.get('ProgramFiles') or r'C:\Program Files'
        target = os.path.join(program_files, 'Git', 'cmd', 'git.exe')
        with mock.patch.object(wciv.shutil, 'which', return_value=None), \
                mock.patch.object(wciv, '_git_install_path_from_registry',
                                  return_value=None), \
                mock.patch.object(wciv.os.path, 'isfile',
                                  side_effect=lambda p: os.path.normcase(p) ==
                                  os.path.normcase(target)):
            self.assertEqual(os.path.normcase(wciv._find_git()),
                             os.path.normcase(target))

    def test_registry_install_path_when_standard_paths_missing(self):
        install = r'D:\GitForWindows'
        expected = os.path.join(install, r'cmd\git.exe')
        with mock.patch.object(wciv.shutil, 'which', return_value=None), \
                mock.patch.object(wciv, '_git_standard_roots', return_value=[]), \
                mock.patch.object(wciv, '_git_install_path_from_registry',
                                  return_value=install), \
                mock.patch.object(wciv.os.path, 'isfile',
                                  side_effect=lambda p: os.path.normcase(p) ==
                                  os.path.normcase(expected)):
            self.assertEqual(os.path.normcase(wciv._find_git()),
                             os.path.normcase(expected))

    def test_registry_reader_reads_git_for_windows_install_path(self):
        fake_key = mock.MagicMock()
        with mock.patch('winreg.OpenKey', return_value=fake_key) as open_key, \
                mock.patch('winreg.QueryValueEx', return_value=(r'D:\Git', 1)):
            self.assertEqual(wciv._git_install_path_from_registry(), r'D:\Git')
        self.assertIn(wciv._GIT_REGISTRY_KEY, open_key.call_args[0])

    def test_no_git_anywhere_is_none(self):
        with mock.patch.object(wciv.shutil, 'which', return_value=None), \
                mock.patch.object(wciv, '_git_standard_roots', return_value=[]), \
                mock.patch.object(wciv, '_git_install_path_from_registry',
                                  return_value=None):
            self.assertIsNone(wciv._find_git())


class TestCollectPostureUsesLocatedGit(unittest.TestCase):
    """缺陷 3 的**取数链路**：定位到的绝对路径必须传给 runner；没有 git → 未知不崩。"""

    def _runner(self, calls):
        def runner(args, timeout=0):
            calls.append(list(args))
            return subprocess.CompletedProcess(args, 0, '', '')
        return runner

    def test_integrity_probe_uses_absolute_git_path(self):
        calls = []
        git = r'C:\Standard\Git\cmd\git.exe'
        with mock.patch.object(wciv, '_find_git', return_value=git):
            assets = {a.id: a for a in wciv.collect_posture(runner=self._runner(calls))}

        self.assertIs(assets['integrity'].healthy, True)
        integrity_calls = [c for c in calls if c and os.path.normcase(c[0]) ==
                           os.path.normcase(git)]
        self.assertEqual(len(integrity_calls), 1, 'integrity 探针必须用定位到的绝对路径')
        self.assertIn('status', integrity_calls[0])
        self.assertIn('--porcelain', integrity_calls[0])

    def test_integrity_is_unknown_without_git_and_does_not_crash(self):
        calls = []
        with mock.patch.object(wciv, '_find_git', return_value=None):
            assets = {a.id: a for a in wciv.collect_posture(runner=self._runner(calls))}

        self.assertIsNone(assets['integrity'].healthy)
        self.assertIn('git', assets['integrity'].evidence)
        self.assertFalse(any(c and os.path.basename(str(c[0])).lower() == 'git'
                             for c in calls),
                         '定位不到 git 时不应盲跑一个裸 git 命令')

    def test_clean_tracked_tree_is_healthy_dirty_tree_is_not(self):
        """「干净=健康」口径不变：有已跟踪改动 → False。"""
        self.assertIs(wciv._check_clean_git(''), True)
        self.assertIs(wciv._check_clean_git(' M computer/Load-Immunity.ps1\r\n'), False)


class TestGitDriftSignal(unittest.TestCase):
    """未跟踪漂移：**不进健康判据**，但必须作为情报出现在 evidence 里。"""

    GIT = r'C:\Standard\Git\cmd\git.exe'

    def _assets(self, git_stdout: str):
        def runner(args, timeout=0):
            if os.path.normcase(str(args[0])) == os.path.normcase(self.GIT):
                return subprocess.CompletedProcess(args, 0, git_stdout, '')
            return subprocess.CompletedProcess(args, 0, '', '')

        with mock.patch.object(wciv, '_find_git', return_value=self.GIT):
            return {a.id: a for a in wciv.collect_posture(runner=runner)}

    def test_untracked_only_is_healthy_but_visible(self):
        assets = self._assets('?? server/x\r\n')
        self.assertIs(assets['integrity'].healthy, True, '未跟踪运行期产物不得判失效')
        self.assertIn('已跟踪改动 0 处', assets['integrity'].evidence)
        self.assertIn('未跟踪 1 处', assets['integrity'].evidence)

    def test_tracked_change_is_unhealthy(self):
        assets = self._assets(' M core/x.py\r\n')
        self.assertIs(assets['integrity'].healthy, False)
        self.assertIn('已跟踪改动 1 处', assets['integrity'].evidence)

    def test_both_kinds_are_counted_separately(self):
        assets = self._assets(' M core/x.py\r\n?? server/x\r\n')
        self.assertIs(assets['integrity'].healthy, False)
        self.assertIn('已跟踪改动 1 处', assets['integrity'].evidence)
        self.assertIn('未跟踪 1 处', assets['integrity'].evidence)

    def test_multiple_untracked_are_counted_and_path_sampled(self):
        assets = self._assets('?? a/1\n?? b/2\n?? c/3\n?? d/4\n')
        self.assertIs(assets['integrity'].healthy, True)
        self.assertIn('未跟踪 4 处', assets['integrity'].evidence)
        self.assertNotIn('d/4', assets['integrity'].evidence, '超出采样条数的路径只计数不列名')

    def test_clean_tree_reports_zero_both(self):
        assets = self._assets('')
        self.assertIs(assets['integrity'].healthy, True)
        self.assertIn('已跟踪改动 0 处 / 未跟踪 0 处', assets['integrity'].evidence)


if __name__ == '__main__':
    unittest.main(verbosity=2)
