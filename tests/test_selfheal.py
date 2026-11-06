# -*- coding: utf-8 -*-
"""Linux 自愈（systemd）单元测试：全部用假 runner，不触碰本机 systemd。

覆盖：
  · unit 名校验（非法字符 / 系统关键单元 / 系统单元前缀）
  · is_active 解析与异常容错
  · 默认干跑（不执行任何命令）
  · 无 confirm 时拒绝执行
  · 真执行路径（假 runner 返回成功 + 状态恢复 active）
  · 失败重试（第一次失败第二次成功）
  · 已经是 active 时不做任何动作
"""
import io
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from adapters.linux import selfheal
from adapters.linux.selfheal import HealResult, SystemdSelfHeal, validate_unit


class FakeProc:
    def __init__(self, returncode=0, stdout='', stderr=''):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FakeRunner:
    """按调用顺序返回预设结果，并记录所有调用（用于断言"到底执行了什么"）。"""

    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    def __call__(self, args, timeout=None):
        self.calls.append(list(args))
        if not self.script:
            return FakeProc(1, '', 'no more scripted results')
        return self.script.pop(0)


class TestValidateUnit(unittest.TestCase):
    def test_accepts_normal_units(self):
        for u in ('nginx.service', 'cron', 'my-app@1.service', 'a_b.service'):
            self.assertIsNone(validate_unit(u), u)

    def test_rejects_empty(self):
        self.assertIsNotNone(validate_unit(''))
        self.assertIsNotNone(validate_unit('   '))

    def test_rejects_shell_metacharacters(self):
        for u in ('nginx;rm -rf /', 'a$(id)', 'x|y', 'a b', '../etc/passwd', 'a`id`'):
            self.assertIsNotNone(validate_unit(u), u)

    def test_rejects_critical_units(self):
        for u in ('ssh.service', 'sshd.service', 'systemd-journald.service', 'dbus.service'):
            self.assertIsNotNone(validate_unit(u), u)

    def test_rejects_system_unit_prefixes(self):
        for u in ('systemd-networkd.service', 'kmod-static-nodes.service'):
            self.assertIsNotNone(validate_unit(u), u)


class TestIsActive(unittest.TestCase):
    def test_active(self):
        healer = SystemdSelfHeal(runner=FakeRunner([FakeProc(0, 'active\n')]))
        self.assertEqual(healer.is_active('cron.service'), 'active')

    def test_inactive(self):
        healer = SystemdSelfHeal(runner=FakeRunner([FakeProc(3, 'inactive\n')]))
        self.assertEqual(healer.is_active('cron.service'), 'inactive')

    def test_invalid_unit_short_circuits(self):
        runner = FakeRunner([])
        healer = SystemdSelfHeal(runner=runner)
        self.assertEqual(healer.is_active('bad unit'), 'invalid')
        self.assertEqual(runner.calls, [], '非法 unit 不应执行任何命令')

    def test_runner_exception_returns_unknown(self):
        def boom(args, timeout=None):
            raise OSError('no systemctl')
        self.assertEqual(SystemdSelfHeal(runner=boom).is_active('cron.service'), 'unknown')


class TestHealDryRun(unittest.TestCase):
    def test_already_active_does_nothing(self):
        runner = FakeRunner([FakeProc(0, 'active\n')])
        res = SystemdSelfHeal(runner=runner).heal('cron.service')
        self.assertTrue(res.ok)
        self.assertFalse(res.executed)
        self.assertIn('无需自愈', res.note)
        self.assertEqual(len(runner.calls), 1, '只应有一次 is-active 查询')

    def test_inactive_dry_run_reports_command_only(self):
        runner = FakeRunner([FakeProc(3, 'inactive\n')])
        res = SystemdSelfHeal(runner=runner).heal('cron.service', dry_run=True)
        self.assertFalse(res.executed)
        self.assertTrue(res.dry_run)
        self.assertFalse(res.ok)
        self.assertEqual(res.commands, ['systemctl restart cron.service'])
        self.assertEqual(len(runner.calls), 1, '干跑不得执行 restart')

    def test_missing_confirm_refuses_execution(self):
        runner = FakeRunner([FakeProc(3, 'inactive\n')])
        res = SystemdSelfHeal(runner=runner).heal('cron.service', dry_run=False)
        self.assertFalse(res.executed)
        self.assertIn('confirm', res.note)
        self.assertEqual(len(runner.calls), 1, '没有 confirm 不得执行')

    def test_invalid_unit_never_executes(self):
        runner = FakeRunner([])
        res = SystemdSelfHeal(runner=runner).heal('rm -rf /', dry_run=False, confirm='EXECUTE')
        self.assertFalse(res.executed)
        self.assertEqual(runner.calls, [])


class TestHealExecute(unittest.TestCase):
    def test_execute_success(self):
        runner = FakeRunner([
            FakeProc(3, 'inactive\n'),   # before
            FakeProc(0, ''),             # restart
            FakeProc(0, 'active\n'),     # after
        ])
        res = SystemdSelfHeal(runner=runner).heal('cron.service', dry_run=False, confirm='EXECUTE')
        self.assertTrue(res.ok)
        self.assertTrue(res.executed)
        self.assertFalse(res.dry_run)
        self.assertEqual(res.before, 'inactive')
        self.assertEqual(res.after, 'active')
        self.assertEqual(runner.calls[1], ['systemctl', 'restart', 'cron.service'])

    def test_retry_then_success(self):
        runner = FakeRunner([
            FakeProc(3, 'failed\n'),   # before
            FakeProc(1, '', 'unit busy'),  # 第一次 restart 失败
            FakeProc(0, ''),               # 第二次 restart 成功
            FakeProc(0, 'active\n'),       # after
        ])
        res = SystemdSelfHeal(runner=runner).heal('cron.service', dry_run=False,
                                                  confirm='EXECUTE', attempts=2)
        self.assertTrue(res.ok)
        self.assertIn('第 2 次', res.note)
        self.assertEqual(len([c for c in runner.calls if 'restart' in c]), 2)

    def test_command_success_but_still_inactive(self):
        runner = FakeRunner([
            FakeProc(3, 'inactive\n'),
            FakeProc(0, ''),
            FakeProc(3, 'inactive\n'),
        ])
        res = SystemdSelfHeal(runner=runner).heal('cron.service', dry_run=False, confirm='EXECUTE')
        self.assertFalse(res.ok)
        self.assertIn('仍为', res.note)

    def test_timeout_exception_recorded(self):
        calls = {'n': 0}

        def runner(args, timeout=None):
            calls['n'] += 1
            if calls['n'] == 1:
                return FakeProc(3, 'inactive\n')
            raise TimeoutError('timed out')

        res = SystemdSelfHeal(runner=runner).heal('cron.service', dry_run=False, confirm='EXECUTE')
        self.assertFalse(res.ok)
        self.assertIn('timed out', res.error)

    def test_attempts_clamped(self):
        runner = FakeRunner([FakeProc(3, 'inactive\n')] + [FakeProc(1, '', 'x')] * 3)
        res = SystemdSelfHeal(runner=runner).heal('cron.service', dry_run=False,
                                                  confirm='EXECUTE', attempts=99)
        self.assertFalse(res.ok)
        # 最多 3 次 restart
        self.assertEqual(len([c for c in runner.calls if 'restart' in c]), 3)


class TestResultShape(unittest.TestCase):
    def test_to_dict_is_jsonable(self):
        import json
        r = HealResult(unit='a.service', action='restart')
        s = json.dumps(r.to_dict(), ensure_ascii=False)
        self.assertIn('a.service', s)
        self.assertIn('dry_run', s)


if __name__ == '__main__':
    unittest.main(verbosity=2)
