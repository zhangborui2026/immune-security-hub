# -*- coding: utf-8 -*-
"""S17 · ``installer.tasks`` 的 schtasks 实现单测（C2：运行路径零 PowerShell）。

覆盖四个已知坑：

1. ``/query /fo csv`` 首列带前导反斜杠（``"\\AegisV2Probe"``）；
2. 输出本地化：解析按 CSV 字段位置，不依赖英文列名/状态；
3. 编码：``schtasks.exe`` 按 OEM(cp936) 写字节，解码不能出乱码；
4. ``/delete`` 对不存在的任务返回非零 + 本地化错误，要识别为幂等成功。

全部用注入 runner / mock subprocess，**不创建、不删除本机任何真实计划任务**。
"""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from installer import tasks


def _completed(args, rc=0, out='', err=''):
    return subprocess.CompletedProcess(list(args), rc, out, err)


class FakeSchtasks:
    """假 schtasks：按动词应答，记录全部调用。"""

    def __init__(self, names=(), *, query_rc=0, delete_rc=0, del_absent=False):
        self.names = list(names)
        self.query_rc = query_rc
        self.delete_rc = delete_rc
        self.del_absent = del_absent
        self.calls = []

    def __call__(self, args, env=None):
        self.calls.append((list(args), dict(env or {})))
        verb = args[1]
        if verb == '/query':
            if self.query_rc != 0:
                return _completed(args, self.query_rc, '', '拒绝访问')
            return _completed(args, 0, '\n'.join(
                '"\\%s","Running","N/A"' % name for name in self.names))
        if verb == '/delete':
            if self.delete_rc != 0:
                return _completed(args, self.delete_rc, '',
                                  '错误: 系统找不到指定的文件。')
            target = args[args.index('/tn') + 1]
            if not self.del_absent:
                self.names = [name for name in self.names if name != target]
            return _completed(args, 0, '成功: 已删除计划任务 "%s"。' % target)
        return _completed(args, 1, '', 'unexpected verb')


class TestList(unittest.TestCase):
    def test_query_is_argv_without_shell_and_without_powershell(self):
        runner = FakeSchtasks(names=['AegisV2A'])
        tasks.list_own_tasks(runner=runner)
        args, _env = runner.calls[0]
        self.assertEqual(args, ['schtasks.exe', '/query', '/fo', 'csv', '/nh'])
        self.assertNotIn('powershell', ' '.join(args).lower())

    def test_leading_backslash_is_stripped_for_prefix_match(self):
        runner = FakeSchtasks(names=['AegisV2Probe', 'AegisV1Foreign', 'Other'])
        self.assertEqual(tasks.list_own_tasks(runner=runner), ['AegisV2Probe'])

    def test_localized_columns_are_irrelevant_field_position_is_used(self):
        # 中文系统列名/状态全中文；解析只看第 1 列。
        out = ('"\\AegisV2Alpha","2026/11/28 10:00:00","就绪"\r\n'
               '"\\AegisV2Beta","2026/11/28 11:00:00","已禁用"\r\n'
               '"\\AegisDailyReport","2026/11/28 12:00:00","就绪"\r\n')
        with mock.patch.object(tasks, '_run',
                               return_value=_completed([], 0, out)):
            self.assertEqual(tasks.list_own_tasks(), ['AegisV2Alpha', 'AegisV2Beta'])

    def test_duplicate_rows_are_deduplicated_in_order(self):
        out = ('"\\AegisV2A","x"\n"\\AegisV2B","x"\n"\\AegisV2A","x"\n')
        with mock.patch.object(tasks, '_run', return_value=_completed([], 0, out)):
            self.assertEqual(tasks.list_own_tasks(), ['AegisV2A', 'AegisV2B'])

    def test_empty_and_garbage_output_is_empty_list(self):
        for out in ('', '\n\n', 'not a csv line at all'):
            with mock.patch.object(tasks, '_run', return_value=_completed([], 0, out)):
                self.assertEqual(tasks.list_own_tasks(), [])

    def test_nonzero_query_raises_and_keeps_localized_stderr(self):
        runner = FakeSchtasks(query_rc=1)
        with self.assertRaises(RuntimeError) as ctx:
            tasks.list_own_tasks(runner=runner)
        self.assertIn('拒绝访问', str(ctx.exception))

    def test_custom_prefix_still_works(self):
        runner = FakeSchtasks(names=['AegisV2A'])
        self.assertEqual(tasks.list_own_tasks(runner=runner, prefix='AegisV2A'),
                         ['AegisV2A'])
        self.assertEqual(tasks.list_own_tasks(runner=runner, prefix='AegisV2B'), [])


class TestDelete(unittest.TestCase):
    def test_delete_uses_plain_name_argv_and_force(self):
        runner = FakeSchtasks(names=['AegisV2Probe'])
        action = tasks.delete_own_task('AegisV2Probe', runner=runner)
        self.assertTrue(action.ok)
        args, _env = runner.calls[0]
        self.assertEqual(args, ['schtasks.exe', '/delete', '/tn',
                                'AegisV2Probe', '/f'])
        self.assertNotIn('/', args[3])
        self.assertNotIn('powershell', ' '.join(args).lower())

    def test_refuses_v1_task_without_calling_schtasks(self):
        runner = FakeSchtasks()
        with self.assertRaises(ValueError):
            tasks.delete_own_task('AegisGuardian', runner=runner)
        self.assertEqual(runner.calls, [])

    def test_missing_task_is_idempotent_success(self):
        # /delete 非零（任务不存在）+ 复核查询为空 → 成功，不崩溃
        runner = FakeSchtasks(names=[], delete_rc=1)
        action = tasks.delete_own_task('AegisV2Gone', runner=runner)
        self.assertTrue(action.ok)
        self.assertIn('本来就不存在', action.detail)
        self.assertEqual([args[1] for args, _ in runner.calls], ['/delete', '/query'])

    def test_delete_failure_while_task_remains_is_failure(self):
        runner = FakeSchtasks(names=['AegisV2Stuck'], delete_rc=1)
        action = tasks.delete_own_task('AegisV2Stuck', runner=runner)
        self.assertFalse(action.ok)
        self.assertIn('系统找不到指定的文件', action.detail)

    def test_delete_failure_with_unreadable_recheck_is_failure(self):
        # /delete 非零且复核查询也失败：不能把「不知道」当成「已删除」。
        def runner(args, env=None):
            return _completed(args, 1, '', '拒绝访问')

        action = tasks.delete_own_task('AegisV2X', runner=runner)
        self.assertFalse(action.ok)
        self.assertIn('拒绝访问', action.detail)


class TestCleanup(unittest.TestCase):
    def test_cleanup_only_touches_own_tasks_and_is_idempotent(self):
        runner = FakeSchtasks(names=['AegisV2A', 'AegisV2B', 'AegisDailyReport'])
        actions = tasks.cleanup_own_tasks(runner=runner)
        self.assertEqual([a.name for a in actions], ['AegisV2A', 'AegisV2B'])
        self.assertTrue(all(a.ok for a in actions))
        self.assertEqual(runner.names, ['AegisDailyReport'])
        # 再跑一次：没有剩余本体系任务 → 删除动作 0 个，不报错
        self.assertEqual(tasks.cleanup_own_tasks(runner=runner), [])


class TestDecodeAndExec(unittest.TestCase):
    def test_decode_utf8_strict_first(self):
        self.assertEqual(tasks.decode_output('计划任务'.encode()), '计划任务')

    def test_decode_gbk_oem_bytes_without_replacement_char(self):
        raw = '"\\AegisV2A","就绪"'.encode('gbk')
        text = tasks.decode_output(raw)
        self.assertIn('就绪', text)
        self.assertNotIn('\ufffd', text)

    def test_decode_invalid_bytes_uses_replacement_not_ignore(self):
        text = tasks.decode_output(b'\xff\xfe\x81')
        self.assertTrue(text)
        self.assertIn('\ufffd', text)

    def test_decode_passthrough_str_and_none(self):
        self.assertEqual(tasks.decode_output('x'), 'x')
        self.assertEqual(tasks.decode_output(None), '')
        self.assertEqual(tasks.decode_output(b''), '')

    def test_real_run_takes_bytes_and_decodes_localized_output(self):
        raw_out = '"\\AegisV2Probe","就绪"'.encode('gbk')
        proc = subprocess.CompletedProcess([], 0, raw_out, b'')
        with mock.patch.object(tasks.subprocess, 'run', return_value=proc) as run:
            names = tasks.list_own_tasks()
        self.assertEqual(names, ['AegisV2Probe'])
        kwargs = run.call_args.kwargs
        self.assertNotIn('text', kwargs, '不能单一编码硬解：必须取字节再按来源解码')
        self.assertNotIn('shell', kwargs)
        self.assertEqual(kwargs['check'], False)
        self.assertIsInstance(run.call_args.args[0], list)

    def test_real_run_wraps_timeout(self):
        with mock.patch.object(tasks.subprocess, 'run',
                               side_effect=subprocess.TimeoutExpired('schtasks', 1)):
            with self.assertRaises(subprocess.TimeoutExpired):
                tasks.list_own_tasks()

    def test_signatures_and_defaults_are_unchanged(self):
        # 调用方（uninstall/probe_session0）依赖这些关键字名与默认前缀。
        self.assertEqual(tasks.OWN_TASK_PREFIX, 'AegisV2')
        runner = FakeSchtasks(names=['AegisV2A'])
        self.assertEqual(tasks.list_own_tasks(runner=runner), ['AegisV2A'])
        action = tasks.delete_own_task('AegisV2A', runner=runner)
        self.assertEqual(action.to_dict()['action'], 'delete')
        self.assertEqual(action.to_dict()['name'], 'AegisV2A')
        self.assertIsInstance(tasks.cleanup_own_tasks(runner=runner), list)


if __name__ == '__main__':
    unittest.main(verbosity=2)
