# -*- coding: utf-8 -*-
"""CIV 只读诊断的**编码**回归测试（``adapters/windows/civ.py``）。

缺陷：PowerShell 5.1 把 stdout 重定向到管道时按**控制台输出代码页**写字节，而
``subprocess.run(..., text=True)`` 不带 ``encoding`` 时由 Python 按 ``locale`` 解码
（中文 Windows 是 cp936）。两边不一致就会解出 U+FFFD：

    测试中文-服务未运行失败  →  娴嬭瘯涓�鏂�-鏈嶅姟鏈�杩愯�屽け璐�

后果不是「显示难看」：``_check_running`` 要匹配中文 ``失败``、``_check_shadows`` 要匹配
``没有`` —— 解码坏了这两条判据就静默失配，CIV 姿态诊断会把「失效」读成「未知」甚至
「健康」。``PYTHONUTF8=1`` 只是让 locale 碰巧变成 utf-8，Windows 服务默认没有它。

但**不能**反过来把解码固定成 UTF-8：那会打坏原生命令（``sc.exe`` / ``vssadmin`` 按
控制台代码页写 cp936 字节），把「失效」降级成「未知」——同样是静默失真，只是方向反了。
因此 ``default_runner`` 取**原始字节**，由 ``decode_output`` 按顺序尝试：

    1. ``UTF-8``（strict）—— PowerShell 探针已被 ``_ps`` 的前置声明钉成 UTF-8；
    2. 控制台代码页（``oem`` / ``locale``）—— 原生命令的 cp936 字节；
    3. ``UTF-8`` + ``replace`` —— 两种都解不开才留下 U+FFFD，降级为「未知」。

本文件锁定五件事（全部确定性，不依赖本机控制台代码页）：
  1. UTF-8 字节（PowerShell 探针）解对、U+FFFD = 0；
  2. cp936 字节（原生命令）解对，``失败`` / ``没有`` 判据照常给出 False/True（不是 None）；
  3. 两种编码都解不开的真乱字节才触发 U+FFFD → 「未知」，且不抛异常、不吞成空串；
  4. ``_ps()`` 仍带 UTF-8 前置声明，且声明不吞原脚本输出；
  5. ``runner`` 注入点保留（测试仍可替换真实子进程）。

真机 PowerShell 用例故意**不加**：它依赖本机控制台输出代码页，跨环境不稳定；"命令是否
带前置声明""字节怎么解"由下面的假 runner / 静态断言覆盖，真实字节路径由验收手工证据覆盖。
"""
import locale
import os
import subprocess
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from adapters.windows import civ as wciv

#: 探针里真实会遇到的「中文 + 失败」文本（服务未运行）。
TEXT = '测试中文-服务未运行失败'
#: UTF-8 解码失败时 Python 放进来的替身字符。
MOJIBAKE_CHAR = '\ufffd'
#: 中文 Windows 的 ANSI/OEM 代码页（服务环境没有 PYTHONUTF8 时就是它）。
LOCALE_CP936 = 'cp936'


class _FakeSubprocessRun:
    """假 ``subprocess.run``：像 ``capture_output=True`` 一样返回**原始字节**。"""

    def __init__(self, stdout=b'', stderr=b'', returncode=0):
        self.stdout_bytes = stdout
        self.stderr_bytes = stderr
        self.returncode = returncode
        self.calls = []

    def __call__(self, args, **kwargs):
        self.calls.append({'args': list(args), 'kwargs': dict(kwargs)})
        return subprocess.CompletedProcess(args, self.returncode,
                                           self.stdout_bytes, self.stderr_bytes)

    @property
    def last_kwargs(self):
        assert self.calls, 'subprocess.run 没有被调用'
        return self.calls[-1]['kwargs']


class TestDefaultRunnerDecoding(unittest.TestCase):
    """``default_runner`` 取字节、按来源解码，``stdout``/``stderr`` 交给调用方的仍是 str。"""

    def test_ps_utf8_bytes_decode_to_correct_chinese(self):
        """PowerShell 探针：``_ps`` 已钉成 UTF-8，优先按 UTF-8 解。"""
        payload = (TEXT + '\r\n').encode('utf-8')
        fake = _FakeSubprocessRun(stdout=payload)
        argv = wciv._ps('Write-Output "%s"' % TEXT)

        with mock.patch.object(wciv.subprocess, 'run', fake), \
                mock.patch.object(wciv, '_native_encoding', return_value=LOCALE_CP936):
            res = wciv.default_runner(argv)

        self.assertIsInstance(res.stdout, str, '对调用方的契约必须是 str')
        self.assertIsInstance(res.stderr, str)
        self.assertEqual(res.stdout.strip(), TEXT)
        self.assertEqual(res.stdout.count(MOJIBAKE_CHAR), 0)
        self.assertEqual(res.returncode, 0)

    def test_native_cp936_bytes_decode_to_correct_chinese(self):
        """原生命令：``失败 1060`` 是纯 GBK 字节，UTF-8 解不开 → 回落 OEM/locale。"""
        payload = '失败 1060'.encode(LOCALE_CP936)
        fake = _FakeSubprocessRun(stdout=payload)

        with mock.patch.object(wciv.subprocess, 'run', fake), \
                mock.patch.object(wciv, '_native_encoding', return_value=LOCALE_CP936):
            res = wciv.default_runner(['sc.exe', 'query', 'AegisNoSuchSvc'])

        self.assertEqual(res.stdout, '失败 1060', 'cp936 字节必须解成正确中文')
        self.assertEqual(res.stdout.count(MOJIBAKE_CHAR), 0)
        # 关键：不能把「失效」降级成「未知」
        self.assertIs(wciv._check_running(res.stdout), False,
                      '中文「失败」必须判失效（False），不是 None')

    def test_stderr_bytes_are_decoded_with_the_same_fallback(self):
        fake = _FakeSubprocessRun(stderr='服务未运行 失败\r\n'.encode(LOCALE_CP936))

        with mock.patch.object(wciv.subprocess, 'run', fake), \
                mock.patch.object(wciv, '_native_encoding', return_value=LOCALE_CP936):
            res = wciv.default_runner(['sc.exe', 'query', 'x'])

        self.assertEqual(res.stderr.strip(), '服务未运行 失败')
        self.assertEqual(res.stderr.count(MOJIBAKE_CHAR), 0)

    def test_default_runner_takes_bytes_not_text_mode(self):
        """不能只看输出：必须断言 ``subprocess.run`` 没有走 ``text=True`` 单编码模式。"""
        fake = _FakeSubprocessRun(stdout=b'ok\r\n')
        with mock.patch.object(wciv.subprocess, 'run', fake):
            wciv.default_runner(['powershell.exe', '-Command', 'x'], timeout=7.5)

        kwargs = fake.last_kwargs
        self.assertNotIn('text', kwargs, '必须取字节，不能 text=True')
        self.assertNotIn('encoding', kwargs, '不能在 subprocess 层假定单一编码')
        self.assertNotIn('errors', kwargs)
        self.assertIs(kwargs.get('capture_output'), True)
        self.assertIs(kwargs.get('check'), False)
        self.assertEqual(kwargs.get('timeout'), 7.5, '超时参数必须原样透传')
        self.assertEqual(fake.calls[0]['args'][0], 'powershell.exe')

    def test_default_runner_timeout_defaults_to_module_constant(self):
        fake = _FakeSubprocessRun(stdout=b'')
        with mock.patch.object(wciv.subprocess, 'run', fake):
            wciv.default_runner(['powershell.exe', '-Command', 'x'])
        self.assertEqual(fake.last_kwargs.get('timeout'), wciv.DEFAULT_TIMEOUT)

    def test_decoding_does_not_depend_on_process_locale(self):
        """同一批 cp936 字节，locale 是 cp936（服务）还是别的，结果都一样。"""
        fake = _FakeSubprocessRun(stdout='失败 1060'.encode(LOCALE_CP936))
        with mock.patch.object(wciv.subprocess, 'run', fake), \
                mock.patch.object(wciv, '_native_encoding', return_value=LOCALE_CP936), \
                mock.patch.object(locale, 'getpreferredencoding', return_value=LOCALE_CP936):
            res = wciv.default_runner(['sc.exe', 'query', 'x'])
        self.assertEqual(res.stdout, '失败 1060')


class TestDecodeOutput(unittest.TestCase):
    """``decode_output``：UTF-8 → 控制台代码页 → UTF-8+replace，三段式。"""

    def test_empty_and_none(self):
        self.assertEqual(wciv.decode_output(b''), '')
        self.assertEqual(wciv.decode_output(None), '')

    def test_utf8_is_tried_before_native_encoding(self):
        with mock.patch.object(wciv, '_native_encoding', return_value=LOCALE_CP936):
            self.assertEqual(wciv.decode_output('中文'.encode()), '中文')

    def test_cp936_fallback(self):
        with mock.patch.object(wciv, '_native_encoding', return_value=LOCALE_CP936):
            self.assertEqual(wciv.decode_output('没有找到卷影副本'.encode(LOCALE_CP936)),
                             '没有找到卷影副本')

    def test_garbage_keeps_fffd_and_is_not_swallowed(self):
        """两种编码都解不开：保留 U+FFFD 让上层判「未知」，绝不用 ignore 吞成空串。"""
        with mock.patch.object(wciv, '_native_encoding', return_value=LOCALE_CP936):
            text = wciv.decode_output(b'\xff\xfe\x00')
        self.assertIn(MOJIBAKE_CHAR, text)
        self.assertNotEqual(text, '', '坏字节不能被吞成空串（空串常被判成健康）')

    def test_missing_native_codec_falls_through_without_raising(self):
        """OEM 编码名不可用时（LookupError）也要兜住，走第 3 段而不是抛异常。"""
        with mock.patch.object(wciv, '_native_encoding', return_value='no-such-codec'):
            text = wciv.decode_output('失败'.encode(LOCALE_CP936))
        self.assertIn(MOJIBAKE_CHAR, text)
        self.assertIsNone(wciv._check_running(text))

    def test_unknown_bytes_make_probe_unknown_not_healthy(self):
        """第 3 段兜底出来的 U+FFFD 必须触发「未知」，不能因为残留 RUNNING 就判健康。"""
        text = wciv.decode_output(b'\xff\xfe RUNNING')

        self.assertIn(MOJIBAKE_CHAR, text)
        self.assertIsNone(wciv._check_running(text))
        self.assertIsNone(wciv._check_shadows(text))


class TestNativeToolBytesAreNotDowngraded(unittest.TestCase):
    """原生命令的 cp936 中文必须解对：不允许把「失效」降级成「未知」。"""

    def _stdout(self, command, payload):
        fake = _FakeSubprocessRun(stdout=payload)
        with mock.patch.object(wciv.subprocess, 'run', fake), \
                mock.patch.object(wciv, '_native_encoding', return_value=LOCALE_CP936):
            return wciv.default_runner(command).stdout

    def test_sc_missing_service_is_broken_not_unknown(self):
        text = self._stdout(['sc.exe', 'query', 'AegisNoSuchSvc'],
                            '失败 1060'.encode(LOCALE_CP936))
        self.assertIs(wciv._check_running(text), False)

    def test_sc_running_service_still_true(self):
        text = self._stdout(['sc.exe', 'query', 'Sysmon64'],
                            b'STATE              : 4  RUNNING\r\n')
        self.assertIs(wciv._check_running(text), True)

    def test_vssadmin_chinese_header_with_shadows_is_true(self):
        """真实 vssadmin 中文表头 + 卷影列表 → 必须给 True（不是 None）。"""
        payload = ('vssadmin 1.1 - 卷影复制服务管理命令行工具\r\n'
                   '卷影副本 ID: {69519de5-67f7-4ba7-86a3-e2fbd057d91a}\r\n').encode(LOCALE_CP936)
        text = self._stdout(['vssadmin', 'list', 'shadows'], payload)
        self.assertIs(wciv._check_shadows(text), True)

    def test_vssadmin_chinese_no_shadows_is_false(self):
        """真实 vssadmin 中文「没有找到」→ 必须给 False（不是 None）。"""
        payload = ('vssadmin 1.1 - 卷影复制服务管理命令行工具\r\n'
                   '没有找到卷影副本。\r\n').encode(LOCALE_CP936)
        text = self._stdout(['vssadmin', 'list', 'shadows'], payload)
        self.assertIs(wciv._check_shadows(text), False)

    def test_collect_posture_end_to_end_with_cp936_bytes(self):
        """端到端：真实 ``default_runner`` + cp936 字节 → 失效信号仍然拿到。"""

        class FakeRun:
            def __call__(self, args, **kwargs):
                exe = os.path.basename(str(args[0])).lower()
                if exe.startswith('sc'):
                    return subprocess.CompletedProcess(args, 0,
                                                       '失败 1060'.encode(LOCALE_CP936), b'')
                if exe.startswith('vssadmin'):
                    return subprocess.CompletedProcess(
                        args, 0, '没有找到卷影副本'.encode(LOCALE_CP936), b'')
                return subprocess.CompletedProcess(args, 0, b'RUNNING', b'')

        with mock.patch.object(wciv.subprocess, 'run', FakeRun()), \
                mock.patch.object(wciv, '_native_encoding', return_value=LOCALE_CP936):
            assets = {a.id: a.healthy for a in wciv.collect_posture()}

        self.assertIs(assets['sensor'], False, 'sc 中文「失败」→ 失效')
        self.assertIs(assets['recovery'], False, 'vssadmin 中文「没有找到」→ 无卷影')


class TestPsPreamble(unittest.TestCase):
    """``_ps`` 生成的命令必须先声明 UTF-8 输出，再执行原脚本。"""

    def test_ps_command_contains_utf8_preamble_before_script(self):
        cmd = wciv._ps('Write-Output "%s"' % TEXT)
        self.assertEqual(cmd[:4],
                         ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command'])
        script = cmd[-1]
        self.assertIn('[Console]::OutputEncoding', script, '缺少控制台输出编码声明')
        self.assertIn('[System.Text.Encoding]::UTF8', script, '必须钉成 UTF-8 而非本地代码页')
        # 声明在前、原脚本在后，且原脚本完整保留 —— 输出行不会被吞掉
        self.assertTrue(script.endswith('Write-Output "%s"' % TEXT),
                        '原脚本必须原样保留在末尾')
        self.assertLess(script.index('OutputEncoding'), script.index('Write-Output'))

    def test_ps_command_keeps_multi_statement_and_identifier_scripts(self):
        """原脚本里的 ``;`` / ``&`` / ``$env:`` 不能被前置声明改写。"""
        for script in ('(Get-MpPreference).DisableRealtimeMonitoring',
                       'Get-Service WinDefend,Sense -ErrorAction SilentlyContinue',
                       r'& "C:\Ops\computer\Verify-SysmonIntegrity.ps1"',
                       'Enable-ComputerRestore -Drive "$env:SystemDrive\\"'):
            cmd = wciv._ps(script)
            self.assertTrue(cmd[-1].endswith(script), script)
            self.assertEqual(cmd[-1].count(script), 1, script)

    def test_every_powershell_probe_is_prefixed(self):
        """所有 PS 探针都必须带声明（否则单个探针仍会按控制台代码页输出）。"""
        ps_probes = [asset_id for asset_id, probe in wciv.PROBES.items()
                     if str(probe['command'][0]).lower() == 'powershell.exe']
        self.assertTrue(ps_probes, 'PROBES 里应有 PowerShell 探针')
        for asset_id in ps_probes:
            cmd = wciv.PROBES[asset_id]['command']
            self.assertIn('[Console]::OutputEncoding', cmd[-1], asset_id)

    def test_preamble_is_a_pure_assignment_no_output_line(self):
        """前置声明只能是赋值语句：不能引入额外的 stdout 行污染探针输出。"""
        script = wciv._ps('x')[-1]
        preamble = script[:-1]
        for raw_statement in preamble.split(';'):
            statement = raw_statement.strip()
            if not statement:
                continue
            self.assertTrue(statement.startswith('$') or statement.startswith('['),
                            '前置语句应为变量/静态属性赋值：%r' % statement)
            self.assertIn('=', statement, '前置语句不应产生输出：%r' % statement)
            self.assertNotIn('Write-Output', statement)
            self.assertNotIn('Write-Host', statement)

    def test_encoding_declaration_is_the_first_statement(self):
        """编码声明必须是第一条：``to_commands()`` 会把参数数组拼回一行，交给另一层
        PowerShell 重新解析（``web/console.py`` 的「抚」执行路径）。若 ``$`` 变量在最前面，
        外层会先展开它并塞进内层 ``-Command``，实测在 stderr 留下「Continue=Continue
        无法识别」的噪音。"""
        script = wciv._ps('Set-Service Sysmon64 -StartupType Automatic')[-1]
        first = script.split(';')[0]
        self.assertEqual(first, '[Console]::OutputEncoding=[System.Text.Encoding]::UTF8')
        self.assertNotIn('$', first, '第一条语句不能在重新解析时被变量展开')

    def test_flattened_command_does_not_put_a_variable_after_dash_command(self):
        """展平后 ``-Command`` 的实参不能是 ``$变量=...``（会被外层重新解析成怪命令）。"""
        flat = wciv._flatten([wciv._ps('Set-Service Sysmon64 -StartupType Automatic')])[0]
        after_command = flat.split('-Command', 1)[1].lstrip()
        self.assertFalse(after_command.startswith('$'),
                         '展平后 -Command 直接跟着变量赋值会被外层展开：%s' % after_command)


class TestMojibakeIsUnknownNotHealthy(unittest.TestCase):
    """U+FFFD 出现即代表文本不可信：只能判「未知」，绝不能判健康。"""

    def test_check_running_mojibake_is_unknown_not_healthy(self):
        # 关键：乱码里可能还残留 'RUNNING'，但整段文本已不可信
        self.assertIsNone(wciv._check_running('STATE : 4 RUNNING \ufffd\ufffd'))
        self.assertIsNone(wciv._check_running('RUNNING 娴嬭瘯\ufffd'))

    def test_check_running_mojibake_failure_text_is_unknown(self):
        self.assertIsNone(wciv._check_running('[SC] OpenService \ufffd\ufffd 1060:'))

    def test_check_shadows_mojibake_is_unknown(self):
        # 乱码让「没有」失配时，绝不能因为没看到「没有」就判卷影还在（假绿）
        self.assertIsNone(wciv._check_shadows('vssadmin \ufffd\ufffd\ufffd'))

    def test_check_signature_age_mojibake_is_unknown(self):
        self.assertIsNone(wciv._check_signature_age('3\ufffd'))

    def test_check_clean_git_mojibake_is_unknown(self):
        self.assertIsNone(wciv._check_clean_git('\ufffd\ufffd changed'))

    def test_collect_posture_with_mojibake_runner_marks_unknown(self):
        """整条链路：runner 返回乱码 → 所有资产「未知」，证据里写明原因。"""

        class MojibakeRunner:
            def __init__(self):
                self.calls = 0

            def __call__(self, args, timeout=0):
                self.calls += 1
                return subprocess.CompletedProcess(args, 0, 'STATE : 4 RUNNING \ufffd', '')

        runner = MojibakeRunner()
        assets = wciv.collect_posture(runner=runner)

        self.assertEqual(runner.calls, len(assets), 'runner 注入点必须仍然有效')
        self.assertTrue(all(a.healthy is None for a in assets),
                        '乱码输出不允许判成健康：%r'
                        % [(a.id, a.healthy) for a in assets if a.healthy is not None])
        self.assertTrue(all('解码失败' in a.evidence for a in assets),
                        '未知原因应写明解码失败')

    def test_collect_posture_never_calls_real_subprocess_when_runner_injected(self):
        """注入 runner 时不得回落到真实子进程（保持可测试性）。"""
        def boom(*_args, **_kwargs):
            raise AssertionError('collect_posture 不应在注入 runner 时调用 subprocess.run')

        calls = []

        def runner(args, timeout=0):
            calls.append(list(args))
            return subprocess.CompletedProcess(args, 0, 'RUNNING', '')

        with mock.patch.object(wciv.subprocess, 'run', side_effect=boom):
            assets = wciv.collect_posture(runner=runner)
        self.assertTrue(assets)
        self.assertEqual(len(calls), len(assets), '每个资产都应经注入的 runner 探测')


class TestChineseMatchingStillWorks(unittest.TestCase):
    """解码正确时，中文判据必须照常生效（修复不能把判据本身改弱）。"""

    def test_running_failure_in_chinese_is_not_running(self):
        self.assertIs(wciv._check_running('服务未运行 失败'), False)

    def test_running_english_states(self):
        self.assertIs(wciv._check_running('STATE : 4 RUNNING'), True)
        self.assertIs(wciv._check_running('STATE : 1 STOPPED'), False)
        self.assertIs(wciv._check_running('NOT FOUND'), False)

    def test_running_unknown_text_stays_unknown(self):
        self.assertIsNone(wciv._check_running(''))
        self.assertIsNone(wciv._check_running('SERVICE_NAME: Sysmon64'))

    def test_shadows_no_items_in_chinese(self):
        self.assertIs(wciv._check_shadows('没有项目'), False)

    def test_shadows_english_no_items(self):
        self.assertIs(wciv._check_shadows('No items found in the shadow copy set.'), False)

    def test_shadows_present_is_true(self):
        self.assertIs(wciv._check_shadows('卷影副本 ID: {69519de5-67f7-4ba7}'), True)

    def test_shadows_empty_output_is_unknown(self):
        self.assertIsNone(wciv._check_shadows('   \r\n'))

    def test_collect_posture_with_chinese_failure_text_marks_broken(self):
        """端到端：中文失败文本经 runner 注入后仍判**失效**（False），不是未知。"""

        def runner(args, timeout=0):
            exe = os.path.basename(str(args[0])).lower()
            if exe.startswith('powershell'):
                return subprocess.CompletedProcess(args, 0, '', '')
            if exe.startswith('sc'):
                return subprocess.CompletedProcess(args, 0, '服务未运行 失败', '')
            if exe.startswith('vssadmin'):
                return subprocess.CompletedProcess(args, 0, '没有找到卷影副本', '')
            return subprocess.CompletedProcess(args, 0, '', '')

        assets = {a.id: a.healthy for a in wciv.collect_posture(runner=runner)}
        self.assertIs(assets['sensor'], False, 'Sysmon 失败文本必须判失效')
        self.assertIs(assets['recovery'], False, '中文「没有找到」必须判无卷影')


if __name__ == '__main__':
    unittest.main(verbosity=2)
