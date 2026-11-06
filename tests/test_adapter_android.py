# -*- coding: utf-8 -*-
"""adapters/android 的单元测试（标准库 unittest，任何平台都能跑）。

**不需要真机、不需要 adb**：样本是按 adb 输出格式**构造的自洽样例**，
不是从真实 Android 设备抓取的日志。覆盖：
安装包列表/单包详情/设备管理员/设置项的解析、风险判定规则、
畸形行容错、离线目录与单文件回放、真实采集的 subprocess 边界（mock）、
``act()`` 干跑与 ``dry_run=False`` 拒绝、``verify()`` 结构。

运行：python -m unittest discover -s tests -p "test_*.py"
"""
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import adapters.android as android_pkg
from adapters.android import AndroidAdapter
from adapters.android import adb as android_adb

# ---------------------------------------------------------------- 固定样本
# 说明：以下为 adb 输出格式的**构造样例**（字符级自洽），
# 不依赖本机 adb/真机，因此在 Windows CI 上也能验证解析逻辑。

SAMPLE_PM_LIST = [
    'package:/system/priv-app/Settings/Settings.apk=com.android.settings installer=null',
    'package:/data/app/~~abc==/com.example.chat-xyz==/base.apk='
    'com.example.chat installer=com.android.vending',
    'package:/data/app/~~def==/com.example.sideload-uvw==/base.apk='
    'com.example.sideload installer=com.example.unknownstore',
    'package:/data/app/~~ghi==/com.example.risk-123==/base.apk=com.example.risk',
]

SAMPLE_DUMPSYS_CHAT = [
    'Packages:',
    '  Package [com.example.chat] (d4e5f6):',
    '    userId=10124',
    '    codePath=/data/app/~~abc==/com.example.chat-xyz==/base.apk',
    '    versionName=2.4.1',
    '    versionCode=241 minSdk=24 targetSdk=33',
    '    firstInstallTime=2026-09-01 09:00:00',
    '    lastUpdateTime=2026-10-02 10:00:00',
    '    installerPackageName=com.android.vending',
    '    requested permissions:',
    '      android.permission.INTERNET',
    '      android.permission.CAMERA',
    '    runtime permissions:',
    '      android.permission.CAMERA: granted=true, flags=[ USER_SET ]',
]

SAMPLE_DUMPSYS_RISK = [
    'Packages:',
    '  Package [com.example.risk] (a1b2c3):',
    '    userId=10123',
    '    codePath=/data/app/~~ghi==/com.example.risk-123==/base.apk',
    '    versionName=1.0.3',
    '    versionCode=103 minSdk=24 targetSdk=33',
    '    firstInstallTime=2026-10-01 10:00:00',
    '    lastUpdateTime=2026-10-03 12:34:56',
    '    installerPackageName=null',
    '    requested permissions:',
    '      android.permission.INTERNET',
    '      android.permission.BIND_ACCESSIBILITY_SERVICE',
    '      android.permission.SYSTEM_ALERT_WINDOW',
    '    install permissions:',
    '      android.permission.INTERNET: granted=true',
    '    runtime permissions:',
    '      android.permission.SYSTEM_ALERT_WINDOW: granted=true, flags=[ USER_SET ]',
]

SAMPLE_DEVICE_POLICY = [
    'Current Device Policy Manager state:',
    '  User 0:',
    '    mAdminList:',
    '      com.example.mdm/.AdminReceiver',
    '      com.example.risk/.DeviceAdmin',
    '    mDeviceOwnerName: com.example.mdm/.AdminReceiver',
]

SAMPLE_SETTINGS = [
    'adb_enabled=1',
    'development_settings_enabled=1',
    'install_non_market_apps=0',
]

#: 文档 ``docs/platforms/android.md`` 第 8 节展示的样例（按此顺序拼接）
DOC_SAMPLE_LINES = (SAMPLE_PM_LIST + SAMPLE_DUMPSYS_CHAT + SAMPLE_DUMPSYS_RISK
                    + SAMPLE_DEVICE_POLICY + SAMPLE_SETTINGS)
#: 上述样例按 UTF-8、``\\n`` 连接后的 sha256（不含结尾换行）
DOC_SAMPLE_DIGEST = 'c674e741f58adcfb2fc7d5a553c1601913af77d95b56329bd1f043a4f3c0ed59'


# ---------------------------------------------------------------- 测试工具

def _fake_adb_run(calls, fail_pm=False, fail_dumpsys=False):
    """构造 ``subprocess.run`` 的假实现：按 adb 参数返回固定样本。"""
    def _run(args, **kwargs):
        calls.append((list(args), dict(kwargs)))
        if 'devices' in args:
            return SimpleNamespace(
                returncode=0,
                stdout='List of devices attached\nR58M12345\tdevice\n\n',
                stderr='')
        if 'pm' in args and 'list' in args:
            if fail_pm:
                return SimpleNamespace(returncode=2, stdout='',
                                       stderr='error: device offline')
            return SimpleNamespace(returncode=0,
                                   stdout='\n'.join(SAMPLE_PM_LIST) + '\n',
                                   stderr='')
        if 'device_policy' in args:
            return SimpleNamespace(returncode=0,
                                   stdout='\n'.join(SAMPLE_DEVICE_POLICY) + '\n',
                                   stderr='')
        if 'dumpsys' in args:
            if fail_dumpsys:
                return SimpleNamespace(returncode=1, stdout='',
                                       stderr='dumpsys failed')
            package = args[-1]
            table = {
                'com.example.chat': SAMPLE_DUMPSYS_CHAT,
                'com.example.risk': SAMPLE_DUMPSYS_RISK,
            }
            return SimpleNamespace(
                returncode=0,
                stdout='\n'.join(table.get(package, [])) + '\n',
                stderr='')
        if 'settings' in args:
            key = args[-1]
            table = {
                'adb_enabled': '1',
                'development_settings_enabled': '1',
                'install_non_market_apps': '0',
            }
            return SimpleNamespace(returncode=0,
                                   stdout=table.get(key, 'null') + '\n',
                                   stderr='')
        return SimpleNamespace(returncode=0, stdout='', stderr='')
    return _run


def _write_lines(path, lines):
    with io.open(path, 'w', encoding='utf-8', newline='\n') as handle:
        handle.write('\n'.join(lines) + '\n')


# ================================================================ 包列表解析
class ParsePackageListTest(unittest.TestCase):
    def test_basic_path_and_installer(self):
        packages = android_adb.parse_package_list('\n'.join(SAMPLE_PM_LIST))
        self.assertEqual(sorted(packages), [
            'com.android.settings', 'com.example.chat',
            'com.example.risk', 'com.example.sideload',
        ])
        chat = packages['com.example.chat']
        self.assertEqual(chat.installer, 'com.android.vending')
        self.assertTrue(chat.installer_trusted)
        self.assertEqual(chat.path,
                         '/data/app/~~abc==/com.example.chat-xyz==/base.apk')

    def test_base64_padding_in_data_path(self):
        # Android 11+ 的 /data/app 路径含 base64 的 "==" 填充：
        # 必须从最后一个 '=' 切分，否则包名/路径会被截断。
        text = ('package:/data/app/~~Zm9vYmFy==/com.example.app-abc==/base.apk='
                'com.example.app')
        package = android_adb.parse_package_list(text)['com.example.app']
        self.assertEqual(package.path,
                         '/data/app/~~Zm9vYmFy==/com.example.app-abc==/base.apk')

    def test_null_installer_normalized_to_empty(self):
        packages = android_adb.parse_package_list(
            'package:/system/app/Foo/Foo.apk=com.foo installer=null\n'
            'package:com.bar installer=unknown\n')
        self.assertEqual(packages['com.foo'].installer, '')
        self.assertEqual(packages['com.bar'].installer, '')

    def test_system_path_detection(self):
        packages = android_adb.parse_package_list('\n'.join([
            'package:/system/priv-app/Settings/Settings.apk=com.android.settings',
            'package:/product/app/Chrome/Chrome.apk=com.android.chrome',
            'package:/data/app/~~x==/com.example.app-y==/base.apk=com.example.app',
        ]))
        self.assertTrue(packages['com.android.settings'].is_system)
        self.assertTrue(packages['com.android.chrome'].is_system)
        self.assertFalse(packages['com.example.app'].is_system)

    def test_duplicate_lines_merged(self):
        packages = android_adb.parse_package_list(
            'package:com.example.app\n'
            'package:/data/app/~~x==/com.example.app-y==/base.apk='
            'com.example.app installer=com.android.vending\n')
        package = packages['com.example.app']
        self.assertTrue(package.path.endswith('/base.apk'))
        self.assertEqual(package.installer, 'com.android.vending')

    def test_malformed_lines_skipped(self):
        packages = android_adb.parse_package_list(
            'error: device unauthorized\n'
            'package:\n'
            'package:   \n'
            'package:/a.apk=\n'
            'not a package line\n'
            'package:/b.apk=com.good\n')
        self.assertEqual(sorted(packages), ['com.good'])

    def test_empty_text(self):
        self.assertEqual(android_adb.parse_package_list(''), {})
        self.assertEqual(android_adb.parse_package_list(None), {})


# ================================================================ 单包详情解析
class ParsePackageDumpTest(unittest.TestCase):
    def setUp(self):
        self.package = android_adb.parse_package_dump('\n'.join(SAMPLE_DUMPSYS_CHAT))

    def test_basic_fields(self):
        self.assertIsNotNone(self.package)
        self.assertEqual(self.package.name, 'com.example.chat')
        self.assertEqual(self.package.version_name, '2.4.1')
        self.assertEqual(self.package.version_code, 241)
        self.assertEqual(self.package.installer, 'com.android.vending')
        self.assertTrue(self.package.installer_trusted)
        self.assertIn('2026-10-02', self.package.last_update_time)
        self.assertFalse(self.package.is_system)

    def test_requested_and_granted_permissions(self):
        self.assertEqual(self.package.permissions,
                         ['android.permission.CAMERA', 'android.permission.INTERNET'])
        self.assertEqual(self.package.granted_permissions,
                         ['android.permission.CAMERA'])

    def test_section_boundary_stops_permissions(self):
        text = '\n'.join([
            'Package [com.example.bound] (x):',
            '  codePath=/data/app/x/base.apk',
            '  requested permissions:',
            '    android.permission.INTERNET',
            '  other section:',
            '    android.permission.CAMERA',
        ])
        package = android_adb.parse_package_dump(text)
        self.assertEqual(package.permissions, ['android.permission.INTERNET'])

    def test_missing_header_uses_package_argument(self):
        text = ('  codePath=/data/app/y/base.apk\n'
                '  installerPackageName=com.xiaomi.market\n'
                '  requested permissions:\n'
                '    android.permission.BIND_ACCESSIBILITY_SERVICE\n')
        package = android_adb.parse_package_dump(text, package='com.example.fromargs')
        self.assertEqual(package.name, 'com.example.fromargs')
        self.assertEqual(package.installer, 'com.xiaomi.market')
        self.assertEqual(package.high_risk_permissions,
                         ['android.permission.BIND_ACCESSIBILITY_SERVICE'])

    def test_no_header_no_argument_returns_none(self):
        self.assertIsNone(android_adb.parse_package_dump('error: package not found'))
        self.assertIsNone(android_adb.parse_package_dump(''))

    def test_truncated_lines_tolerated(self):
        text = '\n'.join([
            'Package [com.example.trunc] (x):',
            '  versionCode=abc',
            '  installerPackageName=',
            '  requested permissions:',
            '    android.permission.INTERNET: granted=true',
        ])
        package = android_adb.parse_package_dump(text)
        self.assertEqual(package.name, 'com.example.trunc')
        self.assertIsNone(package.version_code)
        self.assertEqual(package.installer, '')
        self.assertEqual(package.permissions, ['android.permission.INTERNET'])

    def test_merge_package_fills_empty_fields(self):
        base = android_adb.PackageInfo(name='com.example.app',
                                       path='/data/app/x/base.apk')
        extra = android_adb.PackageInfo(
            name='com.example.app', installer='com.android.vending',
            version_name='1.0',
            permissions=['android.permission.INTERNET'])
        merged = android_adb.merge_package(base, extra)
        self.assertEqual(merged.path, '/data/app/x/base.apk')
        self.assertEqual(merged.installer, 'com.android.vending')
        self.assertEqual(merged.version_name, '1.0')
        self.assertIn('android.permission.INTERNET', merged.permissions)


# ================================================================ settings 解析
class ParseSettingsTest(unittest.TestCase):
    def test_parse_setting_value_takes_first_non_empty_line(self):
        self.assertEqual(android_adb.parse_setting_value('\n  1\n'), '1')
        self.assertEqual(android_adb.parse_setting_value('null\n'), 'null')
        self.assertEqual(android_adb.parse_setting_value(''), '')

    def test_parse_bool_setting_variants(self):
        cases = {
            '1': True, 'true': True, 'YES': True, 'on': True,
            '0': False, 'false': False, 'no': False, 'off': False,
            'null': None, '': None, 'whatever': None, None: None,
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(android_adb.parse_bool_setting(raw), expected)

    def test_parse_settings_text_key_value(self):
        settings = android_adb.parse_settings_text('\n'.join(SAMPLE_SETTINGS))
        self.assertEqual(settings['adb_enabled'], '1')
        self.assertEqual(settings['install_non_market_apps'], '0')

    def test_parse_settings_text_comments_and_colons(self):
        settings = android_adb.parse_settings_text(
            '# comment\n\nadb_enabled: 1\n  development_settings_enabled=0\n')
        self.assertEqual(settings, {'adb_enabled': '1',
                                    'development_settings_enabled': '0'})

    def test_bare_value_only_with_default_key(self):
        self.assertEqual(android_adb.parse_settings_text('1\n'), {})
        self.assertEqual(android_adb.parse_settings_text('1\n', default_key='adb_enabled'),
                         {'adb_enabled': '1'})

    def test_permission_like_lines_in_settings_ignored(self):
        settings = android_adb.parse_settings_text(
            'adb_enabled=1\nandroid.permission.X=1\n')
        self.assertNotIn('android.permission.X', settings)


# ================================================================ 设备管理员解析
class ParseDevicePolicyTest(unittest.TestCase):
    def test_admin_list_section(self):
        admins = android_adb.parse_device_policy('\n'.join(SAMPLE_DEVICE_POLICY))
        self.assertEqual([admin.component for admin in admins],
                         ['com.example.mdm/.AdminReceiver',
                          'com.example.risk/.DeviceAdmin'])
        self.assertEqual(admins[0].package, 'com.example.mdm')

    def test_token_admin_line(self):
        admins = android_adb.parse_device_policy(
            '  Admin: com.example.token/.AdminReceiver\n')
        self.assertEqual([admin.component for admin in admins],
                         ['com.example.token/.AdminReceiver'])

    def test_no_admin_context_returns_empty(self):
        self.assertEqual(android_adb.parse_device_policy(
            'some.random/path\nUser 0:\n  flag=1\n'), [])

    def test_duplicate_components_deduplicated(self):
        text = ('Active admins:\n'
                '  com.example.mdm/.Admin\n'
                'Admin: com.example.mdm/.Admin\n')
        admins = android_adb.parse_device_policy(text)
        self.assertEqual(len(admins), 1)

    def test_device_owner_line_not_double_counted(self):
        admins = android_adb.parse_device_policy('\n'.join(SAMPLE_DEVICE_POLICY))
        self.assertEqual(len(admins), 2)

    def test_malformed_lines_skipped(self):
        text = ('mAdminList:\n'
                '  garbage-without-slash\n'
                '  com.example.mdm/.Admin\n'
                '  /broken/component\n')
        admins = android_adb.parse_device_policy(text)
        self.assertEqual([admin.component for admin in admins],
                         ['com.example.mdm/.Admin'])


# ================================================================ 风险判定
class RiskJudgmentTest(unittest.TestCase):
    def _packages(self, lines):
        return android_adb.parse_package_list('\n'.join(lines))

    def test_trusted_store_no_installer_finding(self):
        packages = self._packages([
            'package:/data/app/x==/com.tool-a==/base.apk=com.tool installer=com.android.vending'])
        findings = android_adb.risky_packages(packages)
        self.assertEqual([(f.risk, f.level) for f in findings], [])

    def test_non_store_installer(self):
        packages = self._packages([
            'package:/data/app/x==/com.tool-a==/base.apk=com.tool installer=com.evil.store'])
        findings = android_adb.risky_packages(packages)
        self.assertEqual([(f.subject, f.risk, f.level) for f in findings],
                         [('com.tool', 'installer_not_store', 'medium')])
        self.assertEqual(findings[0].evidence['installer'], 'com.evil.store')

    def test_missing_installer_for_user_app(self):
        packages = self._packages([
            'package:/data/app/x==/com.tool-a==/base.apk=com.tool'])
        findings = android_adb.risky_packages(packages)
        self.assertEqual([(f.risk, f.level) for f in findings],
                         [('installer_missing', 'low')])

    def test_system_app_missing_installer_exempt(self):
        packages = self._packages([
            'package:/system/priv-app/Settings/Settings.apk=com.android.settings'])
        self.assertEqual(android_adb.risky_packages(packages), [])

    def test_high_risk_permission_levels(self):
        package = android_adb.PackageInfo(
            name='com.risk', path='/data/app/x/base.apk',
            permissions=['android.permission.BIND_ACCESSIBILITY_SERVICE',
                         'android.permission.SYSTEM_ALERT_WINDOW',
                         'android.permission.INTERNET'])
        findings = android_adb.risky_packages(package)
        self.assertIn(('high_risk_permission', 'high'),
                      [(f.risk, f.level) for f in findings])
        self.assertIn(('high_risk_permission', 'medium'),
                      [(f.risk, f.level) for f in findings])
        # 普通权限不产生判定
        self.assertEqual(len([f for f in findings
                              if f.risk == 'high_risk_permission']), 2)

    def test_device_admin_active(self):
        packages = self._packages([
            'package:/data/app/x==/com.risk-a==/base.apk=com.risk'])
        admins = android_adb.parse_device_policy(
            'mAdminList:\n  com.risk/.Admin\n')
        findings = android_adb.risky_packages(packages, admins=admins)
        admin_findings = [f for f in findings if f.risk == 'device_admin_active']
        self.assertEqual(len(admin_findings), 1)
        self.assertEqual(admin_findings[0].level, 'high')
        self.assertEqual(admin_findings[0].evidence['components'], ['com.risk/.Admin'])

    def test_device_admin_without_package_list(self):
        # 只回放了 device_policy（没有安装列表）也要能报管理员风险
        admins = android_adb.parse_device_policy('\n'.join(SAMPLE_DEVICE_POLICY))
        findings = android_adb.risky_packages({}, admins=admins)
        self.assertEqual(sorted((f.subject, f.risk) for f in findings),
                         [('com.example.mdm', 'device_admin_active'),
                          ('com.example.risk', 'device_admin_active')])

    def test_device_settings_findings(self):
        findings = android_adb.risky_packages(
            {}, settings={'adb_enabled': '1',
                          'development_settings_enabled': '1',
                          'install_non_market_apps': '1'})
        self.assertEqual([(f.subject, f.risk, f.level) for f in findings], [
            ('device', 'adb_enabled', 'medium'),
            ('device', 'development_settings_enabled', 'low'),
            ('device', 'unknown_sources_enabled', 'medium'),
        ])

    def test_settings_off_no_findings(self):
        findings = android_adb.risky_packages(
            {}, settings={'adb_enabled': '0',
                          'development_settings_enabled': '0',
                          'install_non_market_apps': '0'})
        self.assertEqual(findings, [])

    def test_findings_sorted_and_serializable(self):
        packages = self._packages([
            'package:/data/app/x==/com.b-a==/base.apk=com.b installer=com.evil',
            'package:/data/app/x==/com.a-a==/base.apk=com.a']
            + ['package:/system/app/S.apk=com.s'])
        findings = android_adb.risky_packages(packages)
        self.assertEqual([f.subject for f in findings], ['com.a', 'com.b'])
        for finding in findings:
            json.loads(json.dumps(finding.to_dict(), ensure_ascii=False))

    def test_highest_level(self):
        findings = android_adb.risky_packages(
            {'com.x': android_adb.PackageInfo(
                name='com.x', path='/data/app/x/base.apk',
                installer='com.evil.store')})
        self.assertEqual(android_adb.highest_level(findings), 'medium')
        self.assertEqual(android_adb.highest_level([]), '')


# ================================================================ artifact 识别
class ArtifactKindTest(unittest.TestCase):
    def test_artifact_kind_from_name(self):
        cases = {
            'pm-list.txt': 'pm',
            'packages.txt': 'pm',
            'dumpsys-package-com.example.app.txt': 'package',
            'dumpsys_device_policy.txt': 'device_policy',
            'device-policy.txt': 'device_policy',
            'settings.txt': 'settings',
            'settings-adb_enabled.txt': 'settings',
            'notes.txt': '',
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(android_adb.artifact_kind_from_name(name), expected)

    def test_guess_artifact_kind_by_content(self):
        self.assertEqual(android_adb.guess_artifact_kind(
            '\n'.join(SAMPLE_PM_LIST)), 'pm')
        self.assertEqual(android_adb.guess_artifact_kind(
            '\n'.join(SAMPLE_DUMPSYS_RISK)), 'package')
        self.assertEqual(android_adb.guess_artifact_kind(
            '\n'.join(SAMPLE_DEVICE_POLICY)), 'device_policy')
        self.assertEqual(android_adb.guess_artifact_kind(
            '\n'.join(SAMPLE_SETTINGS)), 'settings')
        self.assertEqual(android_adb.guess_artifact_kind('random text'), '')

    def test_parse_adb_devices(self):
        text = ('List of devices attached\n'
                'R58M12345\tdevice\n'
                'emulator-5554\toffline\n'
                '* daemon started successfully\n'
                'ABCDEF\tunauthorized\n')
        devices = android_adb.parse_adb_devices(text)
        self.assertEqual([(d['serial'], d['state']) for d in devices],
                         [('R58M12345', 'device'),
                          ('emulator-5554', 'offline'),
                          ('ABCDEF', 'unauthorized')])


# ================================================================ 离线回放
class OfflineReplayTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aegis-android-')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write_sample_dir(self):
        directory = os.path.join(self.tmp, 'sample')
        os.makedirs(directory)
        _write_lines(os.path.join(directory, 'pm-list.txt'), SAMPLE_PM_LIST)
        _write_lines(os.path.join(directory, 'dumpsys-package-com.example.chat.txt'),
                     SAMPLE_DUMPSYS_CHAT)
        _write_lines(os.path.join(directory, 'dumpsys-package-com.example.risk.txt'),
                     SAMPLE_DUMPSYS_RISK)
        _write_lines(os.path.join(directory, 'device-policy.txt'),
                     SAMPLE_DEVICE_POLICY)
        _write_lines(os.path.join(directory, 'settings.txt'), SAMPLE_SETTINGS)
        return directory

    def _package_events(self, events):
        return {event.target['package']: event for event in events
                if event.target.get('android_kind') == 'package'}

    def test_collect_dir_full_sample(self):
        directory = self._write_sample_dir()
        adapter = AndroidAdapter(host='android-test')
        events = adapter.collect(directory)
        self.assertEqual(adapter.last_error, '')
        self.assertEqual(len(events), 9)  # 4 包 + 2 管理员 + 3 设置项
        self.assertTrue(all(event.os == 'android' for event in events))
        self.assertTrue(all(event.host == 'android-test' for event in events))
        # 第三方应用 = file_create，系统预装/状态类 = other
        self.assertEqual(sorted(event.event_type for event in events),
                         ['file_create'] * 3 + ['other'] * 6)

    def test_package_events_carry_installer_and_risk_codes(self):
        adapter = AndroidAdapter(host='android-test')
        events = adapter.collect(self._write_sample_dir())
        packages = self._package_events(events)

        system = packages['com.android.settings']
        self.assertTrue(system.target['system'])
        self.assertEqual(system.event_type, 'other')
        self.assertEqual(system.target['collect_source'], 'replay')

        chat = packages['com.example.chat']
        self.assertEqual(chat.event_type, 'file_create')
        self.assertEqual(chat.target['installer'], 'com.android.vending')
        self.assertTrue(chat.target['installer_trusted'])
        self.assertEqual(chat.target['version_name'], '2.4.1')
        self.assertEqual(chat.target['version_code'], 241)
        self.assertEqual(chat.target['risk_codes'], [])

        risk = packages['com.example.risk']
        self.assertEqual(risk.target['risk_level'], 'high')
        self.assertEqual(sorted(risk.target['risk_codes']), [
            'device_admin_active', 'high_risk_permission', 'installer_missing'])
        self.assertEqual(risk.target['high_risk_permissions'], [
            'android.permission.BIND_ACCESSIBILITY_SERVICE',
            'android.permission.SYSTEM_ALERT_WINDOW'])
        self.assertEqual(risk.raw_source, 'adb:pm')

    def test_admin_and_setting_events(self):
        adapter = AndroidAdapter(host='android-test')
        events = adapter.collect(self._write_sample_dir())
        admins = [event for event in events
                  if event.target.get('android_kind') == 'device_admin']
        self.assertEqual(sorted(event.target['component'] for event in admins),
                         ['com.example.mdm/.AdminReceiver',
                          'com.example.risk/.DeviceAdmin'])
        self.assertTrue(all(event.target['active'] for event in admins))
        self.assertTrue(all(event.raw_source == 'adb:device_policy'
                            for event in admins))

        settings = {event.target['key']: event for event in events
                    if event.target.get('android_kind') == 'setting'}
        self.assertEqual(sorted(settings),
                         ['adb_enabled', 'development_settings_enabled',
                          'install_non_market_apps'])
        adb_event = settings['adb_enabled']
        self.assertTrue(adb_event.target['bool'])
        self.assertEqual(adb_event.target['risk_codes'], ['adb_enabled'])
        self.assertEqual(adb_event.target['risk_level'], 'medium')
        self.assertFalse(settings['install_non_market_apps'].target['bool'])

    def test_last_findings_cached(self):
        adapter = AndroidAdapter(host='android-test')
        adapter.collect(self._write_sample_dir())
        self.assertEqual(len(adapter.last_findings), 8)
        self.assertEqual(
            sorted((finding.subject, finding.risk) for finding in adapter.last_findings),
            [('com.example.mdm', 'device_admin_active'),
             ('com.example.risk', 'device_admin_active'),
             ('com.example.risk', 'high_risk_permission'),
             ('com.example.risk', 'high_risk_permission'),
             ('com.example.risk', 'installer_missing'),
             ('com.example.sideload', 'installer_not_store'),
             ('device', 'adb_enabled'),
             ('device', 'development_settings_enabled')])

    def test_collect_single_pm_file(self):
        path = os.path.join(self.tmp, 'pm-list.txt')
        _write_lines(path, SAMPLE_PM_LIST)
        events = AndroidAdapter(host='h').collect(path)
        self.assertEqual(len(events), 4)
        self.assertEqual(sorted(event.event_type for event in events),
                         ['file_create', 'file_create', 'file_create', 'other'])

    def test_collect_single_dumpsys_file(self):
        path = os.path.join(self.tmp, 'dumpsys-package-com.example.chat.txt')
        _write_lines(path, SAMPLE_DUMPSYS_CHAT)
        events = AndroidAdapter(host='h').collect(path)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].target['package'], 'com.example.chat')
        self.assertEqual(events[0].target['version_name'], '2.4.1')

    def test_collect_single_policy_file(self):
        path = os.path.join(self.tmp, 'device-policy.txt')
        _write_lines(path, SAMPLE_DEVICE_POLICY)
        adapter = AndroidAdapter(host='h')
        events = adapter.collect(path)
        self.assertEqual(len(events), 2)
        self.assertTrue(all(event.target['android_kind'] == 'device_admin'
                            for event in events))
        self.assertEqual(len(adapter.last_findings), 2)

    def test_collect_single_settings_file(self):
        path = os.path.join(self.tmp, 'settings.txt')
        _write_lines(path, SAMPLE_SETTINGS)
        events = AndroidAdapter(host='h').collect(path)
        self.assertEqual(len(events), 3)

    def test_collect_single_settings_key_file(self):
        path = os.path.join(self.tmp, 'settings-adb_enabled.txt')
        _write_lines(path, ['1'])
        events = AndroidAdapter(host='h').collect(path)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].target['key'], 'adb_enabled')
        self.assertTrue(events[0].target['bool'])

    def test_collect_explicit_kind_overrides_filename(self):
        path = os.path.join(self.tmp, 'data.txt')
        _write_lines(path, SAMPLE_DUMPSYS_CHAT)
        events = AndroidAdapter(host='h').collect(path, kind='package')
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].target['package'], 'com.example.chat')

    def test_collect_missing_path(self):
        adapter = AndroidAdapter()
        self.assertEqual(adapter.collect(os.path.join(self.tmp, 'nope')), [])
        self.assertIn('不存在', adapter.last_error)

    def test_collect_unknown_file(self):
        path = os.path.join(self.tmp, 'notes.txt')
        _write_lines(path, ['hello world'])
        adapter = AndroidAdapter()
        self.assertEqual(adapter.collect(path), [])
        self.assertIn('无法识别', adapter.last_error)

    def test_collect_dir_without_recognized_files(self):
        directory = os.path.join(self.tmp, 'empty')
        os.makedirs(directory)
        _write_lines(os.path.join(directory, 'notes.txt'), ['hello'])
        adapter = AndroidAdapter()
        self.assertEqual(adapter.collect(directory), [])
        self.assertIn('目录中未找到', adapter.last_error)

    def test_collect_dir_tolerates_junk_file_and_bad_lines(self):
        directory = self._write_sample_dir()
        _write_lines(os.path.join(directory, 'extra-junk.txt'), ['!!! not adb output'])
        # 在 pm 列表里混入畸形行
        _write_lines(os.path.join(directory, 'pm-list.txt'),
                     SAMPLE_PM_LIST + ['garbage line', 'package:'])
        events = AndroidAdapter(host='h').collect(directory)
        self.assertEqual(len(events), 9)

    def test_collect_limit(self):
        events = AndroidAdapter(host='h').collect(self._write_sample_dir(), limit=2)
        self.assertEqual(len(events), 2)

    def test_collect_stdin(self):
        adapter = AndroidAdapter(host='h')
        with mock.patch('sys.stdin', io.StringIO('\n'.join(SAMPLE_PM_LIST) + '\n')):
            events = adapter.collect('-')
        self.assertEqual(len(events), 4)
        self.assertEqual(events[0].target['collect_source'], 'replay')

    def test_event_json_serializable(self):
        events = AndroidAdapter(host='h').collect(self._write_sample_dir())
        for event in events:
            payload = json.dumps(event.to_dict(), ensure_ascii=False)
            self.assertIn('"android"', payload)


# ================================================================ 真实采集（mock）
class LiveCollectTest(unittest.TestCase):
    def test_collect_live_without_adb(self):
        adapter = AndroidAdapter()
        with mock.patch.object(AndroidAdapter, '_find_adb', return_value=''):
            self.assertEqual(adapter.collect(), [])
        self.assertIn('adb', adapter.last_error)

    def test_collect_live_happy_path(self):
        calls = []
        adapter = AndroidAdapter(host='android-test')
        with mock.patch.object(AndroidAdapter, '_find_adb',
                               return_value=r'C:\platform-tools\adb.exe'), \
                mock.patch('adapters.android.adapter.subprocess.run',
                           side_effect=_fake_adb_run(calls)):
            events = adapter.collect()
        self.assertEqual(adapter.last_error, '')
        self.assertEqual(len(events), 9)
        self.assertTrue(all(event.target['collect_source'] == 'live'
                            for event in events))
        # 所有 adb 调用都走参数数组 + shell=False + 超时
        for args, kwargs in calls:
            self.assertFalse(kwargs.get('shell'))
            self.assertIn('timeout', kwargs)
        # 多设备/指定设备时通过 -s <serial> 选择设备
        self.assertTrue(any('-s' in args and 'R58M12345' in args
                            for args, _ in calls))
        self.assertEqual(len(adapter.last_findings), 8)

    def test_collect_live_pm_failure(self):
        calls = []
        adapter = AndroidAdapter()
        with mock.patch.object(AndroidAdapter, '_find_adb',
                               return_value='adb'), \
                mock.patch('adapters.android.adapter.subprocess.run',
                           side_effect=_fake_adb_run(calls, fail_pm=True)):
            self.assertEqual(adapter.collect(), [])
        self.assertIn('pm list packages', adapter.last_error)

    def test_collect_live_unauthorized_device(self):
        adapter = AndroidAdapter()

        def fake_run(args, **kwargs):
            return SimpleNamespace(
                returncode=0,
                stdout='List of devices attached\nR58M12345\tunauthorized\n\n',
                stderr='')

        with mock.patch.object(AndroidAdapter, '_find_adb', return_value='adb'), \
                mock.patch('adapters.android.adapter.subprocess.run',
                           side_effect=fake_run):
            self.assertEqual(adapter.collect(), [])
        self.assertIn('未检测到状态为 device', adapter.last_error)

    def test_collect_live_explicit_serial_not_online(self):
        calls = []
        adapter = AndroidAdapter(serial='OTHER')
        with mock.patch.object(AndroidAdapter, '_find_adb', return_value='adb'), \
                mock.patch('adapters.android.adapter.subprocess.run',
                           side_effect=_fake_adb_run(calls)):
            self.assertEqual(adapter.collect(), [])
        self.assertIn('OTHER', adapter.last_error)

    def test_collect_live_dumpsys_failure_not_fatal(self):
        calls = []
        adapter = AndroidAdapter()
        with mock.patch.object(AndroidAdapter, '_find_adb', return_value='adb'), \
                mock.patch('adapters.android.adapter.subprocess.run',
                           side_effect=_fake_adb_run(calls, fail_dumpsys=True)):
            events = adapter.collect()
        self.assertEqual(len(events), 9)  # pm 成功，dumpsys 失败只降级不中断
        self.assertTrue(adapter.notes)
        self.assertIn('dumpsys', adapter.notes[0])


# ================================================================ act（永远干跑）
class ActionTest(unittest.TestCase):
    def test_act_dry_run(self):
        adapter = AndroidAdapter()
        result = adapter.act('uninstall_package', {'package': 'com.example.risk'})
        self.assertTrue(result['dry_run'])
        self.assertEqual(result['commands'], [])
        self.assertEqual(result['tier'], 3)
        self.assertTrue(result['read_only'])
        self.assertIn('Tier 3', result['note'])
        self.assertEqual(result['params'], {'package': 'com.example.risk'})

    def test_act_never_calls_subprocess(self):
        with mock.patch('adapters.android.adapter.subprocess.run') as runner:
            AndroidAdapter().act('uninstall_package', {'package': 'x'})
        runner.assert_not_called()

    def test_act_dry_run_false_raises(self):
        adapter = AndroidAdapter()
        with self.assertRaises(NotImplementedError):
            adapter.act('uninstall_package', {'package': 'x'}, dry_run=False)
        with self.assertRaises(NotImplementedError):
            adapter.act('any_action', dry_run=False)

    def test_act_result_json_serializable(self):
        result = AndroidAdapter().act('whitelist', {'package': 'com.example.app'})
        json.loads(json.dumps(result, ensure_ascii=False))


# ================================================================ verify
class VerifyTest(unittest.TestCase):
    def test_metadata(self):
        adapter = AndroidAdapter()
        self.assertEqual(adapter.name, 'android')
        self.assertEqual(adapter.tier, 3)

    def test_verify_structure_without_adb(self):
        adapter = AndroidAdapter()
        with mock.patch.object(AndroidAdapter, '_find_adb', return_value=''):
            info = adapter.verify()
            self.assertFalse(adapter.available())
        for key in ('available', 'source', 'tier', 'read_only', 'note', 'os',
                    'adb', 'devices', 'device_connected', 'serial', 'timeout',
                    'on_device_persistent', 'auto_response'):
            self.assertIn(key, info)
        self.assertIsInstance(info['available'], bool)
        self.assertFalse(info['available'])
        self.assertEqual(info['source'], 'adb')
        self.assertEqual(info['tier'], 3)
        self.assertTrue(info['read_only'])
        self.assertEqual(info['devices'], [])
        self.assertFalse(info['device_connected'])
        self.assertIsInstance(info['note'], str)
        self.assertTrue(info['note'])
        self.assertEqual(info['os'], sys.platform)
        self.assertIsNone(info['adb'])
        self.assertFalse(info['on_device_persistent'])
        self.assertFalse(info['auto_response'])

    def test_verify_available_true_with_mocked_device(self):
        adapter = AndroidAdapter()
        calls = []
        with mock.patch.object(AndroidAdapter, '_find_adb', return_value='adb'), \
                mock.patch('adapters.android.adapter.subprocess.run',
                           side_effect=_fake_adb_run(calls)):
            info = adapter.verify()
            self.assertTrue(adapter.available())
        self.assertTrue(info['available'])
        self.assertTrue(info['device_connected'])
        self.assertEqual(info['serial'], 'R58M12345')
        self.assertEqual(info['devices'][0]['state'], 'device')

    def test_verify_unauthorized_device(self):
        adapter = AndroidAdapter()

        def fake_run(args, **kwargs):
            return SimpleNamespace(
                returncode=0,
                stdout='List of devices attached\nR58M12345\tunauthorized\n\n',
                stderr='')

        with mock.patch.object(AndroidAdapter, '_find_adb', return_value='adb'), \
                mock.patch('adapters.android.adapter.subprocess.run',
                           side_effect=fake_run):
            info = adapter.verify()
        self.assertFalse(info['available'])
        self.assertFalse(info['device_connected'])
        self.assertEqual(info['devices'][0]['state'], 'unauthorized')
        self.assertIn('授权', info['note'])

    def test_verify_adb_devices_failure(self):
        adapter = AndroidAdapter()

        def fake_run(args, **kwargs):
            return SimpleNamespace(returncode=1, stdout='',
                                   stderr='cannot connect to daemon')

        with mock.patch.object(AndroidAdapter, '_find_adb', return_value='adb'), \
                mock.patch('adapters.android.adapter.subprocess.run',
                           side_effect=fake_run):
            info = adapter.verify()
        self.assertFalse(info['available'])
        self.assertIn('失败', info['note'])


# ================================================================ 样例 digest
class SampleDigestTest(unittest.TestCase):
    def test_documented_sample_digest_matches(self):
        digest = hashlib.sha256(
            '\n'.join(DOC_SAMPLE_LINES).encode('utf-8')).hexdigest()
        self.assertEqual(digest, DOC_SAMPLE_DIGEST,
                         'docs/platforms/android.md 的样例 digest 与测试样例不一致')


# ================================================================ 包导出
class PackageExportTest(unittest.TestCase):
    def test_public_exports(self):
        for name in ('AndroidAdapter', 'DEFAULT_ADB', 'DEFAULT_TIMEOUT',
                     'DEVICE_SETTING_KEYS', 'DeviceAdmin', 'HIGH_RISK_PERMISSIONS',
                     'PackageInfo', 'RISK_LABELS', 'RiskFinding',
                     'TRUSTED_INSTALLERS', 'parse_adb_devices',
                     'parse_bool_setting', 'parse_device_policy',
                     'parse_package_dump', 'parse_package_list',
                     'parse_setting_value', 'parse_settings_text',
                     'risky_packages'):
            self.assertTrue(hasattr(android_pkg, name), '缺少导出：%s' % name)
        self.assertEqual(android_pkg.AndroidAdapter.name, 'android')
        self.assertEqual(android_pkg.AndroidAdapter.tier, 3)


if __name__ == '__main__':
    unittest.main(verbosity=2)
