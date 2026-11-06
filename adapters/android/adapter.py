"""Android 平台适配器（P3，**Tier 3：ADB 旁路采集，不在手机上驻留任何东西**）。

职责边界（与 ``docs/跨平台改造方案.md`` 的 Adapter 契约一致）：

* ``collect()``  支持两种数据来源：
  1. **真实 adb 调用**（PC 端 USB/无线连接设备后执行 ``adb shell ...``，
     ``subprocess`` + 超时 + ``shell=False``；任一命令失败不抛异常，写 ``last_error``）；
  2. **离线文本回放**（把一个文件或一个目录里的 adb 输出文本交给适配器解析，
     不需要真机、不需要 adb——这是本机（Windows 开发机）能验证的部分）；
* ``act()``      **永远干跑**（Tier 3 不做处置）；``act(..., dry_run=False)``
                 明确抛 ``NotImplementedError``；
* ``verify()``   自检 ``adb`` 可执行文件与设备连接状态。

数据源诚实声明
-------------
* 本适配器**只做旁路扫描**：手机不安装任何组件，ADB 需要用户在开发者选项里
  显式授权，且只在设备连接时才能扫描；
* **不做实时监控**：没有 root/MDM 就拿不到系统级进程/网络事件，本适配器
  不声称具备 EDR 能力；
* ``dumpsys`` 输出在不同 Android 版本/厂商 ROM 上差异很大，解析只覆盖常见
  字段行，**未在真实 Android 设备上验证**（见平台文档第 9 节）。

安全边界
--------
本模块不 import 任何特权接口；``act()`` 里连 ``subprocess`` 都不会碰（有单测断言）；
``collect()`` 里的 ``subprocess`` 只调用 ``adb`` 只读子命令（``shell`` 参数是
``pm list`` / ``dumpsys`` / ``settings get``），**不会**执行 ``uninstall`` /
``pm disable`` 之类的写操作。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from core.models import EVENT_FILE_CREATE, EVENT_OTHER, Event, Process

from . import adb as adb_parser
from .adb import (
    DeviceAdmin,
    PackageInfo,
    RiskFinding,
    highest_level,
    parse_bool_setting,
    parse_device_policy,
    parse_package_dump,
    parse_package_list,
    parse_setting_value,
    parse_settings_text,
)

#: 默认的 adb 可执行文件名（Android Platform Tools 自带，需在 PATH 里）。
DEFAULT_ADB = 'adb'
#: 单条 adb 命令的默认超时秒数。
DEFAULT_TIMEOUT = 15
#: 真实采集时最多对多少个第三方应用执行 ``dumpsys package``（全量会有几百次调用）。
DEFAULT_MAX_DUMPSYS_PACKAGES = 20
#: 真实采集时读取的全局设置键。
DEVICE_SETTING_KEYS = (
    'adb_enabled',
    'development_settings_enabled',
    'install_non_market_apps',
)

#: 各类 artifact 对应的采集命令（写进 Event.process.command_line，说明事实从哪来）。
_COMMAND_BY_KIND = {
    'pm': 'adb shell pm list packages -f -i',
    'package': 'adb shell dumpsys package <pkg>',
    'device_policy': 'adb shell dumpsys device_policy',
    'settings': 'adb shell settings get global <key>',
}

_TIER_NOTE = ('Tier 3：ADB 旁路扫描（PC 端采集，手机不驻留任何组件）；'
              '只在设备连接时扫描，不做实时监控、不做自动处置。')
_NO_ACTION_NOTE = ('Tier 3 只读旁路：Android 适配器不生成也不执行任何处置命令。'
                   'act(dry_run=False) 明确抛 NotImplementedError；'
                   '需要卸载/禁用应用时请在设备上人工操作或由 MDM 完成。')
_NO_ADB_NOTE = ('未找到 adb 可执行文件：请安装 Android Platform Tools 并把 adb 加入 PATH。'
                'available=False 属预期结果，解析逻辑可用内置样例离线验证。')


class AndroidAdapter:
    """ADB → core.Event 的 Android 适配器（Tier 3）。

    参数：
        adb_path: adb 可执行文件路径；留空时用 ``PATH`` 里的 ``adb``。
        host:     事件里的主机名；留空时用设备序列号（``adb devices`` 的 serial）。
        timeout:  单条 adb 命令的超时秒数。
        serial:   多设备时指定目标设备序列号；留空时取第一台 state=device 的设备。
        max_dumpsys_packages: 真实采集时最多补采多少个第三方应用的 ``dumpsys package``。
    """

    name = 'android'
    tier = 3

    def __init__(self, adb_path: Optional[str] = None, host: Optional[str] = None,
                 timeout: int = DEFAULT_TIMEOUT, serial: Optional[str] = None,
                 max_dumpsys_packages: int = DEFAULT_MAX_DUMPSYS_PACKAGES) -> None:
        self.adb_path = adb_path or ''
        self.host = host or ''
        self.timeout = timeout
        self.serial = serial or ''
        self.max_dumpsys_packages = max_dumpsys_packages
        #: 最近一次 collect 的错误摘要（不抛异常，便于采集器连续运行）
        self.last_error = ''
        #: 最近一次 collect 的非致命提示（如某个 dumpsys 调用失败）
        self.notes: List[str] = []
        #: 最近一次 collect 的风险判定结果（离线回放时同样可用）
        self.last_findings: List[RiskFinding] = []
        #: 最近一次真实采集使用的设备序列号（回放时为空）
        self._last_serial = ''

    # ------------------------------------------------------------ 采集
    def collect(self, path: Optional[str] = None, since: Optional[Any] = None,
                limit: Optional[int] = None, kind: Optional[str] = None) -> List[Event]:
        """采集 Android 设备状态并转换成 :class:`core.models.Event` 列表。

        数据源优先级：

        1. ``path is None`` → **真实采集**：``adb devices`` 选设备，再执行
           ``pm list packages -f -i`` / 抽样 ``dumpsys package`` /
           ``dumpsys device_policy`` / ``settings get global <key>``；
        2. ``path == '-'`` → 从标准输入读一段 adb 输出文本并自动识别类型；
        3. ``path`` 是**目录** → 离线回放该目录下的 adb 文本（命名约定见
           ``docs/platforms/android.md`` 第 4 节）；
        4. ``path`` 是**文件** → 离线回放单个 artifact（可用 ``kind`` 显式指定
           ``'pm'`` / ``'package'`` / ``'device_policy'`` / ``'settings'``）。

        任一步失败都返回空列表并把原因写进 ``last_error``，不抛异常。
        ``since`` 按事件 ``ts`` 过滤（旁路快照的 ``ts`` 是采集时刻，通常传 ``None``）；
        ``limit`` 截断为前 N 条事件。
        """
        self.last_error = ''
        self.notes = []
        self.last_findings = []
        self._last_serial = ''

        if path is None:
            events = self._collect_live()
        elif path == '-':
            events = self._collect_stdin(kind)
        elif os.path.isdir(path):
            events = self._collect_dir(path)
        elif os.path.isfile(path):
            events = self._collect_file(path, kind)
        else:
            self.last_error = '路径不存在：%s' % path
            return []

        events = _filter_since(events, since)
        if limit:
            try:
                count = int(limit)
            except (TypeError, ValueError):
                count = 0
            if count > 0:
                events = events[:count]
        return events

    # ------------------------------------------------ 离线回放（文件/目录/stdin）
    def _read_text(self, path: str) -> Optional[str]:
        """读取文本文件；读失败记一条 notes 并返回 ``None``（由调用方决定是否报错）。"""
        try:
            with open(path, 'r', encoding='utf-8-sig', errors='replace') as handle:
                return handle.read()
        except OSError as exc:
            self.notes.append('读取文件失败：%s' % exc)
            return None

    def _collect_stdin(self, kind: Optional[str]) -> List[Event]:
        try:
            text = sys.stdin.read()
        except Exception as exc:  # pragma: no cover - 标准输入异常极罕见
            self.last_error = '读取标准输入失败：%s' % exc
            return []
        artifact = (kind or adb_parser.guess_artifact_kind(text or '')).strip().lower()
        if not artifact:
            self.last_error = ('无法识别标准输入里的 adb 文本类型，'
                               '请用 kind=pm/package/device_policy/settings 显式指定。')
            return []
        return self._events_from_artifact(artifact, text or '')
    def _collect_file(self, path: str, kind: Optional[str]) -> List[Event]:
        text = self._read_text(path)
        if text is None:
            self.last_error = self.notes[-1] if self.notes else ('读取文件失败：%s' % path)
            return []
        if not text.strip():
            self.last_error = '文件内容为空：%s' % path
            return []
        name = os.path.basename(path)
        artifact = (kind or adb_parser.artifact_kind_from_name(name)
                    or adb_parser.guess_artifact_kind(text, name)).strip().lower()
        if not artifact:
            self.last_error = ('无法识别文本类型（支持 pm/package/device_policy/settings）：%s'
                               % path)
            return []
        return self._events_from_artifact(artifact, text, name=name)

    def _events_from_artifact(self, artifact: str, text: str,
                              name: str = '') -> List[Event]:
        """单个 artifact 文本 → Event 列表（``name`` 用于按文件名推 settings 键）。"""
        if artifact == 'pm':
            packages = parse_package_list(text)
            if not packages:
                self.last_error = ('pm list packages 文本里没有可解析的 package: 行'
                                   '（样例至少应包含一行 "package:<path>=<包名>"）')
                return []
            return self._build_events(packages, source='replay')
        if artifact == 'package':
            package = parse_package_dump(text)
            if package is None:
                self.last_error = 'dumpsys package 文本里没有找到 "Package [<包名>]" 包头'
                return []
            return self._build_events({package.name: package}, source='replay')
        if artifact == 'device_policy':
            return self._build_events({}, admins=parse_device_policy(text),
                                      source='replay')
        if artifact == 'settings':
            settings = parse_settings_text(
                text, default_key=_settings_key_from_name(name))
            if not settings:
                self.last_error = ('settings 文本里没有 key=value 形式的设置项'
                                   '（单值文件请用 settings-<key>.txt 命名）')
                return []
            return self._build_events({}, settings=settings, source='replay')
        self.last_error = '不支持的 artifact 类型：%r' % artifact
        return []

    def _collect_dir(self, path: str) -> List[Event]:
        """离线回放目录：按文件名约定识别 artifact，聚合后再生成事件。"""
        try:
            names = sorted(os.listdir(path))
        except OSError as exc:
            self.last_error = '读取目录失败：%s' % exc
            return []

        pm_parts: List[str] = []
        dumps: List[str] = []
        policy_parts: List[str] = []
        settings: Dict[str, str] = {}
        recognized = 0

        for name in names:
            if name.startswith('.'):
                continue
            full = os.path.join(path, name)
            if not os.path.isfile(full):
                continue
            text = self._read_text(full)
            if text is None:
                continue
            if not text.strip():
                continue
            artifact = (adb_parser.artifact_kind_from_name(name)
                        or adb_parser.guess_artifact_kind(text, name)).strip().lower()
            if artifact == 'pm':
                pm_parts.append(text)
                recognized += 1
            elif artifact == 'package':
                dumps.append(text)
                recognized += 1
            elif artifact == 'device_policy':
                policy_parts.append(text)
                recognized += 1
            elif artifact == 'settings':
                settings.update(parse_settings_text(
                    text, default_key=_settings_key_from_name(name)))
                recognized += 1

        if not recognized:
            self.last_error = ('目录中未找到可识别的 adb 文本（命名约定：pm-list.txt / '
                               'dumpsys-package-<pkg>.txt / device-policy.txt / '
                               'settings.txt）：%s' % path)
            return []

        packages = parse_package_list('\n'.join(pm_parts)) if pm_parts else {}
        for text in dumps:
            extra = parse_package_dump(text)
            if extra is None:
                self.notes.append('忽略无包头的 dumpsys package 文本')
                continue
            base = packages.get(extra.name)
            packages[extra.name] = adb_parser.merge_package(base, extra)

        admins = parse_device_policy('\n'.join(policy_parts)) if policy_parts else []
        return self._build_events(packages, admins=admins, settings=settings,
                                  source='replay')

    # ------------------------------------------------ 真实采集（adb subprocess）
    def _collect_live(self) -> List[Event]:
        adb = self._find_adb()
        if not adb:
            self.last_error = _NO_ADB_NOTE
            return []
        serial = self._select_serial(adb)
        if not serial:
            if not self.last_error:
                self.last_error = ('未检测到状态为 device 的 Android 设备：请用 USB 连接手机、'
                                   '开启开发者选项与 USB 调试，并在手机上确认授权。')
            return []
        self._last_serial = serial
        base = [adb, '-s', serial]

        # ---- 安装包列表 ----
        code, out, err = self._run(base + ['shell', 'pm', 'list', 'packages', '-f', '-i'])
        if code != 0 or not (out or '').strip():
            self.last_error = ('pm list packages 执行失败（退出码 %s）：%s'
                               % (code, _short(err or out)))
            return []
        packages = parse_package_list(out)
        if not packages:
            self.last_error = 'pm list packages 输出无法解析（没有 package: 行）：%s' % _short(out)
            return []

        # ---- 抽样补采 dumpsys package（只补第三方应用，受 max_dumpsys_packages 限制）----
        try:
            budget = max(0, int(self.max_dumpsys_packages))
        except (TypeError, ValueError):
            budget = DEFAULT_MAX_DUMPSYS_PACKAGES
        candidates = [pkg for pkg in packages.values() if not pkg.is_system][:budget]
        for pkg in candidates:
            code, out, err = self._run(base + ['shell', 'dumpsys', 'package', pkg.name])
            if code != 0:
                self.notes.append('dumpsys package %s 失败（退出码 %s）'
                                  % (pkg.name, code))
                continue
            extra = parse_package_dump(out, package=pkg.name)
            if extra is None:
                self.notes.append('dumpsys package %s 无有效包头' % pkg.name)
                continue
            packages[pkg.name] = adb_parser.merge_package(pkg, extra)

        # ---- 设备管理员 ----
        admins: List[DeviceAdmin] = []
        code, out, err = self._run(base + ['shell', 'dumpsys', 'device_policy'])
        if code == 0:
            admins = parse_device_policy(out)
        else:
            self.notes.append('dumpsys device_policy 失败（退出码 %s）' % code)

        # ---- 全局设置 ----
        settings: Dict[str, str] = {}
        for key in DEVICE_SETTING_KEYS:
            code, out, err = self._run(base + ['shell', 'settings', 'get', 'global', key])
            if code == 0:
                settings[key] = parse_setting_value(out)
            else:
                self.notes.append('settings get global %s 失败（退出码 %s）' % (key, code))

        return self._build_events(packages, admins=admins, settings=settings,
                                  source='live')

    # ------------------------------------------------ 事件构造
    def _build_events(self, packages: Dict[str, PackageInfo],
                      admins: Iterable[DeviceAdmin] = (),
                      settings: Optional[Dict[str, str]] = None,
                      source: str = 'live') -> List[Event]:
        """把结构化对象转换成 :class:`core.models.Event` 列表，并缓存风险判定。

        事件类型约定（详见 ``docs/platforms/android.md`` 第 2 节）：

        * 第三方应用（APK 在 ``/data``）→ ``file_create``（安装包文件落盘）；
        * 系统预装应用 / 设备管理员 / 设置项 → ``other``；
        * 原始事实放在 ``target``，``target.android_kind`` 标明记录种类
          （``package`` / ``device_admin`` / ``setting``），风险代码放在
          ``target.risk_codes``（来自 :func:`adapters.android.adb.risky_packages`）。
        """
        admin_list = list(admins or ())
        setting_map = dict(settings or {})
        findings = adb_parser.risky_packages(packages, admins=admin_list,
                                             settings=setting_map)
        self.last_findings = findings

        by_subject: Dict[str, List[RiskFinding]] = {}
        for finding in findings:
            by_subject.setdefault(finding.subject, []).append(finding)

        host = self.host or self._last_serial or ''
        events: List[Event] = []
        for package in packages.values():
            package_findings = by_subject.get(package.name, [])
            target: Dict[str, Any] = {
                'android_kind': 'package',
                'collect_source': source,
                'package': package.name,
                'path': package.path,
                'installer': package.installer,
                'installer_trusted': package.installer_trusted,
                'system': package.is_system,
                'high_risk_permissions': package.high_risk_permissions,
                'risk_codes': _risk_codes(package_findings),
                'risk_level': highest_level(package_findings),
            }
            if package.version_name:
                target['version_name'] = package.version_name
            if package.version_code is not None:
                target['version_code'] = package.version_code
            events.append(Event(
                event_type=EVENT_OTHER if package.is_system else EVENT_FILE_CREATE,
                host=host,
                os='android',
                process=Process(name='adb',
                                command_line=_COMMAND_BY_KIND['pm']),
                target=target,
                raw_source='adb:pm',
                raw_id='adb:pm:%s' % package.name,
            ))

        for admin in admin_list:
            admin_findings = [finding for finding in by_subject.get(admin.package, [])
                              if finding.risk == 'device_admin_active']
            events.append(Event(
                event_type=EVENT_OTHER,
                host=host,
                os='android',
                process=Process(name='adb',
                                command_line=_COMMAND_BY_KIND['device_policy']),
                target={
                    'android_kind': 'device_admin',
                    'collect_source': source,
                    'component': admin.component,
                    'package': admin.package,
                    'active': True,
                    'risk_codes': _risk_codes(admin_findings),
                    'risk_level': highest_level(admin_findings),
                },
                raw_source='adb:device_policy',
                raw_id='adb:device_policy:%s' % admin.component,
            ))

        for key in sorted(setting_map):
            value = setting_map[key]
            device_findings = [finding for finding in by_subject.get('device', [])
                               if finding.evidence.get('setting') == key]
            events.append(Event(
                event_type=EVENT_OTHER,
                host=host,
                os='android',
                process=Process(name='adb',
                                command_line='adb shell settings get global %s' % key),
                target={
                    'android_kind': 'setting',
                    'collect_source': source,
                    'key': key,
                    'value': value,
                    'bool': parse_bool_setting(value),
                    'risk_codes': _risk_codes(device_findings),
                    'risk_level': highest_level(device_findings),
                },
                raw_source='adb:settings',
                raw_id='adb:settings:%s' % key,
            ))
        return events

    # ------------------------------------------------------------ adb 调用
    def _find_adb(self) -> str:
        """定位 adb 可执行文件；显式配置的路径优先。"""
        if self.adb_path:
            return self.adb_path
        return shutil.which(DEFAULT_ADB) or ''

    def _run(self, args: List[str], timeout: Optional[float] = None
             ) -> Tuple[int, str, str]:
        """执行一条 adb 命令，返回 ``(returncode, stdout, stderr)``。

        固定 ``shell=False`` + 参数数组（不拼接 shell 字符串），并带超时；
        任何异常都收敛成返回码 1，不向调用方抛异常。
        """
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace',
                timeout=timeout if timeout is not None else self.timeout,
                shell=False,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return 1, '', str(exc)
        return proc.returncode, proc.stdout or '', proc.stderr or ''

    def _device_rows(self, adb: str) -> List[Dict[str, str]]:
        """``adb devices`` → 设备行；失败返回空列表（原因写 notes）。"""
        code, out, err = self._run([adb, 'devices'], timeout=min(self.timeout, 5))
        if code != 0:
            self.notes.append('adb devices 失败（退出码 %s）：%s' % (code, _short(err or out)))
            return []
        return adb_parser.parse_adb_devices(out)

    def _select_serial(self, adb: str) -> str:
        """选目标设备序列号：显式 serial 必须在线，否则取第一台 state=device 的设备。"""
        rows = self._device_rows(adb)
        ready = [row['serial'] for row in rows if row.get('state') == 'device']
        if self.serial:
            if self.serial in ready:
                return self.serial
            self.last_error = ('指定的设备 %s 不在线或未授权（adb devices 中为 device 的设备：%s）'
                               % (self.serial, ', '.join(ready) or '无'))
            return ''
        return ready[0] if ready else ''

    # ------------------------------------------------------------ 执行（永远干跑）
    def act(self, action: str, params: Optional[Dict[str, Any]] = None,
            dry_run: bool = True) -> Dict[str, Any]:
        """**永远干跑**：Tier 3 不生成、不执行任何处置命令。

        Tier 3 的承诺是"旁路扫描 + 告警"，不是"接管设备"。因此这里连命令清单
        都不生成；``dry_run=False`` 表示调用方要求真实执行——明确抛
        ``NotImplementedError``，绝不静默降级成干跑。
        """
        if not dry_run:
            raise NotImplementedError(
                'Android 适配器是 Tier 3（ADB 旁路扫描，只读），不提供任何处置执行路径：'
                'act(dry_run=False) 明确不支持。卸载/禁用应用请人工操作或由 MDM 完成。')
        return {
            'action': str(action or '').strip(),
            'dry_run': True,
            'commands': [],
            'tier': self.tier,
            'read_only': True,
            'supported': [],
            'params': dict(params or {}),
            'note': _NO_ACTION_NOTE,
        }

    # ------------------------------------------------------------ 自检
    def available(self) -> bool:
        """数据源是否可用（verify 的布尔快捷方式）。"""
        return bool(self.verify().get('available'))

    def verify(self) -> Dict[str, Any]:
        """自检 adb 与设备连接状态，返回 ``{available, source, tier, note, ...}``。

        注意：在没装 adb 的开发机（本项目当前 Windows 开发机即如此）上
        ``available=False`` 是**正确结果**，不是失败——解析逻辑仍可离线验证。
        """
        adb = self._find_adb()
        devices: List[Dict[str, str]] = []
        device_error = ''
        if adb:
            code, out, err = self._run([adb, 'devices'], timeout=min(self.timeout, 5))
            if code == 0:
                devices = adb_parser.parse_adb_devices(out)
            else:
                device_error = _short(err or out)

        ready = [row['serial'] for row in devices if row.get('state') == 'device']
        device_connected = bool(ready)
        available = bool(adb and device_connected)

        if available:
            note = 'ADB 可用：已连接设备 %s。%s' % (', '.join(ready), _TIER_NOTE)
        elif not adb:
            note = _NO_ADB_NOTE
        elif device_error:
            note = 'adb 存在但 `adb devices` 调用失败：%s' % device_error
        elif devices and not ready:
            states = '，'.join('%s=%s' % (row['serial'], row['state']) for row in devices)
            note = ('检测到设备但未授权/未就绪（%s）：请在手机上确认 USB 调试授权。'
                    % states)
        else:
            note = ('adb 已安装但未检测到设备：请用 USB 连接手机、开启开发者选项与 '
                    'USB 调试，并在手机上确认授权。')

        return {
            'available': available,
            'source': 'adb',
            'tier': self.tier,
            'read_only': True,
            'note': note,
            'os': sys.platform,
            'adb': adb or None,
            'devices': devices,
            'device_connected': device_connected,
            'serial': self.serial or (ready[0] if ready else ''),
            'timeout': self.timeout,
            'on_device_persistent': False,
            'auto_response': False,
        }


# ---------------------------------------------------------------- 辅助函数

def _risk_codes(findings: Iterable[RiskFinding]) -> List[str]:
    """把判定结果里的风险代码去重保序（同一包的两条高危权限只留一个代码）。"""
    codes: List[str] = []
    for finding in findings:
        if finding.risk not in codes:
            codes.append(finding.risk)
    return codes


def _short(value: Any, limit: int = 200) -> str:
    """错误摘要：去掉首尾空白并截断，避免把整段 adb 输出塞进日志。"""
    text = str(value or '').strip()
    return text if len(text) <= limit else text[:limit] + '…'


def _settings_key_from_name(name: str) -> str:
    """从回放文件名推 settings 键：``settings-adb_enabled.txt`` → ``adb_enabled``。"""
    stem = os.path.splitext(os.path.basename(name or ''))[0].strip().lower()
    for prefix in ('settings-', 'settings_'):
        if stem.startswith(prefix):
            stem = stem[len(prefix):]
            break
    if stem in ('settings', 'global', 'secure', 'system', ''):
        return ''
    return stem.replace('-', '_')


def _to_datetime(value: Any) -> Optional[datetime]:
    """把 ISO8601 字符串 / datetime 归一成**带时区**的 datetime。"""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _filter_since(events: List[Event], since: Any) -> List[Event]:
    """按 ``since`` 过滤事件；``since`` 为空/无法解析时原样返回（不静默丢数据）。"""
    threshold = _to_datetime(since)
    if threshold is None:
        return list(events)
    kept: List[Event] = []
    for event in events:
        try:
            event_dt = datetime.fromisoformat(event.ts)
        except (TypeError, ValueError):
            kept.append(event)  # 时间戳不可解析时保守保留
            continue
        if event_dt.tzinfo is None:
            event_dt = event_dt.replace(tzinfo=timezone.utc)
        if event_dt >= threshold:
            kept.append(event)
    return kept
