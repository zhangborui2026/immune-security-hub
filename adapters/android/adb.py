"""ADB 旁路采集的纯解析层（P3 / Tier 3）。

Tier 3 的核心承诺：**不在手机上驻留任何东西**。所有数据都由 PC 端的 ``adb``
在设备连接时抓取成文本，再离线解析。因此本模块是**纯函数 + 标准库**：
不调用 adb、不读设备、不依赖第三方库，可以在任何平台（含 Windows CI）验证。

支持解析的 adb 输出
-------------------
* ``adb shell pm list packages -f -i`` —— 安装包列表（APK 路径 / 安装来源 installer）
* ``adb shell dumpsys package <pkg>`` —— 单包详情（安装来源、版本、请求权限）
* ``adb shell dumpsys device_policy`` —— 设备管理员激活项
* ``adb shell settings get global <key>`` —— 单个全局设置值（``1`` / ``0`` / ``null``）

不承诺（诚实标注）
-----------------
* 不同 Android 版本与厂商 ROM 的 ``dumpsys`` 文本差异很大，本解析器只做
  "常见字段行的容错提取"，**未在真实设备上验证**。
* 不做 root、不读 ``/data`` 私有目录、不做实时监控；只能看到 adb 可见的信息。
* 系统预装应用（APK 位于 ``/system``、``/product`` 等分区）通常没有 installer，
  这不视为风险（见 :func:`risky_packages`）。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional

# ---------------------------------------------------------------- 常量

#: 视为"正规应用商店"的 installer 包名。
#: 未列入的第三方安装器一律按"非应用商店来源"处理（宁可误报，交给人工复核）。
TRUSTED_INSTALLERS = frozenset({
    'com.android.vending',                  # Google Play
    'com.huawei.appmarket',                 # 华为应用市场
    'com.xiaomi.market',                    # 小米应用商店
    'com.oppo.market',                      # OPPO 软件商店
    'com.heytap.market',                    # OPPO/一加（新）
    'com.bbk.appstore',                     # vivo 应用商店
    'com.sec.android.app.samsungapps',      # 三星应用商店
    'com.oneplus.market',                   # 一加应用商店
    'com.transsion.appstore',               # 传音应用商店
})

#: 高危权限 → (风险级别, 人读说明)。
#: 说明：这些都是"一旦被滥用就能看到/操作用户数据"的权限，但单条不必然作恶，
#: 因此级别只用于排序与展示，最终仍需人工复核（Tier 3 不做自动处置）。
HIGH_RISK_PERMISSIONS: Dict[str, Dict[str, str]] = {
    'android.permission.BIND_ACCESSIBILITY_SERVICE': {
        'level': 'high',
        'label': '无障碍服务：可读取屏幕内容、代用户点击',
    },
    'android.permission.REQUEST_INSTALL_PACKAGES': {
        'level': 'high',
        'label': '请求安装应用：可静默/诱导安装其它 APK',
    },
    'android.permission.BIND_DEVICE_ADMIN': {
        'level': 'high',
        'label': '设备管理员：可锁屏、改密码、擦除数据',
    },
    'android.permission.BIND_NOTIFICATION_LISTENER_SERVICE': {
        'level': 'high',
        'label': '通知监听：可读取全部通知内容',
    },
    'android.permission.SYSTEM_ALERT_WINDOW': {
        'level': 'medium',
        'label': '悬浮窗覆盖：可用于钓鱼/点击劫持',
    },
    'android.permission.PACKAGE_USAGE_STATS': {
        'level': 'medium',
        'label': '应用使用统计：可推断用户行为',
    },
}

#: 系统分区前缀（APK 落在这些目录下视为系统预装应用）。
#: 注意：系统应用被商店更新后 codePath 会变成 ``/data/app/...``，此时按"用户安装"处理。
_SYSTEM_PATH_PREFIXES = (
    '/system/', '/system_ext/', '/product/', '/vendor/', '/odm/',
    '/apex/', '/vendor_dlkm/', '/oem/',
)

#: 风险判定结果里用到的风险类型代码 → 人读名称。
RISK_LABELS: Dict[str, str] = {
    'installer_not_store': '非应用商店来源安装',
    'installer_missing': '安装来源未知',
    'high_risk_permission': '申请高危权限',
    'device_admin_active': '设备管理员已激活',
    'adb_enabled': 'ADB 调试已开启',
    'development_settings_enabled': '开发者选项已开启',
    'unknown_sources_enabled': '允许安装未知来源应用',
}

#: 风险级别排序（数值越大越严重）。
LEVEL_ORDER = {'low': 1, 'medium': 2, 'high': 3}

#: dumpsys package 里被解析的已知字段（其余字段忽略，避免把权限行误当字段）。
_KNOWN_PACKAGE_FIELDS = frozenset({
    'codePath', 'path', 'installerPackageName', 'installer',
    'versionName', 'versionCode', 'firstInstallTime', 'lastUpdateTime',
})

#: dumpsys package 里的权限段名（小写、去掉冒号）。
_PERMISSION_SECTIONS = frozenset({
    'requested permissions',
    'install permissions',
    'runtime permissions',
})

#: ``pm list packages -f -i`` 的一行。
_PACKAGE_LINE = re.compile(r'^package:(?P<body>\S.*)$')
#: ``dumpsys package`` 的包头：``Package [com.example.app] (1a2b3c):``
_PACKAGE_HEADER = re.compile(r'Package\s*\[(?P<name>[A-Za-z0-9_.]+)\]')
#: 权限行（允许后面跟 ``: granted=true, flags=[...]`` 之类的后缀）。
_PERMISSION_LINE = re.compile(
    r'^(?P<name>[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)(?:\s*[:;].*)?$')
#: 设备管理员组件：``com.example.mdm/.AdminReceiver``
_COMPONENT = re.compile(
    r'(?P<package>[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)/'
    r'(?P<receiver>\.?[A-Za-z0-9_.$]+)')
#: ``key=value`` / ``key: value``
_KV_LINE = re.compile(r'^(?P<key>[A-Za-z_][A-Za-z0-9_.]*)\s*[=:]\s*(?P<value>.*)$')
#: ``adb devices`` 的一行：``R58M12345\tdevice``
_DEVICE_LINE = re.compile(
    r'^(?P<serial>\S+)\s+(?P<state>device|offline|unauthorized|bootloader|recovery|sideload|rescue)$')

_TRUE_VALUES = frozenset({'1', 'true', 'yes', 'on'})
_FALSE_VALUES = frozenset({'0', 'false', 'no', 'off'})
_EMPTY_INSTALLERS = frozenset({'', 'null', 'none', 'unknown', 'n/a'})


# ---------------------------------------------------------------- 数据类

@dataclass
class PackageInfo:
    """一个 Android 安装包的结构化信息。"""

    name: str
    path: str = ''
    installer: str = ''
    version_name: str = ''
    version_code: Optional[int] = None
    first_install_time: str = ''
    last_update_time: str = ''
    permissions: List[str] = field(default_factory=list)
    granted_permissions: List[str] = field(default_factory=list)

    @property
    def is_system(self) -> bool:
        """APK 是否位于系统分区（系统预装应用）。"""
        path = (self.path or '').replace('\\', '/').strip().lower()
        if not path:
            return False
        return any(path.startswith(prefix) for prefix in _SYSTEM_PATH_PREFIXES)

    @property
    def installer_trusted(self) -> bool:
        """安装来源是否在已知应用商店清单里。"""
        return bool(self.installer) and self.installer.lower() in TRUSTED_INSTALLERS

    @property
    def high_risk_permissions(self) -> List[str]:
        """申请的权限里命中高危清单的子集（排序后）。"""
        return sorted(perm for perm in self.permissions
                      if perm in HIGH_RISK_PERMISSIONS)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'name': self.name,
            'path': self.path,
            'installer': self.installer,
            'installer_trusted': self.installer_trusted,
            'system': self.is_system,
            'version_name': self.version_name,
            'version_code': self.version_code,
            'first_install_time': self.first_install_time,
            'last_update_time': self.last_update_time,
            'permissions': list(self.permissions),
            'granted_permissions': list(self.granted_permissions),
        }


@dataclass
class DeviceAdmin:
    """一个已激活的设备管理员组件。"""

    component: str
    package: str = ''

    def to_dict(self) -> Dict[str, Any]:
        return {'component': self.component, 'package': self.package}


@dataclass(frozen=True)
class RiskFinding:
    """一条风险判定结果。

    ``subject`` 是包名；设备级风险（ADB/开发者选项等）用 ``'device'``。
    """

    subject: str
    risk: str
    level: str
    detail: str
    evidence: Dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return RISK_LABELS.get(self.risk, self.risk)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'subject': self.subject,
            'risk': self.risk,
            'label': self.label,
            'level': self.level,
            'detail': self.detail,
            'evidence': dict(self.evidence),
        }


# ---------------------------------------------------------------- 安装包列表

def _normalize_installer(value: Any) -> str:
    """把 ``null`` / ``unknown`` 等空值归一成空字符串（表示"未读到来源"）。"""
    text = str(value or '').strip().strip('"\'')
    return '' if text.lower() in _EMPTY_INSTALLERS else text


def parse_package_list(text: str) -> Dict[str, PackageInfo]:
    """解析 ``pm list packages`` 系列输出，返回 ``{包名: PackageInfo}``（纯函数）。

    兼容三种常见形态（可混在同一份输出里）：:

        package:/system/priv-app/Settings/Settings.apk=com.android.settings
        package:/data/app/~~x==/com.example.chat-y==/base.apk=com.example.chat installer=com.android.vending
        package:com.example.sideload installer=com.example.unknownstore

    同一包名出现多行时按"先到先得、后行补空字段"合并。
    无法识别的行（错误信息、乱码、空包名）直接跳过，不中断解析。
    """
    packages: Dict[str, PackageInfo] = {}
    for raw_line in (text or '').splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _PACKAGE_LINE.match(line)
        if match is None:
            continue  # adb 的错误输出/提示行：跳过
        tokens = match.group('body').split()
        if not tokens:
            continue
        head = tokens[0]
        if '=' in head:
            # 注意：Android 11+ 的 /data/app 路径本身可能含 base64 的 "==" 填充，
            # 所以必须从**最后一个** '=' 切分（包名不会含 '='）。
            path, _, name = head.rpartition('=')
        else:
            path, name = '', head
        name = name.strip()
        if not name:
            continue
        installer = ''
        for token in tokens[1:]:
            key, _, value = token.partition('=')
            if key.lower() == 'installer':
                installer = _normalize_installer(value)
        incoming = PackageInfo(name=name, path=path.strip(), installer=installer)
        current = packages.get(name)
        packages[name] = merge_package(current, incoming)
    return packages


# ---------------------------------------------------------------- 单包详情

def parse_package_dump(text: str, package: str = '') -> Optional[PackageInfo]:
    """解析 ``dumpsys package <pkg>`` 文本，返回 :class:`PackageInfo`（纯函数）。

    * 包名优先取包头 ``Package [<name>]``；找不到时用入参 ``package``。
    * 两者都没有（明显是错误输出）时返回 ``None``。
    * 只解析已知字段与 ``requested/install/runtime permissions`` 段；
      其它段落忽略，避免把 ROM 的私有字段当成权限。
    """
    body = text or ''
    header = _PACKAGE_HEADER.search(body)
    name = header.group('name') if header is not None else (package or '').strip()
    if not name:
        return None

    fields: Dict[str, str] = {}
    permissions: List[str] = []
    granted: List[str] = []
    section = ''

    for raw_line in body.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        lowered = stripped.lower()
        if stripped.endswith(':'):
            section_name = lowered.rstrip(':').strip()
            section = section_name if section_name in _PERMISSION_SECTIONS else ''
            continue
        if section:
            match = _PERMISSION_LINE.match(stripped)
            if match is not None:
                permission = match.group('name')
                if permission not in permissions:
                    permissions.append(permission)
                if 'granted=true' in lowered and permission not in granted:
                    granted.append(permission)
                continue
            # 权限段里出现非权限行（如空行后的新字段）：结束当前段
            section = ''
        match = _KV_LINE.match(stripped)
        if match is None:
            continue
        key = match.group('key')
        if key in _KNOWN_PACKAGE_FIELDS:
            fields[key] = match.group('value').strip()

    version_code: Optional[int] = None
    version_match = re.match(r'(\d+)', fields.get('versionCode', ''))
    if version_match is not None:
        version_code = int(version_match.group(1))

    return PackageInfo(
        name=name,
        path=fields.get('codePath', '') or fields.get('path', ''),
        installer=_normalize_installer(
            fields.get('installerPackageName', '') or fields.get('installer', '')),
        version_name=fields.get('versionName', ''),
        version_code=version_code,
        first_install_time=fields.get('firstInstallTime', ''),
        last_update_time=fields.get('lastUpdateTime', ''),
        permissions=sorted(permissions),
        granted_permissions=sorted(granted),
    )


def merge_package(base: Optional[PackageInfo],
                  extra: PackageInfo) -> PackageInfo:
    """把 ``extra`` 的非空字段补进 ``base``（返回新对象，便于纯函数复用）。"""
    if base is None:
        return extra
    if not isinstance(extra, PackageInfo):
        return base
    return PackageInfo(
        name=base.name or extra.name,
        path=base.path or extra.path,
        installer=base.installer or extra.installer,
        version_name=base.version_name or extra.version_name,
        version_code=(base.version_code if base.version_code is not None
                      else extra.version_code),
        first_install_time=base.first_install_time or extra.first_install_time,
        last_update_time=base.last_update_time or extra.last_update_time,
        permissions=sorted(set(base.permissions) | set(extra.permissions)),
        granted_permissions=sorted(set(base.granted_permissions)
                                   | set(extra.granted_permissions)),
    )


# ---------------------------------------------------------------- 设置项

def parse_setting_value(text: str) -> str:
    """解析 ``settings get global <key>`` 的单值输出（取第一行非空内容）。"""
    for line in (text or '').splitlines():
        value = line.strip()
        if value:
            return value
    return ''


def parse_bool_setting(value: Any) -> Optional[bool]:
    """把 settings 值归一成布尔；``null``/空/未知一律返回 ``None``（未知≠关闭）。"""
    text = str(value if value is not None else '').strip().lower()
    if text in _TRUE_VALUES:
        return True
    if text in _FALSE_VALUES:
        return False
    return None


def parse_settings_text(text: str, default_key: str = '') -> Dict[str, str]:
    """解析多行 settings 文本（``key=value`` 或 ``key: value``），返回字典。

    * 以 ``#`` 开头的注释行、空行跳过；
    * 裸值行（只有 ``1`` 没有键）只在给了 ``default_key`` 时采用——
      对应"用文件名当键"的回放约定（见 ``docs/platforms/android.md``）。
    """
    settings: Dict[str, str] = {}
    for raw_line in (text or '').splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        match = _KV_LINE.match(line)
        if match is not None:
            key = match.group('key')
            # 权限行也长得像 key=value，但 settings 里不会出现，直接忽略
            if key.startswith('android.permission'):
                continue
            settings[key] = match.group('value').strip()
        elif default_key:
            settings[default_key] = line
    return settings


# ---------------------------------------------------------------- 设备管理员

def parse_device_policy(text: str) -> List[DeviceAdmin]:
    """解析 ``dumpsys device_policy``，返回已激活的设备管理员组件列表。

    兼容两种常见排版：

    * 列表段（``mAdminList:`` / ``Active admins:`` 之后缩进的组件行）；
    * 单行 ``Admin: com.example/.AdminReceiver`` 形式。

    只识别**带 admin 上下文**且能匹配 ``包名/组件`` 的行，避免把普通策略项
    误判成管理员。无法识别的行跳过，不抛异常。
    """
    admins: List[DeviceAdmin] = []
    seen = set()
    section_indent = -1
    for raw_line in (text or '').splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        indent = len(raw_line) - len(raw_line.lstrip())
        lowered = stripped.lower()
        if stripped.endswith(':'):
            if 'admin' in lowered:
                section_indent = indent
            else:
                section_indent = -1
            continue
        if section_indent >= 0 and indent <= section_indent:
            section_indent = -1   # 缩进回到段头，视为离开管理员列表
        in_admin_context = section_indent >= 0 or 'admin' in lowered
        if not in_admin_context:
            continue
        for match in _COMPONENT.finditer(stripped):
            component = '%s/%s' % (match.group('package'), match.group('receiver'))
            if component in seen:
                continue
            seen.add(component)
            admins.append(DeviceAdmin(component=component,
                                      package=match.group('package')))
    return admins


# ---------------------------------------------------------------- 风险判定

def _package_iter(packages: Any) -> List[PackageInfo]:
    if isinstance(packages, PackageInfo):
        return [packages]
    if isinstance(packages, Mapping):
        return list(packages.values())
    return list(packages or [])


def highest_level(findings: Iterable[RiskFinding]) -> str:
    """取一组判定结果里的最高级别（空集合返回空字符串）。"""
    best = ''
    for finding in findings or ():
        if LEVEL_ORDER.get(finding.level, 0) > LEVEL_ORDER.get(best, 0):
            best = finding.level
    return best


def risky_packages(packages: Any,
                   admins: Iterable[DeviceAdmin] = (),
                   settings: Optional[Mapping[str, Any]] = None
                   ) -> List[RiskFinding]:
    """规则化风险判定：安装来源 + 高危权限 + 设备管理员 + 调试开关。

    判定口径（与 ``docs/platforms/android.md`` 第 3 节一致）：

    1. **系统预装应用不检查 installer**：系统分区 APK 通常没有 installer，
       这是正常现象，不产生 ``installer_missing`` 误报；
    2. 非系统应用：installer 为空 → ``installer_missing``（low）；
       installer 不在 :data:`TRUSTED_INSTALLERS` → ``installer_not_store``（medium）；
    3. 申请了 :data:`HIGH_RISK_PERMISSIONS` 中的权限 → 按权限表级别逐条报告；
    4. 包出现在设备管理员列表 → ``device_admin_active``（high）；
    5. 设备级：``adb_enabled=1``（medium）、``development_settings_enabled=1``（low）、
       ``install_non_market_apps=1``（medium）。

    返回结果按 ``(subject, risk, evidence.permission)`` 排序，保证可复现。
    """
    package_list = _package_iter(packages)
    admin_list = list(admins or ())
    admin_packages = {admin.package for admin in admin_list if admin.package}
    known_packages = {pkg.name for pkg in package_list if pkg.name}
    findings: List[RiskFinding] = []

    for pkg in package_list:
        if not pkg.name:
            continue

        # ---- 1/2. 安装来源 ----
        if not pkg.is_system:
            if not pkg.installer:
                findings.append(RiskFinding(
                    subject=pkg.name,
                    risk='installer_missing',
                    level='low',
                    detail='非系统应用但未读到安装来源 installer（可能为侧载/ADB 安装）',
                ))
            elif not pkg.installer_trusted:
                findings.append(RiskFinding(
                    subject=pkg.name,
                    risk='installer_not_store',
                    level='medium',
                    detail='安装来源 %s 不在已知应用商店清单中' % pkg.installer,
                    evidence={'installer': pkg.installer},
                ))

        # ---- 3. 高危权限 ----
        for permission in pkg.high_risk_permissions:
            meta = HIGH_RISK_PERMISSIONS[permission]
            findings.append(RiskFinding(
                subject=pkg.name,
                risk='high_risk_permission',
                level=meta['level'],
                detail='申请高危权限 %s（%s）' % (permission, meta['label']),
                evidence={'permission': permission, 'label': meta['label']},
            ))

        # ---- 4. 设备管理员 ----
        if pkg.name in admin_packages:
            components = sorted(admin.component for admin in admin_list
                                if admin.package == pkg.name)
            findings.append(RiskFinding(
                subject=pkg.name,
                risk='device_admin_active',
                level='high',
                detail='设备管理员已激活：%s' % '，'.join(components),
                evidence={'components': components},
            ))

    # ---- 4b. 管理员所属包不在安装列表里时（例如只回放了 device_policy）单独报 ----
    for admin_package in sorted(admin_packages - known_packages):
        components = sorted(admin.component for admin in admin_list
                            if admin.package == admin_package)
        findings.append(RiskFinding(
            subject=admin_package,
            risk='device_admin_active',
            level='high',
            detail='设备管理员已激活：%s' % '，'.join(components),
            evidence={'components': components},
        ))

    # ---- 5. 设备级设置 ----
    settings = settings or {}
    if parse_bool_setting(settings.get('adb_enabled')) is True:
        findings.append(RiskFinding(
            subject='device',
            risk='adb_enabled',
            level='medium',
            detail='ADB 调试已开启（settings global adb_enabled=1）：连接到电脑即可读取设备数据',
            evidence={'setting': 'adb_enabled', 'value': '1'},
        ))
    if parse_bool_setting(settings.get('development_settings_enabled')) is True:
        findings.append(RiskFinding(
            subject='device',
            risk='development_settings_enabled',
            level='low',
            detail='开发者选项已开启（development_settings_enabled=1）',
            evidence={'setting': 'development_settings_enabled', 'value': '1'},
        ))
    if parse_bool_setting(settings.get('install_non_market_apps')) is True:
        findings.append(RiskFinding(
            subject='device',
            risk='unknown_sources_enabled',
            level='medium',
            detail='允许安装未知来源应用（install_non_market_apps=1）',
            evidence={'setting': 'install_non_market_apps', 'value': '1'},
        ))

    findings.sort(key=lambda item: (item.subject, item.risk,
                                    str(item.evidence.get('permission', ''))))
    return findings


# ---------------------------------------------------------------- 其它文本

def parse_adb_devices(text: str) -> List[Dict[str, str]]:
    """解析 ``adb devices``，返回 ``[{'serial': ..., 'state': ...}]``。

    ``List of devices attached`` 表头、``* daemon started`` 提示行自动跳过。
    """
    devices: List[Dict[str, str]] = []
    for raw_line in (text or '').splitlines():
        line = raw_line.strip()
        if not line or line.startswith('*') or line.lower().startswith('list of devices'):
            continue
        match = _DEVICE_LINE.match(line)
        if match is not None:
            devices.append({'serial': match.group('serial'),
                            'state': match.group('state')})
    return devices


def artifact_kind_from_name(name: str) -> str:
    """按离线回放文件名猜 artifact 类型；猜不出返回空字符串。

    目录回放约定（见 ``docs/platforms/android.md`` 第 4 节）：:

        pm-list.txt                         -> 'pm'
        dumpsys-package-<pkg>.txt           -> 'package'
        device-policy.txt / dumpsys-device_policy.txt -> 'device_policy'
        settings.txt / settings-<key>.txt   -> 'settings'
    """
    lowered = (name or '').strip().lower()
    if not lowered:
        return ''
    if lowered.startswith('pm') or lowered.startswith('packages'):
        return 'pm'
    if lowered.startswith(('dumpsys-package', 'dumpsys_package')):
        return 'package'
    if 'device' in lowered and 'polic' in lowered:
        return 'device_policy'
    if lowered.startswith('settings'):
        return 'settings'
    return ''


def guess_artifact_kind(text: str, name: str = '') -> str:
    """按内容猜 artifact 类型（文件名优先），猜不出返回空字符串。"""
    by_name = artifact_kind_from_name(name)
    if by_name:
        return by_name
    body = text or ''
    lowered = body.lower()
    lines = [line.strip() for line in body.splitlines() if line.strip()]
    if not lines:
        return ''
    if ('madminlist' in lowered or 'active admins' in lowered
            or 'current device policy' in lowered):
        return 'device_policy'
    if _PACKAGE_HEADER.search(body) is not None or 'requested permissions:' in lowered:
        return 'package'
    if any(line.startswith('package:') for line in lines):
        return 'pm'
    if all(_KV_LINE.match(line) is not None for line in lines):
        return 'settings'
    return ''
