"""Android 平台适配器包（P3）：ADB 旁路采集 → :class:`core.models.Event`。

**Tier 3：旁路扫描，不在手机上驻留任何东西**（定级依据见
``docs/跨平台改造方案.md`` 第 4 节；平台文档见 ``docs/platforms/android.md``）。

对外入口：

* :class:`~adapters.android.adapter.AndroidAdapter` —— collect / act / verify
* :func:`~adapters.android.adb.parse_package_list` —— ``pm list packages`` → 包字典
* :func:`~adapters.android.adb.parse_package_dump` —— ``dumpsys package`` → 包详情
* :func:`~adapters.android.adb.parse_device_policy` —— ``dumpsys device_policy`` → 管理员列表
* :func:`~adapters.android.adb.risky_packages` —— 规则化风险判定

用法（在仓库根目录执行，需把仓库根加入 sys.path / cwd）::

    from adapters.android import AndroidAdapter

    adapter = AndroidAdapter(host='android-1')
    events = adapter.collect('C:/Ops/samples/android')   # 离线回放（无需真机）
    events = adapter.collect()                            # 真实采集（需 adb + 已授权设备）
    findings = adapter.last_findings                       # 风险判定结果

数据源诚实声明：只做了 ADB 旁路读取（``pm`` / ``dumpsys`` / ``settings``）；
**没有** root 级采集、实时进程/网络监控、设备端驻留组件，也不做自动处置。
"""
from __future__ import annotations

from .adb import (
    HIGH_RISK_PERMISSIONS,
    RISK_LABELS,
    TRUSTED_INSTALLERS,
    DeviceAdmin,
    PackageInfo,
    RiskFinding,
    artifact_kind_from_name,
    guess_artifact_kind,
    highest_level,
    merge_package,
    parse_adb_devices,
    parse_bool_setting,
    parse_device_policy,
    parse_package_dump,
    parse_package_list,
    parse_setting_value,
    parse_settings_text,
    risky_packages,
)
from .adapter import (
    DEFAULT_ADB,
    DEFAULT_MAX_DUMPSYS_PACKAGES,
    DEFAULT_TIMEOUT,
    DEVICE_SETTING_KEYS,
    AndroidAdapter,
)

__all__ = [
    'AndroidAdapter',
    'DEFAULT_ADB',
    'DEFAULT_MAX_DUMPSYS_PACKAGES',
    'DEFAULT_TIMEOUT',
    'DEVICE_SETTING_KEYS',
    'DeviceAdmin',
    'HIGH_RISK_PERMISSIONS',
    'PackageInfo',
    'RISK_LABELS',
    'RiskFinding',
    'TRUSTED_INSTALLERS',
    'artifact_kind_from_name',
    'guess_artifact_kind',
    'highest_level',
    'merge_package',
    'parse_adb_devices',
    'parse_bool_setting',
    'parse_device_policy',
    'parse_package_dump',
    'parse_package_list',
    'parse_setting_value',
    'parse_settings_text',
    'risky_packages',
]
__version__ = '0.1.0'
