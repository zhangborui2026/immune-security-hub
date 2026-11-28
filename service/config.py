# -*- coding: utf-8 -*-
"""引擎配置：严格加载 + 按基线回滚（自愈第 2 项）。

设计取舍（写进代码，避免以后「顺手放宽」）：

* **未知键 = 错误**，不是忽略。配置是攻击面：多出来的键往往意味着有人手工
  改过或写入了别的结构，静默忽略会让「被改」看起来像「没改」。
* **缺键 = 错误**。截断的文件必须判为漂移并回滚，而不是悄悄套默认值。
* 回滚依据是 ``engine-config.baseline.json``（安装时由配置本身提升而来），
  比较用**规范化 JSON 的 SHA256**，因此空白/键序变化不算漂移，任何值变化算。
* 回滚后重新加载校验一次；回滚失败会返回 ``error`` 并写 ERROR 日志——**不静默**。
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping

from .paths import Layout

#: 配置结构版本（结构变化必须自增，旧版本配置会被判为漂移并回滚）。
CONFIG_VERSION = 1

#: 配置全文（含默认值）——安装器据此生成初版配置。
_DEFAULTS: Dict[str, Any] = {
    'version': CONFIG_VERSION,
    'poll_seconds': 2.0,
    'self_check_seconds': 60.0,
    'heartbeat_seconds': 10.0,
    'include_image_load': False,
    'alert_file': 'logs/alerts.jsonl',
    'log_level': 'INFO',
    'config_rollback': True,
    'sysmon_check': True,
    'sysmon_reapply': False,
    'sysmon_config_path': '',
    'sysmon_config_sha256': '',
    'watchdog_interval_seconds': 10.0,
}

#: 允许的日志级别。
LOG_LEVELS = ('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL')


class ConfigError(ValueError):
    """配置非法（未知键/缺键/类型错/越界/JSON 损坏）。"""


@dataclass(frozen=True)
class EngineConfig:
    """引擎运行配置（不可变，字段与配置文件的键一一对应）。

    默认值即「安全默认」：只检测+告警，不自动重装 Sysmon 配置
    （``sysmon_reapply=False``，对应红线：不得改动本机检测数据源配置）。
    """

    version: int = CONFIG_VERSION
    poll_seconds: float = 2.0
    self_check_seconds: float = 60.0
    heartbeat_seconds: float = 10.0
    include_image_load: bool = False
    alert_file: str = 'logs/alerts.jsonl'
    log_level: str = 'INFO'
    config_rollback: bool = True
    sysmon_check: bool = True
    sysmon_reapply: bool = False
    sysmon_config_path: str = ''
    sysmon_config_sha256: str = ''
    watchdog_interval_seconds: float = 10.0

    def to_dict(self) -> Dict[str, Any]:
        """按配置键顺序输出字典。"""
        return {key: asdict(self)[key] for key in _DEFAULTS}


@dataclass(frozen=True)
class ConfigDrift:
    """一次配置漂移检查的结果（自愈记录，可直接写日志/告警）。"""

    drifted: bool = False
    restored: bool = False
    reason: str = ''
    detail: str = ''
    config_digest: str = ''
    baseline_digest: str = ''
    error: str = ''

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {
            'drifted': self.drifted,
            'restored': self.restored,
            'reason': self.reason,
            'detail': self.detail,
            'config_digest': self.config_digest,
            'baseline_digest': self.baseline_digest,
            'error': self.error,
        }


# ---------------------------------------------------------------- 校验
def _require_bool(key: str, value: Any) -> bool:
    """校验布尔值（拒绝 ``"true"`` 这类字符串，避免静默强制转换）。"""
    if not isinstance(value, bool):
        raise ConfigError('%s 必须是布尔值，实际 %r' % (key, value))
    return value


def _require_number(key: str, value: Any, minimum: float, maximum: float) -> float:
    """校验数值范围；``bool`` 是 ``int`` 子类，必须单独排除。"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError('%s 必须是数字，实际 %r' % (key, value))
    number = float(value)
    if not (minimum <= number <= maximum):
        raise ConfigError('%s 越界：%r 不在 [%s, %s]' % (key, number, minimum, maximum))
    return number


def _require_str(key: str, value: Any, allow_empty: bool = True) -> str:
    """校验字符串。"""
    if not isinstance(value, str):
        raise ConfigError('%s 必须是字符串，实际 %r' % (key, value))
    if not allow_empty and not value.strip():
        raise ConfigError('%s 不能为空' % key)
    return value


def _require_digest(key: str, value: Any) -> str:
    """校验 SHA256 十六进制串（允许空串表示「未配置基线」）。"""
    text = _require_str(key, value)
    if not text:
        return text
    if len(text) != 64:
        raise ConfigError('%s 必须是 64 位 SHA256 十六进制串，实际长度 %d' % (key, len(text)))
    try:
        int(text, 16)
    except ValueError as exc:
        raise ConfigError('%s 不是十六进制串：%r' % (key, text)) from exc
    return text.lower()


def config_from_mapping(raw: Mapping[str, Any]) -> EngineConfig:
    """从映射构造并严格校验配置。

    :raises ConfigError: 未知键 / 缺键 / 类型不符 / 越界
    """
    if not isinstance(raw, Mapping):
        raise ConfigError('配置根节点必须是对象，实际 %r' % type(raw).__name__)
    unknown = sorted(set(raw) - set(_DEFAULTS))
    if unknown:
        raise ConfigError('未知配置键：%s' % ', '.join(unknown))
    missing = sorted(set(_DEFAULTS) - set(raw))
    if missing:
        raise ConfigError('缺少配置键：%s' % ', '.join(missing))

    version = raw['version']
    if isinstance(version, bool) or not isinstance(version, int) or version != CONFIG_VERSION:
        raise ConfigError('version 必须为 %d，实际 %r' % (CONFIG_VERSION, version))

    log_level = _require_str('log_level', raw['log_level'], allow_empty=False).upper()
    if log_level not in LOG_LEVELS:
        raise ConfigError('log_level 必须是 %s 之一，实际 %r' % ('/'.join(LOG_LEVELS), log_level))

    return EngineConfig(
        version=version,
        poll_seconds=_require_number('poll_seconds', raw['poll_seconds'], 0.2, 60.0),
        self_check_seconds=_require_number('self_check_seconds', raw['self_check_seconds'], 5.0, 3600.0),
        heartbeat_seconds=_require_number('heartbeat_seconds', raw['heartbeat_seconds'], 1.0, 300.0),
        include_image_load=_require_bool('include_image_load', raw['include_image_load']),
        alert_file=_require_str('alert_file', raw['alert_file'], allow_empty=False),
        log_level=log_level,
        config_rollback=_require_bool('config_rollback', raw['config_rollback']),
        sysmon_check=_require_bool('sysmon_check', raw['sysmon_check']),
        sysmon_reapply=_require_bool('sysmon_reapply', raw['sysmon_reapply']),
        sysmon_config_path=_require_str('sysmon_config_path', raw['sysmon_config_path']),
        sysmon_config_sha256=_require_digest('sysmon_config_sha256', raw['sysmon_config_sha256']),
        watchdog_interval_seconds=_require_number(
            'watchdog_interval_seconds', raw['watchdog_interval_seconds'], 2.0, 300.0),
    )


def default_config(**overrides: Any) -> EngineConfig:
    """生成默认配置（可覆写单个键，覆写值同样走严格校验）。"""
    raw = dict(_DEFAULTS)
    raw.update(overrides)
    return config_from_mapping(raw)


# ---------------------------------------------------------------- 读写
def canonical_json(config: EngineConfig) -> str:
    """规范化 JSON 文本（键排序、紧凑分隔符），用于摘要计算。"""
    return json.dumps(config.to_dict(), sort_keys=True, ensure_ascii=False,
                      separators=(',', ':'))


def config_digest(config: EngineConfig) -> str:
    """配置内容摘要（SHA256，十六进制小写）。"""
    return hashlib.sha256(canonical_json(config).encode('utf-8')).hexdigest()


def load_config_file(path: Path) -> EngineConfig:
    """读取并校验配置文件。

    :raises ConfigError: 文件不存在 / JSON 损坏 / 内容非法
    """
    try:
        text = Path(path).read_text(encoding='utf-8-sig')
    except OSError as exc:
        raise ConfigError('配置不可读：%s（%s）' % (path, exc)) from exc
    try:
        raw = json.loads(text)
    except ValueError as exc:
        raise ConfigError('配置 JSON 损坏：%s（%s）' % (path, exc)) from exc
    if not isinstance(raw, dict):
        raise ConfigError('配置根节点不是对象：%s' % path)
    return config_from_mapping(raw)


def write_config_file(path: Path, config: EngineConfig, *, fsync: bool = True) -> None:
    """原子写入配置文件（同目录临时文件 + ``os.replace``）。"""
    target = Path(path)
    payload = json.dumps(config.to_dict(), ensure_ascii=False, indent=2) + '\n'
    _atomic_write(target, payload.encode('utf-8'), fsync=fsync)


def _atomic_write(target: Path, data: bytes, *, fsync: bool = True) -> None:
    """原子写文件；失败抛 ``OSError``（由调用方记录，不吞）。"""
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(target.name + '.tmp')
    with open(temp, 'wb') as handle:
        handle.write(data)
        handle.flush()
        if fsync:
            os.fsync(handle.fileno())
    os.replace(str(temp), str(target))


def install_config(layout: Layout, config: EngineConfig) -> None:
    """写入配置**并**把它提升为基线（安装流程用）。"""
    write_config_file(layout.config_path, config)
    write_config_file(layout.baseline_path, config)


def load_baseline(layout: Layout) -> EngineConfig:
    """读取配置基线。"""
    return load_config_file(layout.baseline_path)


def check_and_rollback(layout: Layout, logger: Any = None) -> ConfigDrift:
    """检查配置是否偏离基线；偏离则用基线覆盖并复核。

    自愈第 2 项「配置被改 → 按基线回滚」的唯一入口。引擎自检循环与看门狗
    都调用它（幂等）。

    :param layout: 安装布局
    :param logger: 可选的 ``logging.Logger``
    :return: 检查结果；``error`` 非空表示回滚未完成（**不静默**）
    """
    baseline_path = layout.baseline_path
    config_path = layout.config_path

    if not baseline_path.exists():
        message = '配置基线不存在，无法回滚：%s' % baseline_path
        _log(logger, 'error', message)
        return ConfigDrift(error=message)

    try:
        baseline = load_baseline(layout)
    except ConfigError as exc:
        message = '配置基线自身非法，无法回滚：%s' % exc
        _log(logger, 'error', message)
        return ConfigDrift(error=message)

    baseline_digest = config_digest(baseline)
    _log(logger, 'debug', '配置基线摘要 %s', baseline_digest)

    reason = ''
    detail = ''
    current_digest = ''
    if not config_path.exists():
        reason = 'missing'
        detail = '配置文件缺失'
    else:
        try:
            current = load_config_file(config_path)
        except ConfigError as exc:
            reason = 'invalid'
            detail = str(exc)
        else:
            current_digest = config_digest(current)
            if current_digest != baseline_digest:
                reason = 'changed'
                detail = '配置摘要与基线不一致'
    if not reason:
        return ConfigDrift(config_digest=current_digest, baseline_digest=baseline_digest)

    _log(logger, 'warning', '检测到配置漂移（%s：%s），按基线回滚：%s',
         reason, detail, config_path)
    try:
        _atomic_write(config_path, baseline_path.read_bytes(), fsync=True)
        restored_config = load_config_file(config_path)
    except (OSError, ConfigError) as exc:
        message = '按基线回滚配置失败（%s）：%s' % (reason, exc)
        _log(logger, 'error', message)
        return ConfigDrift(drifted=True, reason=reason, detail=detail,
                           config_digest=current_digest,
                           baseline_digest=baseline_digest, error=message)

    if config_digest(restored_config) != baseline_digest:
        message = '回滚后配置仍与基线不一致：%s' % config_path
        _log(logger, 'error', message)
        return ConfigDrift(drifted=True, reason=reason, detail=detail,
                           config_digest=current_digest,
                           baseline_digest=baseline_digest, error=message)

    _log(logger, 'warning', '配置已回滚到基线：%s', config_path)
    return ConfigDrift(drifted=True, restored=True, reason=reason, detail=detail,
                       config_digest=current_digest, baseline_digest=baseline_digest)


def _log(logger: Any, level: str, message: str, *args: Any) -> None:
    """给可选 logger 的安全日志包装（无 logger 时写 stderr 之外的静默？不——写 stderr）。"""
    text = message % args if args else message
    if logger is not None:
        getattr(logger, level)(text)
    else:
        import sys
        print('[config] %s: %s' % (level.upper(), text), file=sys.stderr)


def describe_defaults() -> List[str]:
    """返回默认配置的键名列表（安装器写日志/验收报告用）。"""
    return list(_DEFAULTS)
