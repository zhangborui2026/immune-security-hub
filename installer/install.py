# -*- coding: utf-8 -*-
"""安装编排（幂等）：构建宿主 → 写配置与基线 → 注册服务 → 启动 → 复核。

权限模型（硬性设计约束 3）：**安装是唯一需要管理员的步骤**。本模块不弹 UAC、
不创建「最高权限计划任务」，也不修改 ``Run`` 自启动项；开机自启全部交给 SCM。
缺少管理员权限时直接拒绝（``ok=False``），不做半安装——半装状态比没装更危险。

幂等性保证：

* 宿主已存在且冒烟通过 → 不重建；
* 配置已存在且合法 → 保留（不覆盖用户的 Sysmon 基线与调参），基线缺失时才提升；
* 服务已存在 → ``ChangeServiceConfig`` 更新，不删除重建（避免误删运行中服务）。
"""
from __future__ import annotations

import json
import shutil
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from service import ENGINE_SERVICE_NAME, WATCHDOG_SERVICE_NAME
from service.config import (ConfigError, EngineConfig, config_digest, default_config,
                            load_config_file, write_config_file)
from service.host import is_admin
from service.logging_util import build_logger
from service.paths import Layout
from service.selfheal import file_digest

from . import runtime, services

#: 默认读取的 Sysmon 配置（v1 安装目录，**只读**，绝不修改）。
DEFAULT_SYSMON_XML = r'C:\Ops\tools\sysmon\aegis-sysmon.xml'
#: 安装器日志 logger 名。
INSTALL_LOGGER_NAME = 'aegis.installer'
#: 安装报告默认相对路径（相对数据目录）。
DEFAULT_REPORT_RELPATH = Path('logs') / 'INSTALL-REPORT.md'


@dataclass(frozen=True)
class InstallStep:
    """安装过程中的一步。"""

    name: str
    ok: bool
    detail: str = ''
    executed: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {'name': self.name, 'ok': self.ok, 'detail': self.detail,
                'executed': self.executed}


@dataclass
class InstallResult:
    """安装结果。"""

    ok: bool = False
    steps: List[InstallStep] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    layout: Dict[str, str] = field(default_factory=dict)
    host: Dict[str, Any] = field(default_factory=dict)
    config: Dict[str, Any] = field(default_factory=dict)
    service_actions: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {
            'ok': self.ok,
            'steps': [step.to_dict() for step in self.steps],
            'errors': list(self.errors),
            'layout': dict(self.layout),
            'host': dict(self.host),
            'config': dict(self.config),
            'service_actions': list(self.service_actions),
        }


def resolve_sysmon_xml(explicit: Optional[str] = None) -> str:
    """确定 Sysmon 配置路径（只读）：显式参数 > v1 安装路径 > 空。"""
    if explicit:
        return explicit
    candidate = Path(DEFAULT_SYSMON_XML)
    return str(candidate) if candidate.is_file() else ''


def build_install_config(layout: Layout, *, sysmon_xml: Optional[str] = None,
                         include_image_load: bool = False,
                         logger: Any = None) -> EngineConfig:
    """生成（或保留）安装配置。

    已有合法配置时**保留**（连同它记录的 Sysmon 基线），只在缺失/损坏时重建。
    """
    if layout.config_path.is_file():
        try:
            existing = load_config_file(layout.config_path)
        except ConfigError as exc:
            if logger is not None:
                logger.warning('已有配置非法（%s），将重建；原文件备份为 .broken', exc)
            shutil.copy2(layout.config_path, layout.config_path.with_suffix('.json.broken'))
        else:
            if logger is not None:
                logger.info('保留已有配置：%s（摘要 %s）', layout.config_path,
                            config_digest(existing))
            return existing

    xml_path = resolve_sysmon_xml(sysmon_xml)
    digest = ''
    if xml_path:
        try:
            digest = file_digest(Path(xml_path))
        except OSError as exc:
            if logger is not None:
                logger.warning('Sysmon 配置不可读（%s），不记录基线摘要：%s', xml_path, exc)
    return default_config(include_image_load=include_image_load,
                          sysmon_config_path=xml_path,
                          sysmon_config_sha256=digest)


def install(layout: Layout, *, python_exe: Optional[str] = None, start: bool = True,
            sysmon_xml: Optional[str] = None, include_image_load: bool = False,
            backend: Optional[Any] = None, force_host: bool = False,
            logger: Any = None) -> InstallResult:
    """执行安装（幂等）。

    :param layout: 安装布局
    :param python_exe: 宿主使用的解释器（默认当前解释器）
    :param start: 安装后是否立即启动服务
    :param sysmon_xml: Sysmon 配置路径（只读，用于记录基线摘要）
    :param backend: 注入的服务后端（单测用假后端）
    :param force_host: 强制重建宿主目录
    :param logger: 注入 logger（默认写 ``home/logs/installer.log``）
    """
    result = InstallResult(layout=layout.as_dict())
    layout.ensure_dirs()
    active_logger = logger or build_logger(INSTALL_LOGGER_NAME, layout.install_log,
                                           'INFO', console=True)
    active_logger.info('安装开始：%s', json.dumps(layout.as_dict(), ensure_ascii=False))

    def add(name: str, ok: bool, detail: str, executed: bool = True) -> bool:
        """记录一步并写日志。"""
        result.steps.append(InstallStep(name=name, ok=ok, detail=detail, executed=executed))
        if ok:
            active_logger.info('[%s] %s', name, detail)
        else:
            active_logger.error('[%s] %s', name, detail)
            result.errors.append('%s：%s' % (name, detail))
        return ok

    # 1) 管理员权限（安装是唯一需要提权的一步）
    if not add('admin', is_admin(), '管理员权限检查'):
        return result

    # 2) 宿主构建（解释器副本 + DLL + ._pth），并复核入口脚本可导入
    try:
        build = runtime.build_host(layout, python_exe, force=force_host)
    except (runtime.HostBuildError, OSError) as exc:
        add('host-build', False, '宿主构建失败：%s' % exc)
        return result
    result.host = build.to_dict()
    add('host-build', True, '宿主就绪：%s（%d 个 DLL，Python %s）' % (
        build.engine_exe, len(build.dlls), build.python_version))

    for entry in (layout.engine_entry, layout.watchdog_entry):
        try:
            version_proc = runtime.run_entry_version(layout, entry)
        except (runtime.HostBuildError, OSError) as exc:
            add('entry-smoke:%s' % entry.name, False, '入口冒烟无法执行：%s' % exc)
            return result
        if not add('entry-smoke:%s' % entry.name, version_proc.returncode == 0,
                   '入口 %s 冒烟 rc=%d：%s' % (
                       entry.name, version_proc.returncode,
                       runtime.last_output_line(version_proc))):
            return result

    # 3) 配置 + 基线
    try:
        config = build_install_config(layout, sysmon_xml=sysmon_xml,
                                      include_image_load=include_image_load,
                                      logger=active_logger)
        if not layout.baseline_path.is_file():
            write_config_file(layout.baseline_path, config)
            baseline_action = '写入基线'
        else:
            baseline_action = '保留已有基线'
        if not layout.config_path.is_file():
            write_config_file(layout.config_path, config)
            config_action = '写入配置'
        else:
            config_action = '保留已有配置'
    except (ConfigError, OSError) as exc:
        add('config', False, '配置写入失败：%s' % exc)
        return result
    result.config = {'path': str(layout.config_path), 'digest': config_digest(config),
                     'baseline': str(layout.baseline_path),
                     'alert_file': str(layout.alert_path(config.alert_file))}
    add('config', True, '%s + %s（摘要 %s）' % (config_action, baseline_action,
                                               result.config['digest']))

    # 4) 解除看门狗禁用标记（卸载时由卸载器创建）
    try:
        if layout.watchdog_disable_flag.exists():
            layout.watchdog_disable_flag.unlink()
            add('watchdog-enable', True, '已移除看门狗禁用标记')
        else:
            add('watchdog-enable', True, '无禁用标记', executed=False)
    except OSError as exc:
        add('watchdog-enable', False, '移除禁用标记失败：%s' % exc)
        return result

    # 5) 注册服务 + 失败恢复动作
    try:
        actions = services.register_services(layout, backend)
    except services.ServiceError as exc:
        add('service-register', False, '注册服务失败：%s' % exc)
        return result
    result.service_actions = [action.to_dict() for action in actions]
    add('service-register', True, '已注册/更新 %s 与 %s（AUTO_START/LocalSystem，恢复动作 5/10/30s）' % (
        ENGINE_SERVICE_NAME, WATCHDOG_SERVICE_NAME))

    # 6) 启动（先引擎后看门狗）
    if start:
        try:
            started = services.start_services(layout, backend)
        except services.ServiceError as exc:
            add('service-start', False, '启动服务失败：%s' % exc)
            return result
        result.service_actions.extend(action.to_dict() for action in started)
        add('service-start', True, '；'.join('%s=%s' % (a.name, a.detail) for a in started))
    else:
        add('service-start', True, '按 --no-start 跳过启动', executed=False)

    # 7) 复核：服务必须存在且（启动时）RUNNING
    try:
        states = {name: _query_state(backend, name)
                  for name in (ENGINE_SERVICE_NAME, WATCHDOG_SERVICE_NAME)}
    except services.ServiceError as exc:
        add('verify', False, '服务状态复核失败：%s' % exc)
        return result
    expected_running = start
    problems = [name for name, state in states.items()
                if state == 'missing' or (expected_running and state != 'running')]
    add('verify', not problems, '服务状态 %s%s' % (
        json.dumps(states, ensure_ascii=False),
        '' if not problems else '；异常：%s' % ', '.join(problems)))

    result.ok = not result.errors
    active_logger.info('安装结束：ok=%s errors=%d', result.ok, len(result.errors))
    return result


def _query_state(backend: Optional[Any], name: str) -> str:
    """用后端（或默认 pywin32 后端）查询服务状态。"""
    impl = backend or services.Pywin32Backend()
    return str(impl.query_state(name))


def write_install_report(result: InstallResult, path: Path) -> None:
    """把安装结果写成 Markdown（便于贴到 PR/验收报告）。"""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = ['# Aegis-Immune v2 安装报告', '',
             '- 时间：%s' % datetime.now().strftime('%Y-%m-%dT%H:%M:%S'),
             '- 仓库：%s' % result.layout.get('repo_root', ''),
             '- 数据目录：%s' % result.layout.get('home', ''),
             '- 结果：%s' % ('通过' if result.ok else '失败'), '',
             '| 步骤 | 结果 | 说明 |', '| :--- | :--- | :--- |']
    for step in result.steps:
        lines.append('| %s | %s | %s |' % (step.name, 'PASS' if step.ok else 'FAIL',
                                           step.detail.replace('|', '/')))
    if result.errors:
        lines.extend(['', '## 错误', ''])
        lines.extend('- %s' % error for error in result.errors)
    if result.host:
        lines.extend(['', '## 宿主', '',
                      '```json', json.dumps(result.host, ensure_ascii=False, indent=2), '```'])
    if result.config:
        lines.extend(['', '## 配置', '',
                      '```json', json.dumps(result.config, ensure_ascii=False, indent=2), '```'])
    target.write_text('\n'.join(lines) + '\n', encoding='utf-8')
