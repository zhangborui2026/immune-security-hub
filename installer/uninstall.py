# -*- coding: utf-8 -*-
"""卸载编排：``sc stop`` → ``sc delete`` →（Sysmon 卸载，**受红线保护**）→
清本体系计划任务 → 删残留目录。

红线保护（比验收项优先）：

* **Sysmon 卸载默认不执行**。本机 Sysmon 是 v1 生产防护与所有并行工作的唯一
  检测数据源，停了会同时让它们失明。``sysmon64 -u`` 只实现代码 + mock 单测，
  必须显式 ``--remove-sysmon --confirm-remove-sysmon REMOVE-SYSMON`` 才可能执行，
  且在 S3 验收中**不执行**。
* 只删 ``AegisV2*`` 计划任务；v1 的 ``Aegis*`` 任务一个都不动。
* 不删 ``C:\\Ops``、不删 ``C:\\Logs``（v1 生产目录）；数据目录默认保留，
  ``--remove-data`` 才删。

顺序细节：**先创建看门狗禁用标记 → 删看门狗 → 删引擎**，否则看门狗会在卸载
过程中把引擎又拉起来，导致 ``sc delete`` 与 ``sc start`` 打架。
"""
from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from service import ENGINE_SERVICE_NAME, WATCHDOG_SERVICE_NAME
from service.host import is_admin
from service.logging_util import build_logger
from service.paths import Layout
from service.selfheal import SYSMON_UNINSTALL_TOKEN, ServiceHealer

from . import runtime, services, tasks

#: 卸载器日志 logger 名。
UNINSTALL_LOGGER_NAME = 'aegis.uninstaller'


@dataclass(frozen=True)
class UninstallStep:
    """卸载过程中的一步。"""

    name: str
    ok: bool
    detail: str = ''
    executed: bool = False
    skipped: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {'name': self.name, 'ok': self.ok, 'detail': self.detail,
                'executed': self.executed, 'skipped': self.skipped}


@dataclass
class UninstallResult:
    """卸载结果。"""

    ok: bool = False
    dry_run: bool = False
    steps: List[UninstallStep] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    final_state: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {
            'ok': self.ok, 'dry_run': self.dry_run,
            'steps': [step.to_dict() for step in self.steps],
            'errors': list(self.errors),
            'final_state': dict(self.final_state),
        }


def uninstall(layout: Layout, *, remove_data: bool = False, remove_sysmon: bool = False,
              confirm_sysmon: str = '', dry_run: bool = False,
              backend: Optional[Any] = None, task_runner: Optional[Any] = None,
              healer: Optional[ServiceHealer] = None,
              logger: Any = None) -> UninstallResult:
    """执行卸载。

    :param layout: 安装布局
    :param remove_data: ``True`` 时删除整个数据目录（默认保留配置/日志/告警）
    :param remove_sysmon: ``True`` **才**尝试卸载 Sysmon（还需确认令牌；默认禁止）
    :param confirm_sysmon: Sysmon 卸载确认令牌 ``REMOVE-SYSMON``
    :param dry_run: 只报告将执行的步骤，不改系统
    :param backend: 注入的服务后端（单测）
    :param task_runner: 注入的计划任务执行器（单测）
    :param healer: 注入的自愈器（单测；只用于 sc 查询与受保护的 Sysmon 卸载）
    """
    result = UninstallResult(dry_run=dry_run)
    layout.ensure_dirs()
    active_logger = logger or build_logger(UNINSTALL_LOGGER_NAME, layout.install_log,
                                           'INFO', console=True)
    impl = backend or services.Pywin32Backend()
    inspector = healer or ServiceHealer(logger=active_logger)

    def add(name: str, ok: bool, detail: str, executed: bool = True,
            skipped: bool = False) -> bool:
        """记录一步并写日志。"""
        result.steps.append(UninstallStep(name=name, ok=ok, detail=detail,
                                          executed=executed, skipped=skipped))
        if ok:
            active_logger.info('[%s] %s', name, detail)
        else:
            active_logger.error('[%s] %s', name, detail)
            result.errors.append('%s：%s' % (name, detail))
        return ok

    if not add('admin', is_admin(), '管理员权限检查'):
        return result

    if dry_run:
        add('watchdog-disable', True,
            '干跑：将写入看门狗禁用标记 %s' % layout.watchdog_disable_flag, executed=False)
        for name in (WATCHDOG_SERVICE_NAME, ENGINE_SERVICE_NAME):
            add('service-delete:%s' % name, True, '干跑：将停止并删除服务 %s' % name,
                executed=False)
    else:
        # 1) 先禁看门狗，避免它把引擎拉回来
        try:
            layout.state_dir.mkdir(parents=True, exist_ok=True)
            layout.watchdog_disable_flag.write_text('uninstall in progress\n',
                                                   encoding='utf-8')
        except OSError as exc:
            add('watchdog-disable', False, '写入看门狗禁用标记失败：%s' % exc)
            return result
        add('watchdog-disable', True, '已写入看门狗禁用标记：%s' % layout.watchdog_disable_flag)

        # 2) 停+删服务（先看门狗后引擎）
        try:
            for action in services.remove_services(layout, impl):
                add('service-delete:%s' % action.name, action.ok, action.detail,
                    executed=action.executed)
        except services.ServiceError as exc:
            add('service-delete', False, '删除服务失败：%s' % exc)
            return result

    # 3) Sysmon 卸载（红线：默认不执行）
    if not remove_sysmon:
        add('sysmon-uninstall', True,
            '已跳过：保护本机唯一检测数据源（红线）。需要时显式 --remove-sysmon '
            '--confirm-remove-sysmon %s' % SYSMON_UNINSTALL_TOKEN,
            executed=False, skipped=True)
    elif dry_run:
        add('sysmon-uninstall', True, '干跑：将执行 sysmon64 -u（不会真的执行）',
            executed=False)
    else:
        sysmon = inspector.uninstall_sysmon(confirm=confirm_sysmon)
        add('sysmon-uninstall', sysmon.ok,
            sysmon.error or '已执行 sysmon64 -u', executed=sysmon.executed)

    # 4) 清本体系计划任务（只碰 AegisV2*；干跑只读枚举，绝不删除）
    if dry_run:
        try:
            planned = tasks.list_own_tasks(runner=task_runner)
        except (RuntimeError, OSError) as exc:
            add('task-cleanup', False, '干跑：枚举本体系计划任务失败：%s' % exc)
        else:
            add('task-cleanup', True,
                '干跑：将删除本体系计划任务 %d 个：%s' % (
                    len(planned), ', '.join(planned) or '（无）'),
                executed=False)
    else:
        try:
            own = tasks.cleanup_own_tasks(runner=task_runner)
        except (RuntimeError, OSError) as exc:
            add('task-cleanup', False, '清理本体系计划任务失败：%s' % exc)
        else:
            remaining = tasks.list_own_tasks(runner=task_runner)
            add('task-cleanup', all(action.ok for action in own) and not remaining,
                '本体系计划任务删除 %d 个%s' % (
                    len(own),
                    '' if not remaining else '；仍残留：%s' % ', '.join(remaining)))

    # 5) 删残留目录（宿主二进制；--remove-data 连数据一起删）
    if dry_run:
        add('host-cleanup', True, '干跑：将删除宿主目录 %s' % layout.engine_dir, executed=False)
        add('data-cleanup', True,
            '干跑：%s' % ('将删除数据目录 %s' % layout.home
                          if remove_data else '保留数据目录'), executed=False)
    else:
        try:
            removed = runtime.cleanup_host(layout)
        except runtime.HostBuildError as exc:
            add('host-cleanup', False, '删除宿主目录失败：%s' % exc)
        else:
            add('host-cleanup', True, '已删除宿主目录内容 %d 项：%s' % (
                len(removed), layout.engine_dir))
        if remove_data:
            try:
                shutil.rmtree(layout.home)
            except OSError as exc:
                add('data-cleanup', False, '删除数据目录失败：%s' % exc)
            else:
                add('data-cleanup', True, '已删除数据目录：%s' % layout.home)
        else:
            add('data-cleanup', True,
                '已保留数据目录（配置/日志/告警）：%s（彻底删除用 --remove-data）' % layout.home,
                executed=False, skipped=True)
        # 服务已不存在，禁用标记没有意义；删掉避免下次安装被误导
        try:
            if layout.watchdog_disable_flag.exists():
                layout.watchdog_disable_flag.unlink()
        except OSError as exc:
            add('watchdog-enable', False, '移除看门狗禁用标记失败：%s' % exc)
        else:
            add('watchdog-enable', True, '已移除看门狗禁用标记')

    # 6) 终态复核：服务应报 1060（不存在）；Sysmon 必须仍在运行（红线）
    final: Dict[str, Any] = {}
    if dry_run:
        add('verify', True, '干跑：未做终态复核', executed=False)
    else:
        try:
            final['services'] = {name: impl.query_state(name)
                                 for name in (ENGINE_SERVICE_NAME, WATCHDOG_SERVICE_NAME)}
        except services.ServiceError as exc:
            add('verify', False, '终态复核失败：%s' % exc)
        else:
            missing = all(state == 'missing' for state in final['services'].values())
            add('verify', missing, '服务终态 %s' % final['services'])
        final['sysmon64'] = inspector.query_state('Sysmon64')
        add('sysmon-still-running', final['sysmon64'] == 'running',
            'Sysmon64 状态 %s（红线：卸载不得让本机检测失明）' % final['sysmon64'])
    result.final_state = final
    result.ok = not result.errors
    active_logger.info('卸载结束：ok=%s errors=%d', result.ok, len(result.errors))
    return result
