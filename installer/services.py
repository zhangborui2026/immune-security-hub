# -*- coding: utf-8 -*-
"""服务注册 / 删除 / 启停 / SCM 失败恢复动作（首选 pywin32）。

对应用户验收命令::

    sc.exe query AegisEngine    # STATE: RUNNING
    sc.exe qc AegisEngine       # START_TYPE: AUTO_START, SERVICE_START_NAME: LocalSystem

关键配置（硬性要求）：

* ``SERVICE_START_NAME = LocalSystem``（默认账户，不传 ``userName`` 即为 LocalSystem）
* ``START_TYPE = AUTO_START``（开机自启，不依赖任何用户登录）
* 失败恢复动作：``RESTART`` 5s / 10s / 30s（**≤ 30 秒**），reset 周期 86400s
* ``SERVICE_FAILURE_ACTIONS_FLAG = TRUE``（非崩溃失败也重启）

**不创建计划任务**（硬性设计约束 3）：开机自启由 SCM 负责，既不弹 UAC，也不用
「最高权限计划任务」绕过权限模型。

可测试性：所有 pywin32 调用都收在 :class:`Pywin32Backend` 里，单测注入
:class:`FakeBackend` 即可在无特权环境验证编排逻辑。
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from service import (ENGINE_SERVICE_NAME, SERVICE_DISPLAY_NAME, WATCHDOG_DISPLAY_NAME,
                     WATCHDOG_SERVICE_NAME)
from service.paths import Layout

#: 失败恢复动作（秒）——全部 ≤ 30 秒。
RECOVERY_DELAYS_MS: Tuple[int, int, int] = (5000, 10000, 30000)
#: 失败计数重置周期（秒）。
RECOVERY_RESET_SECONDS = 86400

#: SCM 状态码 → 归一化名称（与 service.selfheal 保持一致）。
_STATE_CODES = {
    1: 'stopped',
    2: 'start_pending',
    3: 'stop_pending',
    4: 'running',
    5: 'continue_pending',
    6: 'pause_pending',
    7: 'paused',
}


class ServiceError(RuntimeError):
    """服务注册/删除/启停失败。"""


@dataclass(frozen=True)
class ServiceSpec:
    """一个服务的注册参数。

    :param name: 服务名（SCM 里唯一）
    :param display_name: 显示名
    :param description: 描述
    :param class_string: pywin32 服务类（``module.Class``），写入注册表供排障
    :param entry_relative: 入口脚本相对 ``repo_root`` 的路径（SCM 启动参数）
    :param exe_relative: 宿主可执行文件相对 ``engine_dir`` 的名称
    """

    name: str
    display_name: str
    description: str
    class_string: str
    entry_relative: str
    exe_relative: str

    def entry_path(self, layout: Layout) -> Path:
        """返回入口脚本绝对路径。"""
        return layout.repo_root / self.entry_relative

    def exe_path(self, layout: Layout) -> Path:
        """返回该服务使用的宿主可执行文件路径。"""
        return layout.engine_dir / self.exe_relative


def specs(layout: Layout) -> Tuple[ServiceSpec, ServiceSpec]:
    """返回 ``(引擎, 看门狗)`` 两个服务定义（顺序即安装顺序）。

    两个服务用**不同文件名**的宿主（``AegisEngine.exe`` / ``AegisWatchdog.exe``），
    但共用同一份 ``._pth`` 与 DLL 目录：进程名可区分，杀引擎不会连坐看门狗。
    """
    del layout  # 入口/宿主路径在 ServiceSpec 的方法里按布局解析
    engine = ServiceSpec(
        name=ENGINE_SERVICE_NAME,
        display_name=SERVICE_DISPLAY_NAME,
        description=('Aegis-Immune 检测引擎：Sysmon 事件 → 19 条规则 → 告警 JSONL；'
                     'Session 0 常驻，不依赖用户登录或 UI。'),
        class_string='service.winservice.AegisEngineService',
        entry_relative='service/winservice.py',
        exe_relative='AegisEngine.exe',
    )
    watchdog = ServiceSpec(
        name=WATCHDOG_SERVICE_NAME,
        display_name=WATCHDOG_DISPLAY_NAME,
        description='Aegis-Immune 看门狗：引擎服务被停即拉起，配置漂移按基线回滚。',
        class_string='service.watchdog_service.AegisWatchdogService',
        entry_relative='service/watchdog_service.py',
        exe_relative='AegisWatchdog.exe',
    )
    return engine, watchdog


@dataclass(frozen=True)
class ServiceAction:
    """服务编排中的一步结果。"""

    name: str
    action: str
    ok: bool
    detail: str = ''
    executed: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {'name': self.name, 'action': self.action, 'ok': self.ok,
                'detail': self.detail, 'executed': self.executed}


class Pywin32Backend:
    """基于 pywin32 的服务后端（需要管理员权限）。"""

    def __init__(self, *, start_timeout: float = 30.0, stop_timeout: float = 30.0) -> None:
        self.start_timeout = start_timeout
        self.stop_timeout = stop_timeout

    # ------------------------------------------------------------ 内部
    @staticmethod
    def _win32() -> Any:
        """延迟导入 pywin32（模块在无 pywin32 环境下仍可 import，便于单测）。"""
        try:
            import win32service
            import win32serviceutil
        except ImportError as exc:  # pragma: no cover - 仅在未装 pywin32 时触发
            raise ServiceError('pywin32 不可用：%s（pip install pywin32）' % exc) from exc
        return win32service, win32serviceutil

    @staticmethod
    def _error_code(exc: BaseException) -> int:
        """取 ``pywintypes.error`` 的 winerror。"""
        return int(getattr(exc, 'winerror', -1))

    # ------------------------------------------------------------ 查询
    def exists(self, name: str) -> bool:
        """服务是否已注册。"""
        win32service, _ = self._win32()
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        try:
            try:
                handle = win32service.OpenService(scm, name, win32service.SERVICE_QUERY_STATUS)
            except win32service.error as exc:
                if self._error_code(exc) == 1060:
                    return False
                raise ServiceError('打开服务 %s 失败：%s' % (name, exc)) from exc
            win32service.CloseServiceHandle(handle)
            return True
        finally:
            win32service.CloseServiceHandle(scm)

    def query_state(self, name: str) -> str:
        """查询服务状态；不存在返回 ``missing``。"""
        win32service, _ = self._win32()
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        try:
            try:
                handle = win32service.OpenService(scm, name, win32service.SERVICE_QUERY_STATUS)
            except win32service.error as exc:
                if self._error_code(exc) == 1060:
                    return 'missing'
                raise ServiceError('打开服务 %s 失败：%s' % (name, exc)) from exc
            try:
                status = win32service.QueryServiceStatus(handle)
            finally:
                win32service.CloseServiceHandle(handle)
            return _STATE_CODES.get(int(status[1]), 'unknown')
        finally:
            win32service.CloseServiceHandle(scm)

    # ------------------------------------------------------------ 写
    def install(self, spec: ServiceSpec, layout: Layout) -> None:
        """注册服务（AUTO_START / LocalSystem / 自定义宿主 exe）。"""
        win32service, win32serviceutil = self._win32()
        exe = spec.exe_path(layout)
        if not exe.is_file():
            raise ServiceError('宿主不存在，先构建宿主：%s' % exe)
        entry = spec.entry_path(layout)
        if not entry.is_file():
            raise ServiceError('入口脚本不存在：%s' % entry)
        try:
            win32serviceutil.InstallService(
                spec.class_string,
                spec.name,
                spec.display_name,
                startType=win32service.SERVICE_AUTO_START,
                exeName=str(exe),
                exeArgs='"%s"' % entry,
                description=spec.description,
            )
        except (win32service.error, OSError) as exc:
            raise ServiceError('注册服务 %s 失败：%s' % (spec.name, exc)) from exc

    def update(self, spec: ServiceSpec, layout: Layout) -> None:
        """更新已注册服务的路径/启动类型/描述（幂等重装用）。"""
        win32service, win32serviceutil = self._win32()
        try:
            win32serviceutil.ChangeServiceConfig(
                spec.class_string,
                spec.name,
                startType=win32service.SERVICE_AUTO_START,
                exeName=str(spec.exe_path(layout)),
                exeArgs='"%s"' % spec.entry_path(layout),
                displayName=spec.display_name,
                description=spec.description,
            )
        except (win32service.error, OSError) as exc:
            raise ServiceError('更新服务 %s 失败：%s' % (spec.name, exc)) from exc

    def set_recovery(self, name: str, delays_ms: Sequence[int] = RECOVERY_DELAYS_MS,
                     reset_seconds: int = RECOVERY_RESET_SECONDS) -> None:
        """设置失败恢复动作（崩溃后自动重启，间隔 ≤ 30 秒）。"""
        win32service, _ = self._win32()
        if not delays_ms:
            raise ServiceError('恢复动作不能为空')
        actions = [(win32service.SC_ACTION_RESTART, int(delay)) for delay in delays_ms]
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ALL_ACCESS)
        try:
            handle = win32service.OpenService(scm, name, win32service.SERVICE_ALL_ACCESS)
        except win32service.error as exc:
            win32service.CloseServiceHandle(scm)
            raise ServiceError('设置恢复动作时打开服务失败：%s（%s）' % (name, exc)) from exc
        try:
            payload = {'ResetPeriod': int(reset_seconds), 'RebootMsg': '', 'Command': '',
                       'Actions': actions}
            win32service.ChangeServiceConfig2(handle, win32service.SERVICE_CONFIG_FAILURE_ACTIONS,
                                              payload)
            win32service.ChangeServiceConfig2(
                handle, win32service.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, True)
        except win32service.error as exc:
            raise ServiceError('设置服务 %s 恢复动作失败：%s' % (name, exc)) from exc
        finally:
            win32service.CloseServiceHandle(handle)
            win32service.CloseServiceHandle(scm)

    def start(self, name: str) -> None:
        """启动服务并等待 RUNNING。"""
        win32service, win32serviceutil = self._win32()
        try:
            win32serviceutil.StartService(name)
            win32serviceutil.WaitForServiceStatus(name, win32service.SERVICE_RUNNING,
                                                  int(self.start_timeout))
        except win32service.error as exc:
            if self._error_code(exc) == 1056:  # 已在运行
                return
            raise ServiceError('启动服务 %s 失败：%s' % (name, exc)) from exc

    def stop(self, name: str) -> None:
        """停止服务并等待 STOPPED；已停止则直接返回。"""
        win32service, win32serviceutil = self._win32()
        state = self.query_state(name)
        if state in ('missing', 'stopped'):
            return
        try:
            win32serviceutil.StopService(name)
            win32serviceutil.WaitForServiceStatus(name, win32service.SERVICE_STOPPED,
                                                  int(self.stop_timeout))
        except win32service.error as exc:
            if self._error_code(exc) == 1062:  # 服务未启动
                return
            raise ServiceError('停止服务 %s 失败：%s' % (name, exc)) from exc

    def delete(self, name: str) -> None:
        """删除服务（先停再删），并清理 pywin32 写入的 PythonClass 注册表项。"""
        win32service, win32serviceutil = self._win32()
        if not self.exists(name):
            return
        self.stop(name)
        try:
            win32serviceutil.RemoveService(name)
        except win32service.error as exc:
            raise ServiceError('删除服务 %s 失败：%s' % (name, exc)) from exc
        self._remove_pythonclass(name)

    @staticmethod
    def _remove_pythonclass(name: str) -> None:
        """删除 ``HKLM\\SOFTWARE\\Python\\PythonService\\<name>``（如存在）。"""
        import winreg

        path = r'SOFTWARE\Python\PythonService\%s' % name
        try:
            winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, path)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ServiceError('清理 %s 注册表项失败：%s' % (path, exc)) from exc


def register_services(layout: Layout, backend: Optional[Any] = None) -> List[ServiceAction]:
    """注册（或更新）引擎与看门狗服务，并设置失败恢复动作。

    :raises ServiceError: 任何一步失败（不静默继续）
    """
    impl = backend or Pywin32Backend()
    actions: List[ServiceAction] = []
    for spec in specs(layout):
        if impl.exists(spec.name):
            impl.update(spec, layout)
            actions.append(ServiceAction(spec.name, 'update', True,
                                         detail='服务已存在，已更新配置', executed=True))
        else:
            impl.install(spec, layout)
            actions.append(ServiceAction(spec.name, 'install', True,
                                         detail='服务已注册（AUTO_START/LocalSystem）',
                                         executed=True))
        impl.set_recovery(spec.name)
        actions.append(ServiceAction(spec.name, 'recovery', True,
                                     detail='失败恢复动作 %s 毫秒，reset=%d 秒' % (
                                         '/'.join(str(d) for d in RECOVERY_DELAYS_MS),
                                         RECOVERY_RESET_SECONDS), executed=True))
    return actions


def start_services(layout: Layout, backend: Optional[Any] = None) -> List[ServiceAction]:
    """按「先引擎后看门狗」启动服务。"""
    impl = backend or Pywin32Backend()
    actions: List[ServiceAction] = []
    engine, watchdog = specs(layout)
    for spec in (engine, watchdog):
        impl.start(spec.name)
        state = impl.query_state(spec.name)
        ok = state == 'running'
        actions.append(ServiceAction(spec.name, 'start', ok,
                                     detail='启动后状态 %s' % state, executed=True))
        if not ok:
            raise ServiceError('服务 %s 启动后状态为 %s' % (spec.name, state))
    return actions


def remove_services(layout: Layout, backend: Optional[Any] = None) -> List[ServiceAction]:
    """按「先看门狗后引擎」删除服务（顺序避免看门狗把引擎拉起来）。"""
    impl = backend or Pywin32Backend()
    actions: List[ServiceAction] = []
    engine, watchdog = specs(layout)
    for spec in (watchdog, engine):
        if not impl.exists(spec.name):
            actions.append(ServiceAction(spec.name, 'delete', True,
                                         detail='服务不存在，无需删除', executed=False))
            continue
        impl.delete(spec.name)
        state = impl.query_state(spec.name)
        ok = state == 'missing'
        actions.append(ServiceAction(spec.name, 'delete', ok,
                                     detail='删除后状态 %s' % state, executed=True))
        if not ok:
            raise ServiceError('服务 %s 删除后仍存在（状态 %s）' % (spec.name, state))
    return actions
