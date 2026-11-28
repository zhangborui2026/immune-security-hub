# -*- coding: utf-8 -*-
"""AegisWatchdog 服务入口：周期执行「服务被停 → 拉起」与配置回滚。

与服务引擎**同宿主机制、独立服务**。默认有一个禁用标记
（``state/watchdog.disabled``）：安装/卸载过程中由安装器创建，避免看门狗在
卸载流程里把正在被删除的引擎又拉起来。

约束一致性：这是**服务**不是计划任务——没有用「最高权限计划任务」绕过权限
（硬性约束 3）；安装时注册一次，之后开机自启由 SCM 负责，不弹 UAC。
"""
from __future__ import annotations

import sys
import threading
from pathlib import Path
from typing import Any, List, Optional, Tuple

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from service.host import bootstrap_pywin32, host_summary, is_windows  # noqa: E402

_REGISTERED_DLL_DIRS: Tuple[str, ...] = tuple(bootstrap_pywin32())

import servicemanager  # noqa: E402
import win32service  # noqa: E402
import win32serviceutil  # noqa: E402

from service import WATCHDOG_DISPLAY_NAME, WATCHDOG_SERVICE_NAME  # noqa: E402
from service.config import ConfigError, check_and_rollback, load_config_file  # noqa: E402
from service.logging_util import build_logger  # noqa: E402
from service.paths import resolve_layout  # noqa: E402
from service.selfheal import ServiceHealer  # noqa: E402
from service.version import version_string  # noqa: E402
from service.watchdog import WatchdogLoop  # noqa: E402

#: 服务描述。
SERVICE_DESCRIPTION = ('Aegis-Immune 看门狗：引擎服务被停即拉起，'
                       '引擎配置漂移按基线回滚。')

USAGE = """用法：
  AegisWatchdog.exe <本脚本>            由服务控制管理器启动（无参数）
  AegisWatchdog.exe <本脚本> --console  前台运行看门狗（排障）
  AegisWatchdog.exe <本脚本> --version  打印版本
"""


class AegisWatchdogService(win32serviceutil.ServiceFramework):
    """``AegisWatchdog`` 服务。"""

    _svc_name_ = WATCHDOG_SERVICE_NAME
    _svc_display_name_ = WATCHDOG_DISPLAY_NAME
    _svc_description_ = SERVICE_DESCRIPTION

    def __init__(self, args: List[str]) -> None:
        super().__init__(args)
        self._stop_event = threading.Event()
        self._logger: Any = None

    def GetAcceptedControls(self) -> int:
        """接受 STOP 与 SHUTDOWN。"""
        return win32service.SERVICE_ACCEPT_STOP | win32service.SERVICE_ACCEPT_SHUTDOWN

    def SvcStop(self) -> None:
        """停止请求：置位停止信号，等本轮 tick 结束。"""
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=15000)
        self._stop_event.set()

    def SvcShutdown(self) -> None:
        """关机：同停止路径。"""
        self._stop_event.set()

    def SvcDoRun(self) -> None:
        """看门狗主体。异常不吞，交给 SCM 记为失败（触发重启动作）。"""
        layout = resolve_layout()
        try:
            config = load_config_file(layout.config_path)
        except ConfigError as exc:
            logger = build_logger('aegis.watchdog', layout.watchdog_log, 'INFO')
            logger.error('看门狗：配置不可用（%s），尝试按基线回滚', exc)
            drift = check_and_rollback(layout, logger)
            if not drift.restored:
                logger.error('看门狗无法启动：%s', drift.error)
                raise
            config = load_config_file(layout.config_path)
        logger = build_logger('aegis.watchdog', layout.watchdog_log, config.log_level)
        self._logger = logger
        logger.info('看门狗启动：host=%s dll_dirs=%s interval=%.1fs',
                    host_summary(), _REGISTERED_DLL_DIRS, config.watchdog_interval_seconds)
        loop = WatchdogLoop(layout, config, logger=logger,
                            healer=ServiceHealer(logger=logger))
        ticks = loop.run(stop_event=self._stop_event)
        logger.info('看门狗停止：ticks=%d', ticks)


def run_console() -> int:
    """前台运行看门狗循环。"""
    layout = resolve_layout()
    config = load_config_file(layout.config_path)
    logger = build_logger('aegis.watchdog', layout.watchdog_log, config.log_level, console=True)
    loop = WatchdogLoop(layout, config, logger=logger, healer=ServiceHealer(logger=logger))
    stop_event = threading.Event()
    try:
        loop.run(stop_event=stop_event)
    except KeyboardInterrupt:
        stop_event.set()
        logger.warning('收到 Ctrl+C，正在停止看门狗')
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """入口：SCM 分发 / 前台 / 版本。"""
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ('--console', '--foreground'):
        return run_console()
    if args and args[0] in ('--version', '-V'):
        print(version_string(_ROOT))
        return 0
    if args and args[0] in ('--help', '-h'):
        print(USAGE)
        return 0
    if not is_windows():
        print('[AegisWatchdog] 仅支持 Windows：%s' % sys.platform, file=sys.stderr)
        return 2
    try:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(AegisWatchdogService)
        servicemanager.StartServiceCtrlDispatcher()
    except Exception as exc:  # 手动执行时 1063
        print('[AegisWatchdog] 无法作为服务启动：%r' % (exc,), file=sys.stderr)
        print(USAGE, file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
