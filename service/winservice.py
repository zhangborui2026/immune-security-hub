# -*- coding: utf-8 -*-
"""AegisEngine 服务入口（SCM 宿主，LocalSystem，Session 0）。

**这个文件就是「引擎不是 Electron 子进程」的落地点**：SCM 直接以
``AegisEngine.exe "<仓库>\\service\\winservice.py"`` 启动它，父进程是
``services.exe``，不在任何用户会话里；Electron 只是通过带 Token 的接口读它
（约束 2），关闭 UI 或用户注销都不影响本进程（约束 1）。

宿主机制：安装器生成 ``AegisEngine.exe``（解释器副本 + ``python313._pth`` +
运行库 DLL），本文件调用 pywin32 的 ``servicemanager``：

    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(AegisEngineService)
    servicemanager.StartServiceCtrlDispatcher()   # 由 SCM 拉起时阻塞在这里

运行模式：

* 无参数（SCM 拉起）：走上面的分发器；
* ``--console``：前台运行引擎（排障用，不需要注册服务）；
* ``--version``：打印版本。

本文件**只用绝对导入**（``from service.x import y``），因此既能被 SCM 当脚本
执行，也能被单测当模块导入。
"""
from __future__ import annotations

import sys
import threading
from pathlib import Path
from typing import Any, List, Optional, Tuple

# SCM 启动时当前目录是 System32，必须先把仓库根塞进 sys.path。
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from service.host import bootstrap_pywin32, host_summary, is_windows  # noqa: E402

# 必须在 import pywin32 扩展模块之前注册 DLL 目录（安装器通常已复制 DLL 到引擎目录）。
_REGISTERED_DLL_DIRS: Tuple[str, ...] = tuple(bootstrap_pywin32())

import servicemanager  # noqa: E402
import win32service  # noqa: E402
import win32serviceutil  # noqa: E402

from service import ENGINE_SERVICE_NAME, SERVICE_DISPLAY_NAME  # noqa: E402
from service.config import ConfigError, EngineConfig, check_and_rollback, load_config_file  # noqa: E402
from service.engine import Engine  # noqa: E402
from service.logging_util import build_logger  # noqa: E402
from service.paths import Layout, resolve_layout  # noqa: E402
from service.response_center import ResponseCenter  # noqa: E402
from service.selfheal import ServiceHealer  # noqa: E402
from service.version import version_string  # noqa: E402

#: 服务描述（SCM 里显示）。
SERVICE_DESCRIPTION = ('Aegis-Immune 检测引擎：' + 'Sysmon 事件 → 19 条规则 → 告警 JSONL；'
                       'Session 0 常驻，不依赖用户登录或 UI。')

USAGE = """用法：
  AegisEngine.exe <本脚本>            由服务控制管理器启动（无参数）
  AegisEngine.exe <本脚本> --console  前台运行引擎（排障）
  AegisEngine.exe <本脚本> --version  打印版本
"""


def prepare_runtime(layout: Layout, console: bool = False) -> Tuple[EngineConfig, Any]:
    """加载配置并装配 logger；配置损坏时先按基线回滚再重试。

    :raises ConfigError: 配置与基线都不可用（服务应以非零退出码停止，让 SCM 记录）
    """
    try:
        config = load_config_file(layout.config_path)
    except ConfigError as exc:
        fallback_logger = build_logger('aegis.engine', layout.engine_log, 'INFO', console=console)
        fallback_logger.error('配置不可用（%s），尝试按基线回滚', exc)
        drift = check_and_rollback(layout, fallback_logger)
        if not drift.restored:
            fallback_logger.error('配置回滚未成功，服务无法启动：%s', drift.error)
            raise
        config = load_config_file(layout.config_path)
    logger = build_logger('aegis.engine', layout.engine_log, config.log_level, console=console)
    return config, logger


class AegisEngineService(win32serviceutil.ServiceFramework):
    """``AegisEngine`` 服务（会话 0，LocalSystem）。"""

    _svc_name_ = ENGINE_SERVICE_NAME
    _svc_display_name_ = SERVICE_DISPLAY_NAME
    _svc_description_ = SERVICE_DESCRIPTION

    def __init__(self, args: List[str]) -> None:
        super().__init__(args)
        self._stop_event = threading.Event()
        self._engine: Optional[Engine] = None
        self._logger: Any = None

    def GetAcceptedControls(self) -> int:
        """接受 STOP 与 SHUTDOWN（关机时不报「未响应」）。"""
        return win32service.SERVICE_ACCEPT_STOP | win32service.SERVICE_ACCEPT_SHUTDOWN

    def SvcStop(self) -> None:
        """SCM 停止请求：报告 STOP_PENDING 后置位停止信号（优雅退出）。"""
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=20000)
        self._stop_event.set()

    def SvcShutdown(self) -> None:
        """系统关机：与停止同路径，避免被 SCM 记为未响应。"""
        self._stop_event.set()

    def SvcDoRun(self) -> None:
        """服务主体：装配引擎并阻塞运行，直到收到停止信号。

        异常**不吞**：抛出后 pywin32 会以非零退出码报告 STOPPED，SCM 的失败
        恢复动作因此生效（崩溃后 5 秒重启）。
        """
        layout = resolve_layout()
        config, logger = prepare_runtime(layout)
        self._logger = logger
        logger.info('服务启动：service=%s session0-host=%s dll_dirs=%s',
                    ENGINE_SERVICE_NAME, host_summary(), _REGISTERED_DLL_DIRS)
        engine = Engine(layout, config, logger=logger, healer=ServiceHealer(logger=logger),
                        response_center=ResponseCenter(layout, logger=logger))
        self._engine = engine
        stats = engine.run(stop_event=self._stop_event)
        logger.info('服务停止：events=%d alerts=%s', stats.events,
                    stats.to_dict().get('last_event_at', ''))


def run_console() -> int:
    """前台运行引擎（不注册服务），Ctrl+C 结束。"""
    layout = resolve_layout()
    config, logger = prepare_runtime(layout, console=True)
    logger.info('前台模式启动：repo=%s home=%s alerts=%s',
                layout.repo_root, layout.home, layout.alert_path(config.alert_file))
    stop_event = threading.Event()
    engine = Engine(layout, config, logger=logger, healer=ServiceHealer(logger=logger),
                    response_center=ResponseCenter(layout, logger=logger))
    try:
        engine.run(stop_event=stop_event)
    except KeyboardInterrupt:
        stop_event.set()
        logger.warning('收到 Ctrl+C，正在停止')
        return 0
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """入口：按参数选择 SCM 分发 / 前台运行 / 打印版本。"""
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
        print('[AegisEngine] 仅支持 Windows：%s' % sys.platform, file=sys.stderr)
        return 2
    try:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(AegisEngineService)
        servicemanager.StartServiceCtrlDispatcher()
    except Exception as exc:  # 手动执行时会得到 1063（未由 SCM 启动）
        print('[AegisEngine] 无法作为服务启动：%r' % (exc,), file=sys.stderr)
        print(USAGE, file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
