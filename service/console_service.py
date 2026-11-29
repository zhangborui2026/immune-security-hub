# -*- coding: utf-8 -*-
"""AegisConsole 服务入口（S11）：把 ``web/console.py`` 作为 LocalSystem 常驻服务运行。

为什么不能直接把 ``web/console.py`` 设成服务
============================================

SCM 要求进程自己调用 ``StartServiceCtrlDispatcher`` 并实现停止回调；一个普通
``serve_forever()`` 脚本没有停止通道，``sc stop`` 只能等 SCM 超时强杀，卸载时
文件还被锁着。所以本文件是**服务适配层**：

* 服务生命周期（SCM 分发、STOP_PENDING、优雅 shutdown）由 pywin32 提供；
* HTTP 接口、鉴权、同源校验、返回结构**原样复用** ``web/console.py`` 的
  ``Handler`` / ``TOKEN`` / ``init_paths``，不复制、不改写接口路径与返回结构；
* 只监听 :data:`service.console_config.CONSOLE_HOST` 的 8808 端口，端口被占时
  **明确报错退出**，绝不静默换端口（Electron 写死 8808 约定）。

为什么不把令牌放进命令行
========================

命令行参数（``BINARY_PATH_NAME`` 之外的运行时 argv）会被进程枚举工具看到；
令牌改为从 ``%ProgramData%\\Aegis-Immune\\console.json`` 读进内存后直接赋给
``console.TOKEN``，**不进 URL、不进日志、不进 argv**。
"""
from __future__ import annotations

import importlib.util
import json
import sys
import threading
from pathlib import Path
from typing import Any, List, Optional, Tuple

# SCM 启动时当前目录是 System32，必须先把仓库根塞进 sys.path。
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from service.host import bootstrap_pywin32, host_summary, is_windows  # noqa: E402

# 必须在 import pywin32 扩展模块之前注册 DLL 目录。
_REGISTERED_DLL_DIRS: Tuple[str, ...] = tuple(bootstrap_pywin32())

import servicemanager  # noqa: E402
import win32service  # noqa: E402
import win32serviceutil  # noqa: E402

from service import CONSOLE_DISPLAY_NAME, CONSOLE_SERVICE_NAME  # noqa: E402
from service.console_config import (  # noqa: E402
    CONSOLE_API,
    CONSOLE_HOST,
    CONSOLE_PORT,
    ConsoleConfig,
    ConsoleConfigError,
    console_config_path,
    console_data_dir,
    console_read_config_path,
    default_ops_root,
    load_console_config,
    token_from_environment,
)
from service.logging_util import build_logger  # noqa: E402
from service.paths import Layout, resolve_layout  # noqa: E402
from service.version import version_string  # noqa: E402

#: 服务描述（SCM 里显示）。
SERVICE_DESCRIPTION = ('Aegis-Immune 控制台：在本机回环 127.0.0.1:8808 提供只读状态、'
                       '进程与告警接口；令牌从 ProgramData 读取，Session 0 常驻。')

USAGE = """用法：
  AegisEngine.exe --console-service            由服务控制管理器启动（无参数）
  AegisEngine.exe --console-service --console  前台运行控制台（排障）
  AegisEngine.exe --console-service --version  打印版本
"""

#: 启动失败时落盘的诊断文件（不含令牌）。
CONSOLE_ERROR_NAME = 'console-error.json'

#: 控制台脚本相对仓库根的路径。
CONSOLE_SCRIPT_REL = Path('web') / 'console.py'


class ConsoleStartError(RuntimeError):
    """控制台无法启动（脚本缺失/端口被占/令牌不可用）。"""


def web_dir(layout: Layout) -> Path:
    """控制台脚本目录（源码：``<repo>/web``；冻结：``<bundle>/web``）。"""
    return layout.repo_root / 'web'


def console_script(layout: Layout) -> Path:
    """控制台入口脚本路径。"""
    return web_dir(layout) / 'console.py'


def load_console_module(layout: Layout) -> Any:
    """按文件路径加载 ``web/console.py``（避免与包名冲突，也不改它的代码）。"""
    script = console_script(layout)
    if not script.is_file():
        raise ConsoleStartError('控制台脚本缺失：%s（安装包应包含 web/console.py）' % script)
    spec = importlib.util.spec_from_file_location('aegis_web_console', str(script))
    if spec is None or spec.loader is None:
        raise ConsoleStartError('无法加载控制台脚本：%s' % script)
    module = importlib.util.module_from_spec(spec)
    sys.modules['aegis_web_console'] = module
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # 加载失败要带路径报出来
        sys.modules.pop('aegis_web_console', None)
        raise ConsoleStartError('控制台脚本加载失败：%s（%r）' % (script, exc)) from exc
    return module


def configure_console_module(module: Any, layout: Layout, config: ConsoleConfig) -> Path:
    """把令牌/路径注入控制台模块（**不打印、不记录令牌**），返回控制台日志路径。"""
    module.TOKEN = config.token
    module.READ_TOKEN = config.read_token or None
    module.init_paths(config.ops_root, config.data_dir or str(console_data_dir(layout)))
    log_path = layout.logs_dir / 'console.log'
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ConsoleStartError('控制台日志目录不可创建：%s（%s）' % (log_path.parent, exc)) from exc
    # P0：console.log 原在 web/ 目录（安装后是 Program Files，不适合写运行日志）。
    # 这里只重定向文件句柄与 /api/logs 的允许清单，接口路径与返回结构不动。
    module._console_log = str(log_path)  # 适配层显式重定向
    try:
        module.LOG_ALLOW['console.log'] = str(log_path)
    except Exception:  # LOG_ALLOW 结构变化时不影响启动
        pass
    return log_path


def make_server_class(module: Any) -> Any:
    """构造**独占绑定**的 HTTP 服务器类。

    Windows 上 ``SO_REUSEADDR`` 允许两个进程绑定同一端口（与 Linux 语义不同），
    ``HTTPServer`` 默认打开它。控制台必须独占 8808，否则「端口被占」会变成
    「两个服务静默抢答」，所以显式关掉复用。
    """

    class ExclusiveThreadingHTTPServer(module.ThreadingHTTPServer):
        allow_reuse_address = False
        allow_reuse_port = False
        daemon_threads = True

    return ExclusiveThreadingHTTPServer


def _record_error(layout: Layout, payload: dict) -> None:
    """把启动失败写进状态目录（**不含令牌**），便于排障与验收。"""
    try:
        target = layout.state_dir / CONSOLE_ERROR_NAME
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = dict(payload)
        payload.setdefault('at', _now_text())
        target.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + '\n',
                          encoding='utf-8')
    except OSError:
        pass


def _clear_error(layout: Layout) -> None:
    """启动成功后清掉上一次的失败标记。"""
    try:
        (layout.state_dir / CONSOLE_ERROR_NAME).unlink()
    except FileNotFoundError:
        return
    except OSError:
        return


def _now_text() -> str:
    """本地时间文本（不引入额外依赖）。"""
    import time
    return time.strftime('%Y-%m-%dT%H:%M:%S')


def _load_read_token(layout: Layout) -> str:
    """只读令牌可选；缺失时服务只接受管理令牌（GET/POST 都要求管理令牌）。"""
    try:
        return load_console_config(console_read_config_path(layout)).token
    except (ConsoleConfigError, OSError):
        return ''


def resolve_console_config(layout: Layout, *, token_override: str = '',
                           allow_env: bool = True) -> ConsoleConfig:
    """读取运行配置。

    * 服务模式（``allow_env=False``）：**只认**安装器下发的 ``console.json``，
      避免系统环境里一枚陈旧令牌把服务带偏；
    * 前台模式：允许 ``--token`` 或 ``AEGIS_CONSOLE_TOKEN`` 兜底（本地演练）。
    """
    path = console_config_path(layout)
    read_token = _load_read_token(layout)
    if token_override:
        return ConsoleConfig(
            token=token_override,
            ops_root=default_ops_root(layout.repo_root),
            data_dir=str(console_data_dir(layout)),
            read_token=read_token,
            source='explicit',
        )
    try:
        loaded = load_console_config(path)
    except ConsoleConfigError:
        if not allow_env:
            raise
        env_token = token_from_environment()
        if not env_token:
            raise
        return ConsoleConfig(
            token=env_token,
            ops_root=default_ops_root(layout.repo_root),
            data_dir=str(console_data_dir(layout)),
            read_token=read_token,
            source='env',
        )
    return ConsoleConfig(
        token=loaded.token,
        ops_root=loaded.ops_root or default_ops_root(layout.repo_root),
        data_dir=loaded.data_dir or str(console_data_dir(layout)),
        read_token=read_token,
        host=loaded.host, port=loaded.port, api=loaded.api,
        created_at=loaded.created_at, updated_at=loaded.updated_at,
        source='file',
    )


def bind_server(module: Any, layout: Layout, config: ConsoleConfig,
                logger: Any = None) -> Any:
    """绑定 127.0.0.1:8808；被占用时抛 :class:`ConsoleStartError`（不换端口）。"""
    server_class = make_server_class(module)
    try:
        return server_class((CONSOLE_HOST, int(config.port)), module.Handler)
    except OSError as exc:
        detail = ('控制台端口 %s:%d 已被占用或不可绑定（%s）。AegisConsole 不会静默换端口：'
                  'Electron 端固定连接 127.0.0.1:%d。请释放该端口后重启服务 '
                  '（netstat -ano | findstr :%d）。'
                  % (CONSOLE_HOST, int(config.port), exc, CONSOLE_PORT, CONSOLE_PORT))
        _record_error(layout, {'error': 'port-unavailable', 'host': CONSOLE_HOST,
                               'port': int(config.port), 'detail': str(exc)})
        if logger is not None:
            logger.error('%s', detail)
        raise ConsoleStartError(detail) from exc


def start_server(module: Any, layout: Layout, config: ConsoleConfig, logger: Any,
                 stop_event: Optional[threading.Event] = None) -> int:
    """创建并阻塞运行 HTTP 服务器，直到 ``stop_event`` 被置位。"""
    server = bind_server(module, layout, config, logger=logger)
    _clear_error(layout)
    logger.info('控制台监听 http://%s:%d/（ops=%s data=%s api=%s）',
                CONSOLE_HOST, int(config.port), config.ops_root, config.data_dir, CONSOLE_API)
    # 控制台自己的 console.log 只记 host:port，绝不记令牌（console.py 已脱敏）。
    try:
        module.log('console service started at http://%s:%d/ ops=%s data=%s'
                   % (CONSOLE_HOST, int(config.port), config.ops_root, config.data_dir))
    except Exception:  # 日志失败不应阻止服务
        pass
    try:
        if stop_event is None:
            server.serve_forever(poll_interval=0.5)
        else:
            if stop_event.is_set():
                return 0
            server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        logger.info('收到 Ctrl+C，正在停止控制台')
    finally:
        try:
            server.server_close()
        except Exception:  # 关闭阶段的异常不覆盖主错误
            pass
        logger.info('控制台已停止')
    return 0


class AegisConsoleService(win32serviceutil.ServiceFramework):
    """``AegisConsole`` 服务（会话 0，LocalSystem）。"""

    _svc_name_ = CONSOLE_SERVICE_NAME
    _svc_display_name_ = CONSOLE_DISPLAY_NAME
    _svc_description_ = SERVICE_DESCRIPTION

    def __init__(self, args: List[str]) -> None:
        super().__init__(args)
        self._stop_event = threading.Event()
        self._server: Any = None
        self._logger: Any = None

    def GetAcceptedControls(self) -> int:
        """接受 STOP 与 SHUTDOWN。"""
        return win32service.SERVICE_ACCEPT_STOP | win32service.SERVICE_ACCEPT_SHUTDOWN

    def SvcStop(self) -> None:
        """SCM 停止请求：报告 STOP_PENDING 并让 ``serve_forever`` 退出。"""
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=15000)
        self._stop_event.set()
        self._shutdown_server()

    def SvcShutdown(self) -> None:
        """系统关机：与停止同路径。"""
        self._stop_event.set()
        self._shutdown_server()

    def _shutdown_server(self) -> None:
        """在独立线程里调用 ``server.shutdown()``（不能与 serve_forever 同线程）。"""
        server = self._server
        if server is None:
            return
        try:
            threading.Thread(target=server.shutdown, daemon=True).start()
        except Exception:  # 停止阶段尽力而为
            pass

    def SvcDoRun(self) -> None:
        """服务主体：读令牌 → 加载 console.py → 独占绑定 8808 → 阻塞运行。

        异常**不吞**：端口被占等问题会以非零退出码让 SCM 记录，恢复动作随后生效。
        """
        layout = resolve_layout()
        logger = build_logger('aegis.console', layout.logs_dir / 'console.log', 'INFO')
        self._logger = logger
        logger.info('服务启动：service=%s session0-host=%s dll_dirs=%s',
                    CONSOLE_SERVICE_NAME, host_summary(), _REGISTERED_DLL_DIRS)
        try:
            config = resolve_console_config(layout, allow_env=False)
        except ConsoleConfigError as exc:
            logger.error('令牌/配置不可用：%s（安装器应生成 %s）',
                         exc, console_config_path(layout))
            _record_error(layout, {'error': 'config-unavailable',
                                   'path': str(console_config_path(layout)),
                                   'detail': str(exc)})
            raise ConsoleStartError(str(exc)) from exc
        logger.info('控制台配置：%s', json.dumps(config.redacted(), ensure_ascii=False))
        try:
            module = load_console_module(layout)
            configure_console_module(module, layout, config)
            server = bind_server(module, layout, config, logger=logger)
        except ConsoleStartError as exc:
            logger.error('控制台启动失败：%s', exc)
            raise
        self._server = server
        _clear_error(layout)
        logger.info('控制台监听 http://%s:%d/（ops=%s data=%s api=%s）',
                    CONSOLE_HOST, int(config.port), config.ops_root, config.data_dir, CONSOLE_API)
        try:
            module.log('console service started at http://%s:%d/ ops=%s data=%s'
                       % (CONSOLE_HOST, int(config.port), config.ops_root, config.data_dir))
        except Exception:
            pass
        try:
            if self._stop_event.is_set():
                return
            server.serve_forever(poll_interval=0.5)
        finally:
            try:
                server.server_close()
            except Exception:
                pass
            logger.info('服务停止：service=%s', CONSOLE_SERVICE_NAME)


def run_foreground(*, token: str = '') -> int:
    """前台运行控制台（排障/演练，不注册服务），Ctrl+C 结束。"""
    layout = resolve_layout()
    logger = build_logger('aegis.console', layout.logs_dir / 'console.log', 'INFO',
                          console=True)
    try:
        config = resolve_console_config(layout, token_override=token)
    except ConsoleConfigError as exc:
        print('[AegisConsole] 配置不可用：%s' % exc, file=sys.stderr)
        print('[AegisConsole] 请先安装（生成 %s），或传 --token 用于本地演练。'
              % console_config_path(layout), file=sys.stderr)
        return 2
    logger.info('前台模式启动：repo=%s home=%s（令牌来源 %s）',
                layout.repo_root, layout.home, config.source)
    module = load_console_module(layout)
    configure_console_module(module, layout, config)
    print('Aegis-Immune 控制台（前台）：http://%s:%d/  ops=%s'
          % (CONSOLE_HOST, int(config.port), config.ops_root))
    return start_server(module, layout, config, logger)


def main(argv: Optional[List[str]] = None) -> int:
    """入口：SCM 分发 / 前台运行 / 版本。"""
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ('--version', '-V'):
        print('%s %s (AegisConsole)' % (CONSOLE_DISPLAY_NAME, version_string(_ROOT)))
        return 0
    if args and args[0] in ('--help', '-h'):
        print(USAGE)
        return 0
    if not is_windows():
        print('[AegisConsole] 仅支持 Windows：%s' % sys.platform, file=sys.stderr)
        return 2
    if args and args[0] in ('--console', '--foreground'):
        token = ''
        if '--token' in args:
            index = args.index('--token')
            if index + 1 < len(args):
                token = args[index + 1]
        return run_foreground(token=token)
    if args:
        print('[AegisConsole] 未知参数：%s\n%s' % (' '.join(args), USAGE), file=sys.stderr)
        return 2
    try:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(AegisConsoleService)
        servicemanager.StartServiceCtrlDispatcher()
    except Exception as exc:  # 手动执行时会得到 1063（未由 SCM 启动）
        print('[AegisConsole] 无法作为服务启动：%r' % (exc,), file=sys.stderr)
        print(USAGE, file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
