# -*- coding: utf-8 -*-
"""AegisEngine 冻结入口（S6 打包专用；**不是业务逻辑**）。

为什么需要这个文件
==================

S3 的服务宿主是「解释器副本 + ``._pth`` + 入口脚本路径」：SCM 里注册的是

    "...\\ProgramData\\Aegis-Immune\\engine\\AegisEngine.exe" "C:\\Ops-wt\\S3\\service\\winservice.py"

即 ``BINARY_PATH_NAME`` 里带着**仓库工作副本的路径**。那是开发期临时布局：worktree
一删/一换分支，服务就起不来，而且安装包里不可能出现工作副本路径。

S6 改成 PyInstaller ``--onedir`` 打包：``AegisEngine.exe`` 自己就是完整程序，
SCM 里只需要一个**稳定路径**、**零参数**：

    "C:\\Program Files\\Aegis-Immune\\resources\\engine\\AegisEngine.exe"

因此本文件是唯一的冻结入口，只做两件事：

1. **服务分流**（无参数 / ``--console`` / ``--version``）：原样转交
   :func:`service.winservice.main`，不复制、不修改任何业务判定；
2. **安装/卸载编排**（``--install-service`` / ``--uninstall-service``）：
   NSIS 安装器的钩子调用它。编排只调用既有业务 API
   （``service.config`` / ``service.paths`` / ``service.selfheal`` /
   ``installer.services``），不自己写规则、不自己判配置。

安全边界
========

* **Sysmon 卸载代码只实现、默认永不执行**（红线 1）。真正执行需要同时满足
  ``--remove-sysmon`` + ``--confirm-remove-sysmon=REMOVE-SYSMON`` + 非 ``--dry-run``；
  NSIS 卸载钩子**从不传这些参数**，只传 ``--dry-run`` 做一次计划核对。
* 卸载**不删** ``%ProgramData%\\Aegis-Immune``（配置/日志/告警是证据）；
  删数据必须显式 ``--purge-data``。
* 不创建注册表 ``Run`` 自启动项、不创建计划任务（开机自启全交给 SCM）。
* 卸载只删计划任务里 ``AegisV2*`` 前缀的任务（本产品命名空间）。

用法::

    AegisEngine.exe                       # SCM 拉起（服务）
    AegisEngine.exe --version             # 版本（打包后为产品版本）
    AegisEngine.exe --install-service     # 注册 + 启动（AUTO_START/LocalSystem）
    AegisEngine.exe --uninstall-service   # 停服务 → 删服务 → 计划任务 → 残留
    AegisEngine.exe --install-console     # 生成令牌 + 注册并启动 AegisConsole（S11）
    AegisEngine.exe --uninstall-console   # 停并删除 AegisConsole（S11）
    AegisEngine.exe --console-service     # AegisConsole 服务模式（SCM 拉起）
    AegisEngine.exe --uninstall-service --remove-sysmon --dry-run   # 只核对 Sysmon 计划

在源码树里直接 ``python installer/nsis/engine_entry.py --help`` 也能跑（便于演练），
此时安装类子命令会拒绝执行（开发期请用 ``python -m installer install``）。
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

#: 产品版本（打包时由 tools/build-package.py 写成同值；见 PRODUCT_VERSION_FILE）。
PRODUCT_NAME = 'Aegis-Immune'
PRODUCT_VERSION_FALLBACK = '2.0.0'
#: 卸载时只清理这个前缀的计划任务（本产品命名空间）。
TASK_NAME_PREFIX = 'AegisV2'
#: 引擎服务名（与 service/__init__.py 一致；此处重复一次是为了 import 失败时仍能报错）。
ENGINE_SERVICE_NAME_FALLBACK = 'AegisEngine'
#: 控制台服务名（S11；同上，重复一次便于在 import 失败时仍能提示）。
CONSOLE_SERVICE_NAME_FALLBACK = 'AegisConsole'


# --------------------------------------------------------------------------- 路径
def frozen() -> bool:
    """是否运行在 PyInstaller 冻结产物里。"""
    return bool(getattr(sys, 'frozen', False)) and hasattr(sys, '_MEIPASS')


def bundle_root() -> Path:
    """冻结产物的内嵌目录（``resources/engine/_internal``）；源码模式返回仓库根。"""
    if frozen():
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    dev = _dev_repo_root()
    return dev if dev is not None else Path(__file__).resolve().parent


def install_root() -> Path:
    """安装根（``...\\Aegis-Immune``）：冻结时是 exe 所在目录的上两级。"""
    if frozen():
        return Path(sys.executable).resolve().parent.parent.parent
    return _dev_repo_root() or Path(__file__).resolve().parent


def _dev_repo_root() -> Optional[Path]:
    """源码模式：向上找含 ``service/winservice.py`` 的目录。"""
    for parent in Path(__file__).resolve().parents:
        if (parent / 'service' / 'winservice.py').is_file():
            return parent
    return None


def prepare_environment() -> None:
    """冻结后把 ``AEGIS_REPO_ROOT`` 固定到内嵌目录，并让 ``service`` 可导入。

    ``service.paths.resolve_layout`` 的不变量是「仓库根必须含 ``service/``」。
    打包时用 ``--add-data`` 把 ``service/`` 源码目录放进 ``_internal``，所以冻结后
    ``_internal`` 就是合法的仓库根 —— **不依赖、也不会回落到任何工作副本路径**。
    这里直接赋值（不用 ``setdefault``），避免机器上遗留的 ``AEGIS_REPO_ROOT``
    把服务指到别处。
    """
    root = bundle_root()
    os.environ['AEGIS_REPO_ROOT'] = str(root)
    if not frozen():
        dev = _dev_repo_root()
        if dev is not None and str(dev) not in sys.path:
            sys.path.insert(0, str(dev))


def product_version() -> str:
    """产品版本：优先读打包时写入的版本文件，其次常量。"""
    for base in (bundle_root(), Path(sys.executable).resolve().parent):
        candidate = base / 'PRODUCT-VERSION.txt'
        try:
            text = candidate.read_text(encoding='utf-8').strip()
        except OSError:
            continue
        if text:
            return text
    return PRODUCT_VERSION_FALLBACK


# --------------------------------------------------------------------------- 工具
def _layout(home: Optional[str] = None) -> Any:
    """推导安装布局（冻结后 repo_root 固定为内嵌目录）。"""
    from service.paths import resolve_layout
    return resolve_layout(None if frozen() else _dev_repo_root(), home)


def _pywin32() -> Tuple[Any, Any, Any]:
    """延迟导入 pywin32（未安装时给出可读错误）。"""
    import servicemanager  # 仅确认可用
    import win32service
    import win32serviceutil
    return win32service, win32serviceutil, servicemanager


def _service_exists(name: str) -> bool:
    """服务是否已注册（不抛 1060）。"""
    win32service, _, _ = _pywin32()
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        try:
            handle = win32service.OpenService(scm, name, win32service.SERVICE_QUERY_STATUS)
        except win32service.error as exc:
            if int(getattr(exc, 'winerror', -1)) == 1060:
                return False
            raise
        win32service.CloseServiceHandle(handle)
        return True
    finally:
        win32service.CloseServiceHandle(scm)


def _binary_path_name(name: str) -> str:
    """读取服务的 ``BINARY_PATH_NAME``（验收证据用；不存在返回空串）。

    ``win32service.QueryServiceConfig`` 的返回元组是
    ``(type, startType, errorControl, binaryPathName, loadOrderGroup, tagId,
    dependencies, serviceStartName, displayName)``，二进制路径在索引 3。
    """
    import win32service
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        try:
            handle = win32service.OpenService(scm, name, win32service.SERVICE_QUERY_CONFIG)
        except win32service.error as exc:
            if int(getattr(exc, 'winerror', -1)) == 1060:
                return ''
            raise
        try:
            return str(win32service.QueryServiceConfig(handle)[3])
        finally:
            win32service.CloseServiceHandle(handle)
    finally:
        win32service.CloseServiceHandle(scm)


def _write_json_report(path: Path, payload: Dict[str, Any]) -> None:
    """把编排结果写到数据目录（便于验收留痕）。"""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + '\n',
                        encoding='utf-8')
    except OSError:
        pass


def emit_json(payload: Dict[str, Any]) -> None:
    """把结果以 **UTF-8 字节** 输出到 stdout。

    为什么不用 ``print``：冻结产物的 ``sys.stdout`` 编码跟随控制台代码页（中文
    Windows 是 GBK），而 NSIS 的 nsExec 日志与验收脚本都按 UTF-8 读；混着来就会出现
    「同一份 JSON 一会儿能读一会儿乱码」。这里固定写 UTF-8 字节。
    """
    text = json.dumps(payload, ensure_ascii=False, indent=2) + '\n'
    stream = getattr(sys.stdout, 'buffer', None)
    try:
        if stream is not None:
            stream.write(text.encode('utf-8', 'replace'))
            stream.flush()
        else:  # pragma: no cover - 仅在奇怪的重定向下发生
            sys.stdout.write(text)
    except (AttributeError, ValueError, OSError):
        sys.stdout.write(text)


def _logger(layout: Any, name: str) -> Any:
    """编排日志（默认写 ``home/logs/installer.log``）。"""
    from service.logging_util import build_logger
    return build_logger(name, layout.install_log, 'INFO', console=True)


# --------------------------------------------------------------------------- 自检
def health_checks(home: Optional[str] = None) -> Dict[str, Any]:
    """冻结产物运行时自检（安装钩子与验收共用）。

    覆盖打包最容易出问题的地方：内嵌 Python 运行时、``hashlib``（配置/收据摘要）、
    ``xml.etree``→``pyexpat``（Sysmon 事件是 XML）、``ctypes``（管理员判定）、
    pywin32（服务宿主/事件日志）、以及 ``resolve_layout`` 的 repo-root 不变量。
    """
    checks: List[Dict[str, Any]] = []

    def check(name: str, func: Any) -> None:
        try:
            detail = func()
        except Exception as exc:  # 自检要把异常收成结果
            checks.append({'name': name, 'ok': False, 'detail': '%s: %s'
                           % (type(exc).__name__, exc)})
        else:
            checks.append({'name': name, 'ok': True, 'detail': str(detail)})

    def python_runtime() -> str:
        return '%s at %s' % (sys.version.split()[0], sys.executable)

    def hashing() -> str:
        import hashlib
        return 'sha256=%s' % hashlib.sha256(b'aegis').hexdigest()[:16]

    def xml_parsing() -> str:
        import xml.etree.ElementTree as ET
        root = ET.fromstring('<Event><EventData><Data Name="Image">x</Data>'
                             '</EventData></Event>')
        return 'ElementTree ok（%s）' % root.tag

    def ctypes_probe() -> str:
        import ctypes
        return 'windll.shell32.IsUserAnAdmin=%d' % ctypes.windll.shell32.IsUserAnAdmin()

    def pywin32_probe() -> str:
        import servicemanager  # noqa: F401
        import win32evtlog  # noqa: F401
        import win32serviceutil  # noqa: F401
        return 'servicemanager/win32evtlog/win32serviceutil ok'

    def layout_probe() -> str:
        layout = _layout(home)
        return 'repo_root=%s home=%s engine_entry_exists=%s' % (
            layout.repo_root, layout.home, (layout.repo_root / 'service').is_dir())

    def console_assets() -> str:
        base = bundle_root()
        required = [base / 'web' / 'console.py', base / 'web' / 'Get-Status.ps1']
        missing = [str(item) for item in required if not item.is_file()]
        if missing:
            raise FileNotFoundError('缺少控制台资源：%s' % ', '.join(missing))
        return 'web/console.py + web/Get-Status.ps1 ok（%s）' % (base / 'web')

    def config_probe() -> str:
        from service.config import load_config_file
        layout = _layout(home)
        if not layout.config_path.is_file():
            return '未安装（配置不存在，安装时会生成）：%s' % layout.config_path
        config = load_config_file(layout.config_path)
        return '配置可读：%s poll=%.1fs alert_file=%s' % (
            layout.config_path, config.poll_seconds, config.alert_file)

    check('python-runtime', python_runtime)
    check('hashlib', hashing)
    check('xml-parser', xml_parsing)
    check('ctypes', ctypes_probe)
    check('pywin32', pywin32_probe)
    check('layout', layout_probe)
    check('console-assets', console_assets)
    check('config', config_probe)
    return {
        'action': 'selfcheck', 'ok': all(item['ok'] for item in checks),
        'product': PRODUCT_NAME, 'version': product_version(), 'frozen': frozen(),
        'exe': str(Path(sys.executable).resolve()), 'checks': checks,
    }


# --------------------------------------------------------------------------- 安装
def _ensure_config(layout: Any, logger: Any, sysmon_xml: Optional[str]) -> Dict[str, Any]:
    """确保配置与基线存在（保留已有合法配置，不覆盖用户调参）。"""
    from installer.install import build_install_config
    from service.config import ConfigError, config_digest, load_config_file, write_config_file

    config = build_install_config(layout, sysmon_xml=sysmon_xml, logger=logger)
    actions: List[str] = []
    if not layout.baseline_path.is_file():
        write_config_file(layout.baseline_path, config)
        actions.append('写入基线 %s' % layout.baseline_path)
    else:
        actions.append('保留已有基线 %s' % layout.baseline_path)
    if not layout.config_path.is_file():
        write_config_file(layout.config_path, config)
        actions.append('写入配置 %s' % layout.config_path)
    else:
        try:
            load_config_file(layout.config_path)
        except ConfigError:
            write_config_file(layout.config_path, config)
            actions.append('已有配置非法，已重建 %s' % layout.config_path)
        else:
            actions.append('保留已有配置 %s' % layout.config_path)
    return {
        'config_path': str(layout.config_path),
        'baseline_path': str(layout.baseline_path),
        'digest': config_digest(config),
        'sysmon_config_path': config.sysmon_config_path,
        'actions': actions,
    }


def _install_or_update_service(name: str, display_name: str, description: str,
                               class_string: str, exe: Path) -> str:
    """注册/更新服务：``BINARY_PATH_NAME`` 只有 exe 路径，**零参数**。

    为什么不用 ``installer.services.Pywin32Backend.install``：它按 ``ServiceSpec``
    拼 ``exeName + "入口脚本"``（S3 的开发期布局）。打包后 exe 自带运行时，入口
    脚本这一层不存在了，硬拼进去就会把内嵌路径写进 SCM。这里只做这一处差异，
    其余（恢复动作/启停/删除）仍复用业务后端。

    :return: ``'install'`` 或 ``'update'``
    """
    win32service, win32serviceutil, _ = _pywin32()
    # 注意：pywin32 的 InstallService/ChangeServiceConfig 内部会自己给 exeName 加引号
    # （`_GetCommandLine` 拼 exeArgs），所以这里必须传**未加引号**的路径，否则它会把
    # 带引号的字符串当文件去 stat，找不到就回落到 pythonservice.exe 并报
    # “Can't find '...\_internal\pythonservice.exe'”。
    if _service_exists(name):
        win32serviceutil.ChangeServiceConfig(
            class_string, name,
            startType=win32service.SERVICE_AUTO_START,
            exeName=str(exe),
            exeArgs=None,
            displayName=display_name,
            description=description,
        )
        return 'update'
    win32serviceutil.InstallService(
        class_string, name, display_name,
        startType=win32service.SERVICE_AUTO_START,
        exeName=str(exe),
        exeArgs=None,
        description=description,
    )
    return 'install'


def install_service(*, home: Optional[str] = None, dry_run: bool = False,
                    start: bool = True, sysmon_xml: Optional[str] = None) -> Dict[str, Any]:
    """安装编排：配置 → 注册服务 → 恢复动作 → 启动 → 复核。

    幂等：重复安装只更新 SCM 配置，不删除重建（避免打断正在采集的引擎）。
    """
    from installer.services import Pywin32Backend, specs
    from service.paths import ENGINE_EXE_NAME

    layout = _layout(home)
    exe = Path(sys.executable).resolve()
    watchdog_exe = exe.with_name('AegisWatchdog.exe')
    result: Dict[str, Any] = {
        'action': 'install-service', 'ok': False, 'dry_run': dry_run,
        'product': PRODUCT_NAME, 'version': product_version(),
        'frozen': frozen(), 'exe': str(exe), 'install_root': str(install_root()),
        'home': str(layout.home), 'repo_root': str(layout.repo_root), 'steps': [],
    }

    def step(name: str, ok: bool, detail: str) -> bool:
        result['steps'].append({'name': name, 'ok': ok, 'detail': detail})
        return ok

    if not frozen():
        step('frozen-check', False,
             '源码模式不注册服务（开发期请用 python -m installer install）')
        return result
    if exe.name != ENGINE_EXE_NAME:
        step('exe-name', False, '宿主文件名必须是 %s，实际 %s' % (ENGINE_EXE_NAME, exe.name))
        return result
    if not watchdog_exe.is_file():
        step('watchdog-exe', False, '缺少看门狗宿主：%s（安装包不完整）' % watchdog_exe)
        return result

    engine_spec, watchdog_spec = specs(layout)

    if dry_run:
        step('plan', True, '干跑：不写文件、不动 SCM')
        step('plan-exe', True, str(exe))
        step('plan-service', True, '%s（%s / AUTO_START / LocalSystem，BINARY_PATH_NAME="%s"）'
             % (engine_spec.name, engine_spec.display_name, exe))
        step('plan-watchdog', True, '%s（%s / AUTO_START / LocalSystem，BINARY_PATH_NAME="%s"）'
             % (watchdog_spec.name, watchdog_spec.display_name, watchdog_exe))
        step('plan-config', True, '%s + %s' % (layout.config_path, layout.baseline_path))
        step('plan-sysmon', True, '安装不修改 Sysmon；仅只读记录其服务状态与配置摘要')
        result['ok'] = True
        return result

    logger = _logger(layout, 'aegis.installer')
    layout.ensure_dirs()
    logger.info('安装开始：exe=%s home=%s repo_root=%s', exe, layout.home, layout.repo_root)

    # 0) 运行时自检（内嵌 Python/XML/hashlib/pywin32 是否齐全）
    checks = health_checks(home)
    result['selfcheck'] = checks
    failed_checks = [item['name'] for item in checks['checks'] if not item['ok']]
    if not step('selfcheck', checks['ok'],
                '运行时自检 %d/%d 通过%s' % (
                    len(checks['checks']) - len(failed_checks), len(checks['checks']),
                    '' if not failed_checks else '；失败：%s' % ', '.join(failed_checks))):
        return result

    # 1) Sysmon 只读体检（绝不停/改：红线 1）
    from service.selfheal import ServiceHealer
    healer = ServiceHealer(logger=logger)
    sysmon_state = healer.query_state('Sysmon64')
    step('sysmon-readonly', True, 'Sysmon64=%s（只读检查，安装不修改 Sysmon）' % sysmon_state)
    result['sysmon_state'] = sysmon_state

    # 2) 配置 + 基线
    try:
        config_info = _ensure_config(layout, logger, sysmon_xml)
    except Exception as exc:  # 配置失败必须让安装失败
        step('config', False, '配置准备失败：%r' % (exc,))
        return result
    result['config'] = config_info
    step('config', True, '；'.join(config_info['actions']))

    backend = Pywin32Backend()

    # 3) 安装期间停用「独立看门狗」（本机可能残留 S3 的 AegisWatchdog 服务）。
    #    先写标记再改 SCM，装完再移除：否则看门狗可能在「改了 binPath 但还没启动」
    #    的窗口里把旧进程拉起来，造成「进程在跑但其实还是旧二进制」的假通过。
    try:
        layout.state_dir.mkdir(parents=True, exist_ok=True)
        layout.watchdog_disable_flag.write_text('installing\n', encoding='utf-8')
        step('watchdog-disable', True, '安装期间已写看门狗禁用标记')
    except OSError as exc:
        step('watchdog-disable', False, '写看门狗禁用标记失败：%s' % exc)
        return result

    # 4) 停掉旧进程（若服务存在），保证随后启动的一定是新二进制
    wd_existed = _service_exists(watchdog_spec.name)
    if wd_existed:
        try:
            backend.stop(watchdog_spec.name)
            step('watchdog-stop-old', True, '旧看门狗服务已停止（state=%s）'
                 % backend.query_state(watchdog_spec.name))
        except Exception as exc:
            step('watchdog-stop-old', False, '停止旧看门狗服务失败：%r' % (exc,))
            return result

    existed = _service_exists(engine_spec.name)
    if existed:
        try:
            backend.stop(engine_spec.name)
            step('service-stop-old', True, '旧服务已停止（state=%s）'
                 % backend.query_state(engine_spec.name))
        except Exception as exc:
            step('service-stop-old', False, '停止旧服务失败：%r' % (exc,))
            return result

    # 5) 注册/更新服务（零参数 BINARY_PATH_NAME）
    try:
        action = _install_or_update_service(engine_spec.name, engine_spec.display_name,
                                            engine_spec.description, engine_spec.class_string,
                                            exe)
        step('service-register', True, '%s 已%s（%s）' % (
            engine_spec.name, action, '存在旧服务' if existed else '新注册'))
        backend.set_recovery(engine_spec.name)
        step('service-recovery', True, '失败恢复动作 1/2/5 秒，reset=86400 秒')
    except Exception as exc:
        step('service-register', False, '注册服务失败：%r' % (exc,))
        return result

    # 6) 启动 + 复核
    if start:
        try:
            backend.start(engine_spec.name)
        except Exception as exc:
            step('service-start', False, '启动失败：%r' % (exc,))
            return result
        state = backend.query_state(engine_spec.name)
        step('service-start', state == 'running', '启动后状态 %s' % state)
        if state != 'running':
            return result
    result['binary_path_name'] = _binary_path_name(engine_spec.name)
    step('verify', bool(result['binary_path_name']) and
         'Ops-wt' not in result['binary_path_name'],
         'BINARY_PATH_NAME=%s' % result['binary_path_name'])

    # 7) 安装成功后解除看门狗禁用标记
    try:
        if layout.watchdog_disable_flag.exists():
            layout.watchdog_disable_flag.unlink()
        step('watchdog-enable', True, '已移除看门狗禁用标记（自愈恢复）')
    except OSError as exc:
        step('watchdog-enable', False, '移除看门狗禁用标记失败：%s' % exc)

    # 8) 注册/启动独立看门狗服务（v2.0.5：与引擎分映像名，避免被 taskkill /IM AegisEngine 连带杀掉）
    watchdog_registered = False

    def rollback_new_watchdog() -> None:
        """只回滚本次新建的看门狗；升级前已存在的服务不由安装器擅自删除。"""
        nonlocal watchdog_registered
        if wd_existed:
            return
        if not watchdog_registered and not _service_exists(watchdog_spec.name):
            return
        try:
            backend.delete(watchdog_spec.name)
            step('watchdog-rollback', True, '已回滚本次新建的看门狗服务')
        except Exception as exc:
            step('watchdog-rollback', False, '回滚看门狗服务失败：%r' % (exc,))
        watchdog_registered = False

    if not watchdog_exe.is_file():
        step('watchdog-exe', False, '缺少看门狗宿主：%s（安装包不完整）' % watchdog_exe)
        result['ok'] = not [s for s in result['steps'] if not s['ok']]
        _write_json_report(layout.logs_dir / 'engine-setup-install.json', result)
        return result
    try:
        action = _install_or_update_service(
            watchdog_spec.name, watchdog_spec.display_name, watchdog_spec.description,
            watchdog_spec.class_string, watchdog_exe)
        watchdog_registered = True
        step('watchdog-register', True, '%s 已%s' % (
            watchdog_spec.name, action))
        backend.set_recovery(watchdog_spec.name)
        step('watchdog-recovery', True, '失败恢复动作 1/2/5 秒，reset=86400 秒')
    except Exception as exc:
        step('watchdog-register', False, '注册看门狗服务失败：%r' % (exc,))
        rollback_new_watchdog()
        result['ok'] = not [s for s in result['steps'] if not s['ok']]
        _write_json_report(layout.logs_dir / 'engine-setup-install.json', result)
        return result

    if start:
        try:
            backend.start(watchdog_spec.name)
        except Exception as exc:
            step('watchdog-start', False, '看门狗启动失败：%r' % (exc,))
            rollback_new_watchdog()
            result['ok'] = not [s for s in result['steps'] if not s['ok']]
            _write_json_report(layout.logs_dir / 'engine-setup-install.json', result)
            return result
        state = backend.query_state(watchdog_spec.name)
        step('watchdog-start', state == 'running', '启动后状态 %s' % state)
        if state != 'running':
            rollback_new_watchdog()
            result['ok'] = not [s for s in result['steps'] if not s['ok']]
            _write_json_report(layout.logs_dir / 'engine-setup-install.json', result)
            return result

    result['watchdog_binary_path_name'] = _binary_path_name(watchdog_spec.name)
    watchdog_verified = (bool(result['watchdog_binary_path_name']) and
                         'Ops-wt' not in result['watchdog_binary_path_name'])
    step('watchdog-verify', watchdog_verified,
         'BINARY_PATH_NAME=%s' % result['watchdog_binary_path_name'])
    if not watchdog_verified:
        rollback_new_watchdog()

    result['ok'] = not [s for s in result['steps'] if not s['ok']]
    _write_json_report(layout.logs_dir / 'engine-setup-install.json', result)
    logger.info('安装结束：ok=%s', result['ok'])
    return result


# --------------------------------------------------------------------------- 控制台（S11）
def install_console(*, home: Optional[str] = None, dry_run: bool = False,
                    start: bool = True) -> Dict[str, Any]:
    """AegisConsole 安装编排：令牌下发 → ACL → 注册服务 → 启动 → 复核。

    与 ``install_service`` 分成两个子命令，是为了让 NSIS 钩子里**显式**出现
    「注册控制台」这一步（而不是藏在默认行为里）；失败可以单独提示。
    """
    from service.paths import ENGINE_EXE_NAME

    layout = _layout(home)
    exe = Path(sys.executable).resolve()
    result: Dict[str, Any] = {
        'action': 'install-console', 'ok': False, 'dry_run': dry_run,
        'product': PRODUCT_NAME, 'version': product_version(),
        'frozen': frozen(), 'exe': str(exe), 'install_root': str(install_root()),
        'home': str(layout.home), 'repo_root': str(layout.repo_root), 'steps': [],
    }

    def step(name: str, ok: bool, detail: str) -> bool:
        result['steps'].append({'name': name, 'ok': ok, 'detail': detail})
        return ok

    if not frozen():
        step('frozen-check', False,
             '源码模式不注册控制台服务（开发期请用 python -m service.console_service '
             '--console 手动验证；正式安装用打包后的安装包）')
        return result
    if exe.name != ENGINE_EXE_NAME:
        step('exe-name', False, '宿主文件名必须是 %s，实际 %s' % (ENGINE_EXE_NAME, exe.name))
        return result

    if dry_run:
        step('plan', True, '干跑：不写令牌文件、不动 SCM')
        step('plan-token', True,
             '将写入 %s（Users 只读 + SYSTEM/Administrators 完全控制）'
             % (layout.home / 'console.json'))
        step('plan-service', True,
             '%s（AUTO_START / LocalSystem，BINARY_PATH_NAME="%s" --console-service）'
             % (CONSOLE_SERVICE_NAME_FALLBACK, exe))
        step('plan-port', True,
             '只监听 127.0.0.1:8808；端口被占用时明确失败退出，不静默换端口')
        result['ok'] = True
        return result

    from installer.console import install_console as _install_console

    layout.ensure_dirs()
    logger = _logger(layout, 'aegis.installer')
    logger.info('控制台安装开始：exe=%s home=%s', exe, layout.home)
    outcome = _install_console(layout, exe=exe, version=product_version(),
                               install_root=install_root(), start=start, logger=logger)
    result['console'] = outcome.to_dict()
    for item in result['console'].get('steps', []):
        step(str(item.get('name')), bool(item.get('ok')), str(item.get('detail', '')))
    result['ok'] = bool(result['console'].get('ok'))
    _write_json_report(layout.logs_dir / 'console-setup-install.json', result)
    logger.info('控制台安装结束：ok=%s', result['ok'])
    return result


def uninstall_console(*, home: Optional[str] = None, dry_run: bool = False) -> Dict[str, Any]:
    """卸载编排：停止并删除 ``AegisConsole``（令牌文件按数据/证据保留）。"""
    layout = _layout(home)
    result: Dict[str, Any] = {
        'action': 'uninstall-console', 'ok': False, 'dry_run': dry_run,
        'product': PRODUCT_NAME, 'version': product_version(),
        'home': str(layout.home), 'steps': [],
    }

    def step(name: str, ok: bool, detail: str) -> bool:
        result['steps'].append({'name': name, 'ok': ok, 'detail': detail})
        return ok

    if dry_run:
        step('plan', True, '干跑：sc stop/delete %s' % CONSOLE_SERVICE_NAME_FALLBACK)
        step('plan-token', True, '令牌文件 %s 保留（数据/证据，不随卸载删除）'
             % (layout.home / 'console.json'))
        result['ok'] = True
        return result

    from installer.console import remove_console

    logger = _logger(layout, 'aegis.uninstaller')
    outcome = remove_console(layout, logger=logger)
    result['console'] = outcome.to_dict()
    for item in result['console'].get('steps', []):
        step(str(item.get('name')), bool(item.get('ok')), str(item.get('detail', '')))
    result['ok'] = bool(result['console'].get('ok'))
    _write_json_report(layout.logs_dir / 'console-setup-uninstall.json', result)
    return result


# --------------------------------------------------------------------------- 卸载
def _decode_console(raw: bytes) -> str:
    """解码控制台程序输出（中文 Windows 为 OEM 代码页）。"""
    for encoding in ('oem', 'mbcs', 'utf-8'):
        try:
            return raw.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode('utf-8', 'replace')


def list_v2_tasks() -> List[str]:
    """列出 ``AegisV2*`` 计划任务（只读，供卸载前核对）。

    ``schtasks /query /fo csv /nh`` 的任务名是**任务计划程序路径**，形如
    ``"\\AegisV2S6Probe","..."``（首列带一个前导反斜杠）。因此这里既要去掉
    引号，也要去掉前导 ``\\`` 才能做前缀判断；返回的名字保留原样，删除时直接回传。
    """
    try:
        proc = subprocess.run(['schtasks', '/query', '/fo', 'csv', '/nh'],  # noqa: S607 - 系统自带工具，按 PATH 短名调用
                              capture_output=True, check=False, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return []
    text = _decode_console(proc.stdout or b'')
    names: List[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line.startswith('"'):
            continue
        name = line[1:].split('","', 1)[0].strip()
        if name.lstrip('\\').startswith(TASK_NAME_PREFIX) and name not in names:
            names.append(name)
    return names


def delete_scheduled_task(name: str) -> bool:
    """删除一个计划任务（``schtasks /delete /f``）。"""
    proc = subprocess.run(['schtasks', '/delete', '/tn', name, '/f'],  # noqa: S607 - 系统自带工具，按 PATH 短名调用
                          capture_output=True, check=False, timeout=60)
    return proc.returncode == 0


def sysmon_uninstall_plan() -> Dict[str, Any]:
    """构造「卸载 Sysmon」的**计划**（不执行任何命令）。

    红线 1：Sysmon 是本机唯一检测数据源。这里的命令**只用于展示与 dry-run**，
    真正执行需要 ``--confirm-remove-sysmon=REMOVE-SYSMON``，且 NSIS 钩子从不传。
    """
    from service.selfheal import SYSMON_UNINSTALL_TOKEN, ServiceHealer
    candidates = [Path(r'C:\Windows\Sysmon64.exe'), Path(r'C:\Windows\Sysmon.exe')]
    if install_root().drive:
        candidates.append(install_root().parent / 'Sysmon64.exe')
    exe = next((p for p in candidates if p.is_file()), None)
    state = ServiceHealer().query_state('Sysmon64')
    return {
        'service_state': state,
        'exe': str(exe) if exe else '',
        'command': ([str(exe), '-u'] if exe else []),
        'confirm_token': SYSMON_UNINSTALL_TOKEN,
        'executed': False,
        'skipped_reason': '红线 1：Sysmon 是唯一检测源，卸载器默认不执行；'
                          '真跑需要 --confirm-remove-sysmon=%s' % SYSMON_UNINSTALL_TOKEN,
    }


def uninstall_service(*, home: Optional[str] = None, dry_run: bool = False,
                      remove_sysmon: bool = False, confirm_token: str = '',
                      purge_data: bool = False) -> Dict[str, Any]:
    """卸载编排：停服务 → 删服务 →（Sysmon，仅计划/默认不执行）→ 计划任务 → 残留。"""
    from installer.services import Pywin32Backend, specs

    layout = _layout(home)
    result: Dict[str, Any] = {
        'action': 'uninstall-service', 'ok': False, 'dry_run': dry_run,
        'product': PRODUCT_NAME, 'version': product_version(),
        'home': str(layout.home), 'steps': [],
    }

    def step(name: str, ok: bool, detail: str, executed: bool = True) -> bool:
        result['steps'].append({'name': name, 'ok': ok, 'detail': detail,
                                'executed': executed})
        return ok

    engine_spec, watchdog_spec = specs(layout)
    backend = Pywin32Backend()

    # 0) 前置安全闸：显式要求卸载 Sysmon 却缺确认令牌 → **整条卸载直接拒绝**。
    #    放在任何破坏性动作之前，避免「删了服务才发现 Sysmon 拒绝执行」的半卸载状态。
    if remove_sysmon and not dry_run:
        plan = sysmon_uninstall_plan()
        if confirm_token != plan['confirm_token']:
            step('sysmon-guard', False,
                 '拒绝执行：--remove-sysmon 需要 --confirm-remove-sysmon=%s（红线 1）'
                 % plan['confirm_token'], False)
            result['sysmon_plan'] = plan
            return result
    logger = None if dry_run else _logger(layout, 'aegis.uninstaller')

    # 0) 看门狗禁用标记：防止独立看门狗在卸载过程中把引擎拉回来
    if dry_run:
        step('watchdog-disable', True, '干跑：将写入 %s' % layout.watchdog_disable_flag, False)
    else:
        try:
            layout.state_dir.mkdir(parents=True, exist_ok=True)
            layout.watchdog_disable_flag.write_text('uninstalling\n', encoding='utf-8')
            step('watchdog-disable', True, '已写看门狗禁用标记')
        except OSError as exc:
            step('watchdog-disable', False, '写禁用标记失败：%s' % exc)

    # 1) 控制台服务（S11）：先停并删它，释放 8808 与宿主文件锁；
    #    再删引擎。两步都幂等，NSIS 钩子也会显式再调一次 --uninstall-console。
    if dry_run:
        step('console-delete', True,
             '干跑：sc stop/delete %s' % CONSOLE_SERVICE_NAME_FALLBACK, False)
    else:
        from installer.console import remove_console
        console_result = remove_console(layout, backend=backend, logger=logger)
        result['console'] = console_result.to_dict()
        step('console-delete', console_result.ok,
             '；'.join(str(item.get('detail', '')) for item in console_result.steps))
        if logger is not None:
            logger.info('控制台服务卸载：ok=%s state=%s',
                        console_result.ok, console_result.service_state)

    # 2) 停服务 → 删服务（先删独立看门狗，再删引擎）
    for name in (watchdog_spec.name, engine_spec.name):
        if dry_run:
            step('service-stop:%s' % name, True, '干跑：sc stop %s' % name, False)
            step('service-delete:%s' % name, True, '干跑：sc delete %s' % name, False)
            continue
        if not _service_exists(name):
            step('service-delete:%s' % name, True, '服务不存在，跳过', executed=False)
            continue
        try:
            backend.delete(name)
        except Exception as exc:  # 卸载失败必须让调用方看到
            step('service-delete:%s' % name, False, '删除服务失败：%r' % (exc,))
            continue
        state = backend.query_state(name)
        step('service-delete:%s' % name, state == 'missing', '删除后状态 %s' % state)
        if logger is not None:
            logger.info('服务 %s 已删除（状态 %s）', name, state)

    # 3) Sysmon（代码 only；默认不执行）
    plan = sysmon_uninstall_plan()
    if not remove_sysmon:
        step('sysmon', True, '按红线 1 跳过 Sysmon 卸载（只保留代码路径）：service=%s'
             % plan['service_state'], False)
    elif dry_run:
        step('sysmon', True, '干跑：将执行 %s' % ' '.join(plan['command'] or ['<未找到 sysmon64.exe>']),
             False)
    elif confirm_token != plan['confirm_token']:
        step('sysmon', False, '拒绝执行：需要 --confirm-remove-sysmon=%s' % plan['confirm_token'],
             False)
    else:
        # 真正执行路径（默认不可达；红线 1）。sysmon64 -u 的语法是「-u [config]」，
        # 这里不传 config：让 Sysmon 走它自己的默认清理（不读我们的 XML）。
        proc = subprocess.run(plan['command'], capture_output=True, check=False, timeout=120)
        step('sysmon', proc.returncode == 0,
             'sysmon -u 返回码 %d' % proc.returncode)
    result['sysmon_plan'] = plan

    # 4) 计划任务（只清 AegisV2* 命名空间）
    tasks = list_v2_tasks()
    if dry_run:
        step('tasks', True, '干跑：将删除 %s' % (', '.join(tasks) if tasks else '（无 AegisV2* 任务）'),
             False)
    else:
        failures = [name for name in tasks if not delete_scheduled_task(name)]
        step('tasks', not failures,
             '已删除 %d 个 AegisV2* 任务%s' % (len(tasks) - len(failures),
                                            '' if not failures else '；失败：%s' % ', '.join(failures)))
    result['tasks_found'] = tasks

    # 5) 残留
    if dry_run:
        step('leftovers', True, '干跑：保留 %s（数据/证据）；--purge-data 才删除' % layout.home, False)
    elif purge_data:
        import shutil
        errors: List[str] = []
        for path in (layout.home,):
            try:
                shutil.rmtree(path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                errors.append('%s：%s' % (path, exc))
        step('leftovers', not errors,
             '已删除数据目录 %s' % layout.home if not errors else '；'.join(errors))
    else:
        step('leftovers', True, '保留数据/证据目录 %s（未传 --purge-data）' % layout.home, False)

    # 6) 复核：服务必须已消失
    if not dry_run:
        state = backend.query_state(engine_spec.name)
        step('verify', state == 'missing', 'sc query %s → %s' % (engine_spec.name, state))

    result['ok'] = not [s for s in result['steps'] if not s['ok']]
    if not dry_run:
        _write_json_report(layout.logs_dir / 'engine-setup-uninstall.json', result)
        if logger is not None:
            logger.info('卸载结束：ok=%s', result['ok'])
    return result


# --------------------------------------------------------------------------- CLI
def build_parser() -> argparse.ArgumentParser:
    """构造命令行解析器。"""
    parser = argparse.ArgumentParser(
        prog='AegisEngine', description='Aegis-Immune 引擎（v2 打包形态）')
    parser.add_argument('--console', '--foreground', action='store_true',
                        help='前台运行引擎（排障）')
    parser.add_argument('--version', '-V', action='store_true', help='打印版本')
    parser.add_argument('--selfcheck', action='store_true',
                        help='运行时自检（内嵌 Python/XML/hashlib/pywin32/布局）')
    parser.add_argument('--install-service', action='store_true',
                        help='注册并启动 Windows 服务（NSIS 安装钩子）')
    parser.add_argument('--uninstall-service', action='store_true',
                        help='停服务、删服务、清 AegisV2* 任务、清残留（NSIS 卸载钩子）')
    parser.add_argument('--install-console', action='store_true',
                        help='生成令牌并注册/启动 AegisConsole 服务（NSIS 安装钩子，S11）')
    parser.add_argument('--uninstall-console', action='store_true',
                        help='停止并删除 AegisConsole 服务（NSIS 卸载钩子，S11）')
    parser.add_argument('--console-service', action='store_true',
                        help='以 AegisConsole 服务模式运行（SCM 拉起，S11）')
    parser.add_argument('--remove-sysmon', action='store_true',
                        help='（红线）卸载 Sysmon；默认不执行，需配合确认令牌')
    parser.add_argument('--confirm-remove-sysmon', default='', metavar='TOKEN',
                        help='Sysmon 卸载确认令牌（REMOVE-SYSMON）')
    parser.add_argument('--dry-run', action='store_true', help='只报告计划，不写文件/不动 SCM')
    parser.add_argument('--purge-data', action='store_true',
                        help='卸载时连数据目录一起删（默认保留配置与日志）')
    parser.add_argument('--no-start', action='store_true', help='安装后不启动服务')
    parser.add_argument('--sysmon-xml', default=None, help='Sysmon 配置路径（只读，记录基线摘要）')
    parser.add_argument('--home', default=None, help='数据目录覆盖（演练/测试用）')
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """入口：安装/卸载编排 or 转交业务服务入口。"""
    prepare_environment()
    args = list(sys.argv[1:] if argv is None else argv)

    # 服务分流：无参数由 SCM 拉起；--console/--foreground 前台排障。
    if not args or args[0] in ('--console', '--foreground'):
        if Path(sys.executable).name.lower() == 'aegiswatchdog.exe':
            from service import watchdog_service
            return int(watchdog_service.main(args))
        from service import winservice
        return int(winservice.main(args))

    # S11：AegisConsole 与引擎共用本 exe；SCM 用 --console-service 选择控制台模式。
    if args[0] == '--console-service':
        from service import console_service
        return int(console_service.main(args[1:]))

    if args[0] in ('--version', '-V'):
        print('%s %s (v2 packaged engine)' % (PRODUCT_NAME, product_version()))
        return 0

    parser = build_parser()
    namespace, unknown = parser.parse_known_args(args)
    if unknown and not (namespace.install_service or namespace.uninstall_service
                        or namespace.install_console or namespace.uninstall_console
                        or namespace.selfcheck):
        # 未知参数交给业务入口（winservice 自己会忽略/报用法）。
        from service import winservice
        return int(winservice.main(args))

    if namespace.selfcheck:
        result = health_checks(namespace.home)
    elif namespace.install_service:
        result = install_service(home=namespace.home, dry_run=namespace.dry_run,
                                 start=not namespace.no_start,
                                 sysmon_xml=namespace.sysmon_xml)
    elif namespace.uninstall_service:
        result = uninstall_service(home=namespace.home, dry_run=namespace.dry_run,
                                   remove_sysmon=namespace.remove_sysmon,
                                   confirm_token=namespace.confirm_remove_sysmon,
                                   purge_data=namespace.purge_data)
    elif namespace.install_console:
        result = install_console(home=namespace.home, dry_run=namespace.dry_run,
                                 start=not namespace.no_start)
    elif namespace.uninstall_console:
        result = uninstall_console(home=namespace.home, dry_run=namespace.dry_run)
    else:
        parser.print_help()
        return 2

    emit_json(result)
    return 0 if result.get('ok') else 1

if __name__ == '__main__':
    raise SystemExit(main())
