# -*- coding: utf-8 -*-
"""一键构建 Aegis-Immune v2 Windows 安装包（S6 打包流水线）。

产物
====

    dist/Aegis-Immune-Setup-<version>.exe        ← 交付物（NSIS 安装器）
    dist/desktop/win-unpacked/                   ← 解包后的安装目录（验收用）

流水线三步
==========

1. **stage**：把 ``service/`` 源码（不含 ``service/tests``）复制到
   ``.s6-build/stage/repo_root/service``，并写入 ``PRODUCT-VERSION.txt``。
   为什么要把 ``service/`` 当**数据**打进去：``service.paths.resolve_layout``
   的不变量是「仓库根必须含 ``service/``」，PyInstaller 冻结后 ``__file__`` 落在
   ``_internal``，只有把 ``service/`` 放进去（``--add-data``）这条不变量才继续成立，
   从而彻底避免任何「工作副本路径」进入运行时。
2. **engine**：PyInstaller ``--onedir``（**不用 --onefile**：启动要解压到临时目录，
   慢且容易被 AV 误报）打包 ``installer/nsis/engine_entry.py`` 为
   ``AegisEngine.exe`` + ``_internal/``（自带 Python 运行时，用户机器无需装 Python）。
3. **desktop**：``electron-builder`` + NSIS，``extraResources`` 把 engine 目录复制到
   ``resources/engine``，安装器钩子在 ``installer/nsis/installer.nsh``。

用法::

    python tools/build-package.py                 # 全流程
    python tools/build-package.py --engine        # 只打 Python 引擎
    python tools/build-package.py --desktop       # 只打 Electron 安装器（需先 --engine）
    python tools/build-package.py --sizes         # 只报告体积构成
    python tools/build-package.py --check-release # 检查发布包内容（禁入项/工作副本残留）
    python tools/build-package.py --selftest      # 干跑卸载编排（含 Sysmon 计划，不执行）

环境：``C:\\Tools\\Miniconda3\\python.exe``（禁裸调 python）；node/npm 已在 PATH。
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

REPO = Path(__file__).resolve().parent.parent
DESKTOP = REPO / 'desktop'
BUILD = REPO / '.s6-build'
STAGE = BUILD / 'stage'
ENGINE_ENTRY = REPO / 'installer' / 'nsis' / 'engine_entry.py'
ENGINE_DIST = BUILD / 'engine-dist'
ENGINE_OUT = ENGINE_DIST / 'AegisEngine'
ELECTRON_OUT = REPO / 'dist' / 'desktop'
DIST = REPO / 'dist'

#: 发布包内**禁止**出现的路径片段（任务书 C3）。
FORBIDDEN = ('.github', '.gitee', 'tests', 'archive', 'docs',
             '.editorconfig', 'PSScriptAnalyzerSettings.psd1')
#: 运行时不得依赖工作副本（S6 要消除的真实问题）。
WORKTREE_MARKERS = ('Ops-wt',)
#: 引擎打包时排除的重型/无关模块（引擎不用它们）。
EXCLUDES = ('tkinter', 'matplotlib', 'numpy', 'pandas', 'scipy', 'PIL',
            'IPython', 'pytest', 'setuptools', 'pip', 'notebook', 'sqlite3')
#: pywin32 相关隐藏导入（服务宿主 + 事件日志）。
HIDDEN_IMPORTS = ('servicemanager', 'win32service', 'win32serviceutil', 'win32api',
                  'win32con', 'win32event', 'win32evtlog', 'win32evtlogutil',
                  'win32security', 'win32timezone', 'winreg', 'winerror',
                  'pywintypes', 'pythoncom', 'ntsecuritycon',
                  # S11：AegisConsole 按文件路径加载 web/console.py，其中的
                  # 核心诊断（CIV）是惰性 import，PyInstaller 静态分析看不到。
                  'core.civ', 'core.models', 'adapters.windows.civ',
                  # v2.0.1：控制台按需 import 的 AV/AI 模块（PyInstaller 静态分析看不到）
                  'service.ai_providers', 'service.ai_analyst',
                  'service.av_defender', 'service.response_policy',
                  # v2.0.5：AegisConsole 按需加载待确认处置队列与执行器
                  'service.paths', 'service.response_center', 'service.response_actions',
                  # v2.0.3：控制台按需 import 的离线威胁狩猎 / 资产加固审计模块
                  'core.threat_hunting', 'core.asset_posture', 'service.threat_demo',
                  'win32crypt',
                  # v2.0.5：AegisWatchdog.exe 复用同一运行时，需要独立看门狗入口
                  'service.watchdog_service', 'service.watchdog')
#: conda 解释器的扩展模块依赖 ``Library\\bin`` 里的 DLL（PyInstaller 的默认搜索路径
#: 不含该目录，会报 “Library not found”，运行时才炸）。这里显式带进 ``_internal``：
#: ``pyexpat``→``libexpat``（Sysmon 事件是 XML）、``_hashlib``→``libcrypto``、
#: ``_ctypes``→``ffi``、``_lzma``/``_bz2``/``_decimal`` 同理。
CONDA_DLL_PATTERNS = ('libexpat.dll', 'ffi.dll', 'ffi-*.dll', 'libcrypto-*.dll',
                      'libssl-*.dll', 'liblzma.dll', 'libbz2.dll', 'zlib.dll',
                      'libmpdec-*.dll')
#: 构建后必须出现在 ``_internal`` 里的 DLL（缺一个就说明引擎跑不完全）。
REQUIRED_BUNDLED_DLLS = ('libexpat.dll', 'ffi.dll', 'libcrypto-*.dll')


def log(message: str) -> None:
    """带前缀的控制台输出（便于在长日志里定位）。"""
    print('[S6] %s' % message, flush=True)


def configure_stdout() -> None:
    """把 stdout/stderr 固定成 UTF-8。

    中文 Windows 上 Python 默认按 GBK 编码 stdout，而验收脚本/终端按 UTF-8 读，
    会出现「同一份日志一会儿能读一会儿乱码」。这里统一成 UTF-8，日志可直接贴进
    验收报告。
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, 'reconfigure', None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding='utf-8', errors='replace')
        except (ValueError, OSError):  # pragma: no cover - 仅在奇怪的重定向下发生
            pass


def run(args: Sequence[str], *, cwd: Optional[Path] = None,
        env: Optional[Dict[str, str]] = None, timeout: float = 3600) -> int:
    """执行外部命令（参数数组、无 shell、实时透传输出）。"""
    printable = ' '.join(str(a) for a in args)
    log('$ %s' % (printable if len(printable) < 400 else printable[:400] + ' …'))
    environment = dict(os.environ)
    # 宿主环境可能全局带 ELECTRON_RUN_AS_NODE=1，会让 electron/electron-builder
    # 退化成 Node 进程（S5 已踩过）。构建期一律剥除。
    environment.pop('ELECTRON_RUN_AS_NODE', None)
    environment.pop('ELECTRON_NO_ATTACH_CONSOLE', None)
    if env:
        environment.update(env)
    proc = subprocess.run(list(args), cwd=str(cwd or REPO), env=environment,
                          check=False, timeout=timeout)
    if proc.returncode != 0:
        log('命令失败（rc=%d）：%s' % (proc.returncode, printable))
    return proc.returncode


def project_version() -> str:
    """从 desktop/package.json 读产品版本（安装器与引擎版本必须一致）。"""
    data = json.loads((DESKTOP / 'package.json').read_text(encoding='utf-8'))
    return str(data['version'])


# --------------------------------------------------------------------------- stage
def stage() -> None:
    """准备引擎打包用的数据目录（``service/`` + ``web/`` 源码 + 版本文件）。

    S11 起控制台服务（AegisConsole）由同一个 ``AegisEngine.exe`` 以
    ``--console-service`` 承载，因此 ``web/console.py`` 与其唯一依赖
    ``web/Get-Status.ps1`` 必须一起进 ``_internal/web``——否则装完服务起不来，
    用户看到的还是「控制台不可用」。
    """
    if STAGE.exists():
        shutil.rmtree(STAGE)
    repo_root = STAGE / 'repo_root'
    service_src = REPO / 'service'
    service_dst = repo_root / 'service'
    service_dst.mkdir(parents=True)
    copied = 0
    for item in sorted(service_src.glob('*.py')):
        shutil.copy2(item, service_dst / item.name)
        copied += 1
    # service/tests 不打进发布包（C3 禁入项），因此这里只复制顶层 *.py。
    web_src = REPO / 'web'
    web_dst = repo_root / 'web'
    web_dst.mkdir(parents=True)
    web_files = ('console.py', 'Get-Status.ps1')
    missing = [name for name in web_files if not (web_src / name).is_file()]
    if missing:
        raise SystemExit('stage：缺少控制台资源 %s' % ', '.join(missing))
    for name in web_files:
        shutil.copy2(web_src / name, web_dst / name)
    (repo_root / 'PRODUCT-VERSION.txt').write_text(project_version() + '\n', encoding='utf-8')
    log('stage：%s（%d 个 service/*.py + web/%s + PRODUCT-VERSION.txt）'
        % (repo_root, copied, '/'.join(web_files)))


# --------------------------------------------------------------------------- engine
def conda_dlls() -> List[Path]:
    """枚举 conda 运行时依赖的 DLL（``<prefix>/Library/bin``）。"""
    lib_bin = Path(sys.base_prefix) / 'Library' / 'bin'
    found: List[Path] = []
    for pattern in CONDA_DLL_PATTERNS:
        for item in sorted(lib_bin.glob(pattern)):
            if item.is_file() and item not in found:
                found.append(item)
    return found


def verify_engine_bundle() -> None:
    """构建后断言：关键 DLL、``service/`` 数据目录与控制台资源都在 ``_internal`` 里。"""
    internal = ENGINE_OUT / '_internal'
    missing: List[str] = []
    for pattern in REQUIRED_BUNDLED_DLLS:
        if not list(internal.glob(pattern)):
            missing.append(pattern)
    if not (internal / 'service' / 'winservice.py').is_file():
        missing.append('service/winservice.py（repo-root 不变量）')
    if not (internal / 'service' / 'console_service.py').is_file():
        missing.append('service/console_service.py（AegisConsole 服务入口）')
    if not (internal / 'web' / 'console.py').is_file():
        missing.append('web/console.py（AegisConsole 承载的接口实现）')
    if not (internal / 'web' / 'Get-Status.ps1').is_file():
        missing.append('web/Get-Status.ps1（/api/status 依赖）')
    if not (internal / 'PRODUCT-VERSION.txt').is_file():
        missing.append('PRODUCT-VERSION.txt')
    if not (ENGINE_OUT / 'AegisWatchdog.exe').is_file():
        missing.append('AegisWatchdog.exe（独立看门狗宿主）')
    if missing:
        raise SystemExit('引擎产物缺少必需文件：%s' % ', '.join(missing))
    log('engine：关键 DLL、repo-root 不变量与控制台资源已核对'
        '（libexpat/ffi/libcrypto + service/ + web/console.py + Get-Status.ps1）')


def sign_engine_if_configured() -> None:
    """Sign the inner engine exe before electron-builder packages it.

    Only runs when a signing identity is supplied through the environment;
    unsigned development builds keep working. Release builds must still pass
    ``--require-signing``.
    """
    if not (os.environ.get('AEGIS_SIGN_PFX') or os.environ.get('AEGIS_SIGN_THUMBPRINT')):
        return
    script = REPO / 'tools' / 'Sign-Artifact.ps1'
    if not script.is_file():
        raise SystemExit('缺少签名脚本：%s' % script)
    for name in ('AegisEngine.exe', 'AegisWatchdog.exe'):
        args = ['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass',
                '-File', str(script), '-Path', str(ENGINE_OUT / name)]
        if run(args, cwd=REPO, timeout=300) != 0:
            raise SystemExit('引擎签名失败：%s' % name)


def build_engine() -> None:
    """PyInstaller --onedir 打包引擎。"""
    stage()
    if ENGINE_DIST.exists():
        shutil.rmtree(ENGINE_DIST)
    ENGINE_DIST.mkdir(parents=True)
    icon = DESKTOP / 'renderer' / 'assets' / 'favicon.ico'
    args: List[str] = [
        sys.executable, '-m', 'PyInstaller',
        '--noconfirm', '--clean', '--onedir', '--console', '--noupx',
        '--name', 'AegisEngine',
        '--distpath', str(ENGINE_DIST),
        '--workpath', str(BUILD / 'pyinstaller-work'),
        '--specpath', str(BUILD / 'spec'),
        '--add-data', '%s;.' % (STAGE / 'repo_root'),
    ]
    if icon.is_file():
        args += ['--icon', str(icon)]
    for module in EXCLUDES:
        args += ['--exclude-module', module]
    for module in HIDDEN_IMPORTS:
        args += ['--hidden-import', module]
    for dll in conda_dlls():
        args += ['--add-binary', '%s%s.' % (dll, os.pathsep)]
    args.append(str(ENGINE_ENTRY))
    if run(args) != 0:
        raise SystemExit('PyInstaller 失败')
    exe = ENGINE_OUT / 'AegisEngine.exe'
    if not exe.is_file():
        raise SystemExit('PyInstaller 未产出 %s' % exe)
    # 独立看门狗进程需要与引擎不同的映像名（避免 taskkill /IM AegisEngine.exe
    # 连看门狗一起杀）；同一份 onedir 运行时只多一个命名副本。
    shutil.copy2(exe, ENGINE_OUT / 'AegisWatchdog.exe')
    verify_engine_bundle()
    sign_engine_if_configured()
    log('engine：%s（%.1f MB）' % (ENGINE_OUT, dir_size(ENGINE_OUT) / 1e6))


# --------------------------------------------------------------------------- desktop
def build_desktop() -> None:
    """electron-builder + NSIS 打安装包。"""
    if not (ENGINE_OUT / 'AegisEngine.exe').is_file():
        raise SystemExit('缺少引擎产物，先跑 --engine')
    node_modules = DESKTOP / 'node_modules'
    if not (node_modules / 'electron-builder').is_dir():
        raise SystemExit('缺少 desktop/node_modules，先执行：cd desktop && npm install')
    if not (node_modules / 'electron' / 'dist' / 'electron.exe').is_file():
        raise SystemExit('electron 二进制未下载：ELECTRON_MIRROR=... node node_modules/electron/install.js')
    cli = node_modules / 'electron-builder' / 'cli.js'
    if not cli.is_file():
        cli = node_modules / '.bin' / 'electron-builder.cmd'
    env = {
        'ELECTRON_MIRROR': os.environ.get('ELECTRON_MIRROR',
                                          'https://npmmirror.com/mirrors/electron/'),
        'ELECTRON_BUILDER_BINARIES_MIRROR': os.environ.get(
            'ELECTRON_BUILDER_BINARIES_MIRROR',
            'https://npmmirror.com/mirrors/electron-builder-binaries/'),
        'CSC_IDENTITY_AUTO_DISCOVERY': 'false',
    }
    args = ['node', str(cli), '--win', 'nsis', '--publish', 'never',
            '--config', 'electron-builder.yml']
    if run(args, cwd=DESKTOP, env=env) != 0:
        raise SystemExit('electron-builder 失败')
    version = project_version()
    artifact = ELECTRON_OUT / ('Aegis-Immune-Setup-%s.exe' % version)
    if not artifact.is_file():
        raise SystemExit('未找到安装器：%s' % artifact)
    DIST.mkdir(parents=True, exist_ok=True)
    target = DIST / artifact.name
    shutil.copy2(artifact, target)
    log('installer：%s（%.1f MiB）' % (target, target.stat().st_size / 1048576))


def verify_release_signatures() -> int:
    """Release gate: installer + app exe + engine exe must be signed and timestamped."""
    script = REPO / 'tools' / 'Test-ReleaseSignatures.ps1'
    if not script.is_file():
        log('缺少签名校验脚本：%s' % script)
        return 1
    args = ['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass',
            '-File', str(script)]
    env = {
        'AEGIS_SIGN_TIMESTAMP_URL': os.environ.get(
            'AEGIS_SIGN_TIMESTAMP_URL', 'http://timestamp.digicert.com'),
    }
    return run(args, cwd=REPO, env=env, timeout=180)


# --------------------------------------------------------------------------- 报告
def dir_size(path: Path) -> int:
    """目录总字节数。"""
    total = 0
    for item in path.rglob('*'):
        if item.is_file():
            try:
                total += item.stat().st_size
            except OSError:
                pass
    return total


def _human(size: float) -> str:
    """字节数转 MiB 文本。"""
    return '%.1f MiB' % (size / 1048576)


def sizes() -> Dict[str, object]:
    """体积构成（安装器 / 引擎 / Electron / locales）。"""
    unpacked = ELECTRON_OUT / 'win-unpacked'
    engine = unpacked / 'resources' / 'engine'
    locales = unpacked / 'locales'
    asar = unpacked / 'resources' / 'app.asar'
    version = project_version()
    installer = DIST / ('Aegis-Immune-Setup-%s.exe' % version)
    result: Dict[str, object] = {
        'version': version,
        'installer': {'path': str(installer),
                      'bytes': installer.stat().st_size if installer.is_file() else 0},
        'unpacked_bytes': dir_size(unpacked) if unpacked.is_dir() else 0,
        'engine_bytes': dir_size(engine) if engine.is_dir() else 0,
        'engine_internal_bytes': dir_size(engine / '_internal') if engine.is_dir() else 0,
        'engine_exe_bytes': (engine / 'AegisEngine.exe').stat().st_size
                            if (engine / 'AegisEngine.exe').is_file() else 0,
        'locales_bytes': dir_size(locales) if locales.is_dir() else 0,
        'app_asar_bytes': asar.stat().st_size if asar.is_file() else 0,
    }
    if unpacked.is_dir():
        result['electron_shared_bytes'] = dir_size(unpacked) - result['engine_bytes'] \
            - result['locales_bytes']  # type: ignore[operator]
    return result


def print_sizes() -> None:
    """打印体积构成表。"""
    info = sizes()
    if not info['unpacked_bytes']:
        raise SystemExit('还没有解包产物（先跑 --desktop）')
    print()
    print('=== Aegis-Immune v%s 体积构成 ===' % info['version'])
    print('安装器          %12s  %s' % (_human(info['installer']['bytes']), info['installer']['path']))
    print('安装后目录      %12s  dist/desktop/win-unpacked' % _human(info['unpacked_bytes']))
    print('  engine/       %12s  （AegisEngine.exe %s + _internal/ %s）' % (
        _human(info['engine_bytes']), _human(info['engine_exe_bytes']),
        _human(info['engine_internal_bytes'])))
    print('  electron 本体 %12s  （*.dll + Aegis-Immune.exe + resources/app.asar %s）' % (
        _human(info['electron_shared_bytes']), _human(info['app_asar_bytes'])))
    print('  locales/      %12s' % _human(info['locales_bytes']))
    print()
    (BUILD / 'size-report.json').write_text(
        json.dumps(info, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def check_release() -> int:
    """检查发布包内容：禁入项 + 工作副本残留 + 关键文件清单。"""
    unpacked = ELECTRON_OUT / 'win-unpacked'
    if not unpacked.is_dir():
        raise SystemExit('没有 %s（先跑 --desktop）' % unpacked)
    problems: List[str] = []
    for item in sorted(unpacked.rglob('*')):
        relative = item.relative_to(unpacked).as_posix()
        parts = relative.split('/')
        for part in parts:
            if part in FORBIDDEN:
                problems.append('禁入项：%s' % relative)
                break
        if item.is_dir():
            continue
        try:
            raw = item.read_bytes()
        except OSError as exc:
            problems.append('不可读：%s（%s）' % (relative, exc))
            continue
        for marker in WORKTREE_MARKERS:
            if marker.encode() in raw:
                problems.append('工作副本路径残留（%s）：%s' % (marker, relative))
    print('发布包目录：%s' % unpacked)
    print('文件数：%d，总字节：%d' % (sum(1 for _ in unpacked.rglob('*')), dir_size(unpacked)))
    print('顶层：%s' % ', '.join(sorted(p.name for p in unpacked.iterdir())))
    print('resources：%s' % ', '.join(sorted(p.name for p in (unpacked / 'resources').iterdir())))
    if problems:
        print('!! 发现 %d 个问题：' % len(problems))
        for problem in problems[:40]:
            print('   - %s' % problem)
        return 1
    print('OK：无禁入项（%s），无工作副本路径残留' % ', '.join(FORBIDDEN))
    return 0


def selftest() -> int:
    """干跑卸载编排：验证「Sysmon 卸载代码存在但默认不执行」。"""
    home = BUILD / 'selftest-home'
    if home.exists():
        shutil.rmtree(home)
    home.mkdir(parents=True)
    exe = ENGINE_OUT / 'AegisEngine.exe'
    if not exe.is_file():
        raise SystemExit('缺少引擎产物，先跑 --engine')
    cases: List[Tuple[str, List[str], int]] = [
        # (标题, 额外参数, 期望退出码)
        ('默认卸载：Sysmon 只保留代码路径、不执行',
         ['--uninstall-service', '--dry-run'], 0),
        ('显式 --remove-sysmon --dry-run：只打印计划命令',
         ['--uninstall-service', '--remove-sysmon', '--dry-run'], 0),
        ('显式 --remove-sysmon 但缺确认令牌：必须拒绝执行',
         ['--uninstall-service', '--remove-sysmon'], 1),
    ]
    failed = 0
    for title, extra, expected in cases:
        log('selftest：%s' % title)
        proc = subprocess.run([str(exe), *extra, '--home', str(home)],
                              capture_output=True, text=True, encoding='utf-8',
                              errors='replace', check=False)
        print(proc.stdout.strip())
        if proc.returncode != expected:
            print('  !! rc=%d（期望 %d） stderr=%s'
                  % (proc.returncode, expected, (proc.stderr or '').strip()))
            failed += 1
    log('selftest：%d 个用例失败' % failed)
    return 1 if failed else 0


# --------------------------------------------------------------------------- main
def main(argv: Optional[Sequence[str]] = None) -> int:
    """命令行入口。"""
    configure_stdout()
    parser = argparse.ArgumentParser(description='Aegis-Immune v2 打包流水线')
    parser.add_argument('--stage', action='store_true', help='只准备 stage 目录')
    parser.add_argument('--engine', action='store_true', help='只打 Python 引擎（PyInstaller --onedir）')
    parser.add_argument('--desktop', action='store_true', help='只打 Electron + NSIS 安装包')
    parser.add_argument('--sizes', action='store_true', help='报告体积构成')
    parser.add_argument('--check-release', action='store_true', help='检查发布包内容')
    parser.add_argument('--require-signing', action='store_true',
                        help='发布门禁：校验安装器、桌面端与引擎的 Authenticode 签名/时间戳')
    parser.add_argument('--selftest', action='store_true', help='干跑卸载编排（含 Sysmon 计划）')
    args = parser.parse_args(argv)

    selected = [args.stage, args.engine, args.desktop, args.sizes,
                args.check_release, args.require_signing, args.selftest]
    if not any(selected):
        build_engine()
        build_desktop()
        if check_release() != 0:
            return 1
        print_sizes()
        return 0
    if args.stage:
        stage()
    if args.engine:
        build_engine()
    if args.desktop:
        build_desktop()
    if args.selftest:
        if selftest() != 0:
            return 1
    if args.check_release:
        if check_release() != 0:
            return 1
    if args.require_signing:
        if verify_release_signatures() != 0:
            return 1
    if args.sizes:
        print_sizes()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
