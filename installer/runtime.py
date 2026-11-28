# -*- coding: utf-8 -*-
"""安装器：服务宿主构建、服务注册、8 项安装验收、卸载。

分工::

    installer.runtime     —— 生成 ``AegisEngine.exe`` 宿主目录（解释器副本 + DLL + ._pth）
    installer.services    —— pywin32 注册/删除服务、SCM 失败恢复动作、启停
    installer.install     —— 安装编排（幂等）
    installer.uninstall   —— 卸载编排（先看门狗后引擎；Sysmon 卸载受红线保护）
    installer.acceptance  —— ``Install-Aegis.ps1`` 的 8 项验收 → Python 实现
    installer.__main__    —— 命令行入口

为什么用「解释器副本」当宿主可执行文件（而不是 NSSM / PyInstaller）：

* **验收要求进程名是 ``AegisEngine``**（``Stop-Process -Name AegisEngine -Force``
  才能命中），所以宿主 exe 必须叫这个名字；
* NSSM 是第三方 exe，会进杀软视野，且多一个供应链依赖（任务书也要求首选 pywin32）；
* PyInstaller 会引入打包链与新依赖。S3 阶段用「解释器副本 + ``._pth``」即可，
  真实打包留给 S6（electron-builder / NSIS），届时只需替换宿主目录。

宿主目录由安装**现场生成**，不进仓库（构建产物不入库，避免二进制污染）。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from service.paths import Layout

#: 无版本号的运行库 DLL（``python3.dll`` 供扩展模块链接，其余为 CRT 运行时）。
CRT_DLLS: Tuple[str, ...] = (
    'python3.dll',
    'zlib.dll',
    'vcruntime140.dll',
    'vcruntime140_1.dll',
    'vcruntime140_threads.dll',
    'msvcp140.dll',
    'msvcp140_1.dll',
    'msvcp140_2.dll',
    'msvcp140_atomic_wait.dll',
    'msvcp140_codecvt_ids.dll',
    'concrt140.dll',
)

#: 解释器子目录里必须一起带走的 DLL（``_ctypes.pyd`` 依赖 libffi，pywin32 依赖 ctypes；
#: ``pyexpat.pyd``（采集层的 XML 解析）依赖 expat）。
#: key = 相对解释器目录的子目录；value = 文件名 glob。
EXTRA_DLL_SOURCES: Tuple[Tuple[str, str], ...] = (
    ('Library/bin', 'ffi*.dll'),
    ('Library/bin', '*expat*.dll'),
)

#: 宿主冒烟检查脚本：确认解释器、ctypes、XML 解析、servicemanager、win32serviceutil 都能导入。
#: 必须覆盖 ``ctypes``（pywin32 依赖，且它依赖解释器子目录里的 libffi）与
#: ``xml.parsers.expat``（采集层解析 Sysmon XML 依赖 expat）。
SMOKE_CODE = ('import sys, ctypes, xml.parsers.expat, servicemanager, win32serviceutil, '
              'win32service; print("host-ok", sys.version.split()[0], sys.executable)')


class HostBuildError(RuntimeError):
    """宿主目录构建失败（缺 DLL、复制失败、冒烟不通过）。"""


@dataclass(frozen=True)
class HostBuild:
    """宿主构建结果。"""

    python_exe: str = ''
    engine_exe: str = ''
    watchdog_exe: str = ''
    pth_path: str = ''
    dlls: List[str] = field(default_factory=list)
    missing_optional: List[str] = field(default_factory=list)
    python_version: str = ''
    built_at: str = ''
    smoke_stdout: str = ''

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {
            'python_exe': self.python_exe,
            'engine_exe': self.engine_exe,
            'watchdog_exe': self.watchdog_exe,
            'pth_path': self.pth_path,
            'dll_count': len(self.dlls),
            'dlls': list(self.dlls),
            'missing_optional': list(self.missing_optional),
            'python_version': self.python_version,
            'built_at': self.built_at,
            'smoke_stdout': self.smoke_stdout.strip(),
        }


def python_versioned_dlls(python_exe: Path) -> Tuple[str, ...]:
    """推导与解释器版本绑定的 DLL/引导文件名（如 ``python313.dll``）。"""
    del python_exe  # 当前宿主解释器与安装器同版本，版本号取 sys.version_info
    major, minor = sys.version_info.major, sys.version_info.minor
    return ('python%d%d.dll' % (major, minor), 'python%d%d._pth' % (major, minor))


def _site_packages_dirs(python_dir: Path) -> List[Path]:
    """枚举解释器可用的 site-packages 目录（去重保序）。

    以 ``<解释器>\\Lib\\site-packages`` 为基线，再并入 ``site.getsitepackages()``
    给出的目录（有些发行版把包装在别处）。``site`` 不可用或没有该函数时只用基线，
    这是**明确的降级**而不是吞异常。
    """
    candidates: List[Path] = [python_dir / 'Lib' / 'site-packages']
    try:
        import site
    except ImportError:
        site = None  # type: ignore[assignment]
    if site is not None:
        getter = getattr(site, 'getsitepackages', None)
        if callable(getter):
            candidates.extend(Path(entry) for entry in getter())
    result: List[Path] = []
    for candidate in candidates:
        if candidate.is_dir() and candidate not in result:
            result.append(candidate)
    return result


def build_pth_text(python_dir: Path) -> str:
    """生成 ``._pth`` 内容：解释器标准库路径 + pywin32 子目录 + ``import site``。

    为什么需要它：宿主 exe 是解释器副本，但不在解释器目录里，CPython 找不到
    ``Lib``；``._pth`` 是 CPython 官方支持的引导方式，不需要改注册表或系统环境变量
    （改环境变量会影响 v1 生产环境，绝对不能做）。
    """
    major, minor = sys.version_info.major, sys.version_info.minor
    lines = [
        str(python_dir / ('python%d%d.zip' % (major, minor))),
        str(python_dir / 'Lib'),
        str(python_dir / 'DLLs'),
    ]
    for site_packages in _site_packages_dirs(python_dir):
        lines.append(str(site_packages))
        for sub in ('win32', 'win32/lib', 'Pythonwin'):
            candidate = site_packages / sub
            if candidate.is_dir():
                lines.append(str(candidate))
    lines.append('import site')
    return '\n'.join(lines) + '\n'


def _pywin32_system32(python_dir: Path) -> Optional[Path]:
    """定位 pywin32 的 ``pywin32_system32`` 目录（内含 pywintypes/pythoncom DLL）。"""
    for site_packages in _site_packages_dirs(python_dir):
        candidate = site_packages / 'pywin32_system32'
        if candidate.is_dir():
            return candidate
    return None


def _copy_dlls(source_dir: Path, target_dir: Path, names: Sequence[str],
               missing_optional: List[str]) -> List[str]:
    """复制 DLL；不存在时记入 ``missing_optional``（调用方决定是否致命）。"""
    copied: List[str] = []
    for name in names:
        source = source_dir / name
        if not source.is_file():
            missing_optional.append(name)
            continue
        shutil.copy2(source, target_dir / name)
        copied.append(name)
    return copied


def build_host(layout: Layout, python_exe: Optional[Path | str] = None, *,
               force: bool = False) -> HostBuild:
    """构建服务宿主目录（幂等）。

    :param layout: 安装布局
    :param python_exe: 源解释器；默认当前解释器
    :param force: ``True`` 时即使宿主已存在也重建
    :raises HostBuildError: 解释器缺失、必需 DLL 缺失、冒烟检查失败
    """
    exe = Path(python_exe) if python_exe is not None else Path(sys.executable)
    if not exe.is_file():
        raise HostBuildError('解释器不存在：%s' % exe)
    python_dir = exe.parent
    versioned_dll, pth_name = python_versioned_dlls(exe)

    if layout.engine_exe.exists() and layout.watchdog_exe.exists() and not force:
        # 幂等：已构建过就只复核冒烟；冒烟失败说明宿主不完整，重建而不是硬报错。
        smoke = smoke_test(layout)
        if smoke.returncode == 0 and smoke_test(layout, layout.watchdog_exe).returncode == 0:
            return _load_previous_build(layout, smoke.stdout)

    layout.ensure_dirs()
    shutil.copy2(exe, layout.engine_exe)
    # 看门狗用**另一个文件名**的副本：进程名 AegisWatchdog，与引擎分离，
    # 这样 `Stop-Process -Name AegisEngine` 只影响引擎服务。
    shutil.copy2(exe, layout.watchdog_exe)

    missing_optional: List[str] = []
    dlls = _copy_dlls(python_dir, layout.engine_dir, (versioned_dll,) + CRT_DLLS,
                      missing_optional)
    if versioned_dll not in dlls:
        raise HostBuildError('缺少必需 DLL：%s（解释器目录 %s）' % (versioned_dll, python_dir))

    for subdir, pattern in EXTRA_DLL_SOURCES:
        source_dir = python_dir / subdir
        if not source_dir.is_dir():
            raise HostBuildError('缺少运行库目录：%s' % source_dir)
        matched = sorted(path.name for path in source_dir.glob(pattern))
        if not matched:
            raise HostBuildError('%s 下没有匹配 %s 的 DLL' % (source_dir, pattern))
        dlls.extend(_copy_dlls(source_dir, layout.engine_dir, matched, missing_optional))

    pywin32_dir = _pywin32_system32(python_dir)
    if pywin32_dir is None:
        raise HostBuildError('未找到 pywin32_system32（先安装 pywin32）')
    major, minor = sys.version_info.major, sys.version_info.minor
    pywin32_names = ('pywintypes%d%d.dll' % (major, minor), 'pythoncom%d%d.dll' % (major, minor))
    pywin32_copied = _copy_dlls(pywin32_dir, layout.engine_dir, pywin32_names, missing_optional)
    if len(pywin32_copied) != len(pywin32_names):
        raise HostBuildError('pywin32 DLL 不完整：%s（目录 %s）' % (missing_optional, pywin32_dir))

    layout.python_pth.write_text(build_pth_text(python_dir), encoding='utf-8')

    for exe_path in (layout.engine_exe, layout.watchdog_exe):
        smoke = smoke_test(layout, exe_path)
        if smoke.returncode != 0:
            raise HostBuildError('宿主冒烟失败（%s，rc=%d）：%s' % (
                exe_path.name, smoke.returncode,
                (smoke.stderr or smoke.stdout).strip()))

    build = HostBuild(
        python_exe=str(exe),
        engine_exe=str(layout.engine_exe),
        watchdog_exe=str(layout.watchdog_exe),
        pth_path=str(layout.python_pth),
        dlls=dlls + pywin32_copied,
        missing_optional=missing_optional,
        python_version=sys.version.split()[0],
        built_at=datetime.now().strftime('%Y-%m-%dT%H:%M:%S'),
        smoke_stdout=smoke.stdout,
    )
    (layout.engine_dir / 'host.json').write_text(
        json.dumps(build.to_dict(), ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return build


def _load_previous_build(layout: Layout, stdout: str) -> HostBuild:
    """读取上一次构建记录（宿主已存在且冒烟通过时）。"""
    marker = layout.engine_dir / 'host.json'
    raw: Dict[str, Any]
    try:
        raw = json.loads(marker.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        raw = {}
    return HostBuild(
        python_exe=str(raw.get('python_exe') or ''),
        engine_exe=str(layout.engine_exe),
        watchdog_exe=str(layout.watchdog_exe),
        pth_path=str(layout.python_pth),
        dlls=list(raw.get('dlls') or []),
        missing_optional=list(raw.get('missing_optional') or []),
        python_version=str(raw.get('python_version') or sys.version.split()[0]),
        built_at=str(raw.get('built_at') or ''),
        smoke_stdout=stdout,
    )


def smoke_test(layout: Layout, exe_path: Optional[Path] = None) -> subprocess.CompletedProcess:
    """运行宿主冒烟检查（不注册服务，纯本地执行）。"""
    target = Path(exe_path) if exe_path is not None else layout.engine_exe
    if not target.is_file():
        raise HostBuildError('宿主不存在：%s' % target)
    return subprocess.run([str(target), '-c', SMOKE_CODE],
                          capture_output=True, text=True, encoding='utf-8',
                          errors='replace', timeout=60, check=False,
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))


def run_entry_version(layout: Layout, entry: Path) -> subprocess.CompletedProcess:
    """用宿主执行入口脚本的 ``--version``（验证入口可导入仓库代码）。"""
    if not entry.is_file():
        raise HostBuildError('入口脚本不存在：%s' % entry)
    return subprocess.run([str(layout.engine_exe), str(entry), '--version'],
                          capture_output=True, text=True, encoding='utf-8',
                          errors='replace', timeout=120, check=False,
                          cwd=str(layout.repo_root),
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))


def last_output_line(proc: subprocess.CompletedProcess, limit: int = 200) -> str:
    """取子进程输出的最后一行（``stdout`` 优先，其次 ``stderr``）。"""
    text = ((proc.stdout or '') + '\n' + (proc.stderr or '')).strip()
    if not text:
        return ''
    line = text.splitlines()[-1].strip()
    return line[:limit]


def cleanup_host(layout: Layout) -> List[str]:
    """删除宿主目录内容（卸载时用）；返回被删除的条目名。"""
    removed: List[str] = []
    if not layout.engine_dir.is_dir():
        return removed
    for child in sorted(layout.engine_dir.iterdir()):
        try:
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=False)
            else:
                os.remove(child)
        except OSError as exc:
            raise HostBuildError('删除宿主文件失败：%s（%s）' % (child, exc)) from exc
        removed.append(child.name)
    try:
        layout.engine_dir.rmdir()
    except OSError as exc:
        raise HostBuildError('删除宿主目录失败：%s（%s）' % (layout.engine_dir, exc)) from exc
    return removed
