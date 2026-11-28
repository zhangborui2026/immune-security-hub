# -*- coding: utf-8 -*-
"""服务宿主引导：仓库根注入 + pywin32 DLL 目录。

为什么需要这个模块：``AegisEngine.exe`` 是**解释器副本**（安装器生成，见
``installer/runtime.py``），它的 ``._pth`` 只指向 Python 安装目录。因此在 SCM
启动、当前目录是 ``C:\\Windows\\System32`` 的情况下：

1. 仓库根不在 ``sys.path`` 里 → 手动注入，``collector`` / ``core`` 才可导入；
2. pywin32 的 ``pywintypes313.dll`` / ``pythoncom313.dll`` 不在 DLL 搜索路径里 →
   注册 ``pywin32_system32`` 目录（安装器通常已把两个 DLL 复制到引擎目录，这里是
   兜底；两处都失败时 ``import servicemanager`` 会给出明确错误，而不是静默降级）。
"""
from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path
from typing import List, Optional


def repo_root_from_this_file(anchor: Optional[Path | str] = None) -> Path:
    """从 ``service/`` 下的文件推导仓库根。"""
    here = Path(anchor) if anchor is not None else Path(__file__)
    return Path(here).resolve().parent.parent


def ensure_repo_root_on_path(repo_root: Optional[Path | str] = None) -> Path:
    """把仓库根放到 ``sys.path`` 首位（幂等）。

    :raises ValueError: 目录不含 ``service/``
    """
    root = Path(repo_root).resolve() if repo_root is not None else repo_root_from_this_file()
    if not (root / 'service').is_dir():
        raise ValueError('不是 Aegis 仓库根（缺 service/）：%s' % root)
    text = str(root)
    if text in sys.path:
        sys.path.remove(text)
    sys.path.insert(0, text)
    return root


def candidate_pywin32_dll_dirs() -> List[Path]:
    """枚举可能的 ``pywin32_system32`` 目录（去重、保序）。"""
    seen: List[Path] = []
    for entry in list(sys.path):
        if not entry:
            continue
        candidate = Path(entry) / 'pywin32_system32'
        if candidate.is_dir() and candidate not in seen:
            seen.append(candidate)
    return seen


def bootstrap_pywin32() -> List[str]:
    """把 ``pywin32_system32`` 注册为 DLL 目录，返回实际注册的路径。

    非 Windows 或无 ``os.add_dll_directory`` 时返回空列表（调用方按需报错）。
    """
    add_dll_directory = getattr(os, 'add_dll_directory', None)
    if add_dll_directory is None:
        return []
    registered: List[str] = []
    for directory in candidate_pywin32_dll_dirs():
        try:
            add_dll_directory(str(directory))
        except OSError as exc:
            print('[host] 注册 DLL 目录失败：%s（%s）' % (directory, exc), file=sys.stderr)
            continue
        registered.append(str(directory))
    return registered


def is_windows() -> bool:
    """当前进程是否在 Windows 上。"""
    return sys.platform.startswith('win')


def is_admin() -> bool:
    """当前进程是否具备管理员权限（Windows）；非 Windows 返回 ``False``。"""
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def host_summary() -> dict:
    """宿主环境摘要（写日志、验收报告用）。"""
    return {
        'executable': sys.executable,
        'python': sys.version.split()[0],
        'repo_root': str(repo_root_from_this_file()),
        'pywin32_dll_dirs': [str(path) for path in candidate_pywin32_dll_dirs()],
        'is_admin': is_admin(),
        'cwd': os.getcwd(),
    }
