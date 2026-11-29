# -*- coding: utf-8 -*-
"""Windows Defender 杀毒适配层（v2.0.1）。

设计约束：
* 只用 ``MpCmdRun.exe``，不调用 PowerShell，不拼 shell；
* 默认「抚」：``-DisableRemediation`` 仅检测，不删除、不隔离；
* 「剿」：由响应策略在管理员确认后调用，不在此模块做权限判断；
* 所有命令参数数组 + ``shell=False`` + 超时 + 无窗口。
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

#: 扫描返回码（Microsoft 文档）：0=干净或已修正，2=发现/未修正/错误。
SCAN_CLEAN = 0
SCAN_DETECTED = 2


class DefenderError(RuntimeError):
    """Defender 不可用或命令失败。"""


def _creationflags() -> int:
    return int(getattr(subprocess, 'CREATE_NO_WINDOW', 0))


def find_mpcmdrun() -> Optional[Path]:
    """定位最新的 MpCmdRun.exe（Platform 目录优先，其次 Program Files）。"""
    roots: List[Path] = []
    platform = Path(os.environ.get('ProgramData', r'C:\ProgramData')) / 'Microsoft' / 'Windows Defender' / 'Platform'
    try:
        versions = sorted([p for p in platform.iterdir() if p.is_dir()], reverse=True)
        roots.extend(v / 'MpCmdRun.exe' for v in versions)
    except OSError:
        pass
    roots.append(Path(os.environ.get('ProgramFiles', r'C:\Program Files')) / 'Windows Defender' / 'MpCmdRun.exe')
    for candidate in roots:
        if candidate.is_file():
            return candidate
    return None


def _run(args: Sequence[str], timeout: float = 300.0) -> subprocess.CompletedProcess:
    exe = find_mpcmdrun()
    if exe is None:
        raise DefenderError('未找到 MpCmdRun.exe（Defender 未安装或被移除）')
    cmd = [str(exe), *args]
    try:
        return subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8',
                              errors='replace', timeout=timeout, check=False,
                              creationflags=_creationflags())
    except subprocess.TimeoutExpired as exc:
        raise DefenderError('Defender 扫描超时（%ss）' % timeout) from exc
    except OSError as exc:
        raise DefenderError('无法启动 Defender：%s' % exc) from exc


def scan(path: Path | str, *, remediate: bool = False, timeout: float = 300.0) -> Dict[str, Any]:
    """扫描文件或目录。

    :param remediate: False=抚（只检测，不修正）；True=剿（由策略层授权后调用）
    """
    target = Path(path)
    try:
        target = target.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        return {'ok': False, 'status': 'invalid_path', 'path': str(path), 'error': str(exc)}
    if not target.exists():
        return {'ok': False, 'status': 'invalid_path', 'path': str(target), 'error': '路径不存在'}
    args: List[str] = ['-Scan', '-ScanType', '3', '-File', str(target)]
    if not remediate:
        args.append('-DisableRemediation')
    try:
        proc = _run(args, timeout=timeout)
    except DefenderError as exc:
        return {'ok': False, 'status': 'defender_error', 'path': str(target), 'error': str(exc)}
    raw = ((proc.stdout or '') + (proc.stderr or '')).strip()
    if proc.returncode == SCAN_CLEAN:
        status = 'clean'
    elif proc.returncode == SCAN_DETECTED:
        status = 'detected'
    else:
        status = 'error'
    return {
        'ok': proc.returncode in (SCAN_CLEAN, SCAN_DETECTED),
        'status': status,
        'path': str(target),
        'remediated': bool(remediate),
        'returncode': int(proc.returncode),
        'output': raw[-8000:],
    }


def restore(quarantined_path: str, *, timeout: float = 120.0) -> Dict[str, Any]:
    """恢复 Defender 隔离项（管理员）；失败不抛到调用方。"""
    try:
        proc = _run(['-Restore', '-FilePath', str(quarantined_path)], timeout=timeout)
    except DefenderError as exc:
        return {'ok': False, 'status': 'defender_error', 'error': str(exc)}
    raw = ((proc.stdout or '') + (proc.stderr or '')).strip()
    return {'ok': proc.returncode == 0, 'status': 'restored' if proc.returncode == 0 else 'error',
            'returncode': int(proc.returncode), 'output': raw[-4000:]}


def version() -> Dict[str, Any]:
    exe = find_mpcmdrun()
    return {'available': bool(exe), 'path': str(exe) if exe else ''}
