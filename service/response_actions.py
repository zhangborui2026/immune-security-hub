# -*- coding: utf-8 -*-
"""Aegis v2 用户态处置动作。

只做两件事：终止一个已经确认的目标进程树、隔离一个已经确认的文件。任何
调用方（``service.response_center``）都必须先经过用户确认；本模块自身不做
“是否该处理”的决策，但会在执行时再次校验目标，避免 PID 复用、路径穿越、
系统关键进程和本项目目录被误杀/误删。
"""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

#: Windows 关键进程名（不含扩展名）。与 v1 Auto-Respond.ps1 的
#: ProtectedNames 保持同一方向，但增加 v2 自身进程。
PROTECTED_PROCESS_STEMS = frozenset({
    'system', 'idle', 'smss', 'csrss', 'wininit', 'winlogon', 'services', 'lsass',
    'lsaiso', 'svchost', 'spoolsv', 'dwm', 'explorer', 'sihost', 'taskhostw',
    'ctfmon', 'fontdrvhost', 'audiodg', 'msmpeng', 'nissrv',
    'securityhealthservice', 'wudfhost', 'registry',
})

#: 本项目组件名。处置目标如果是它们必须跳过，避免自残。
OWN_PROCESS_STEMS = frozenset({
    'aegisengine', 'aegiswatchdog', 'aegisconsole', 'guardian', 'popupblocker',
    'monitor', 'watchdog', 'watchdogsvc', 'sysmon', 'sysmon64', 'sysmon64a',
    'nssm',
})


def _norm_path(value: Path | str) -> str:
    """Windows 路径比较口径：绝对化 + 小写（只在 Windows 上大小写不敏感）。"""
    try:
        text = os.path.abspath(str(value))
    except (OSError, ValueError):
        text = str(value)
    return os.path.normcase(text)


def _is_under(candidate: Path | str, root: Path | str) -> bool:
    """存在性无关的前缀判断，避免 ``C:\\Ops2`` 被 ``C:\\Ops`` 误匹配。"""
    cand = _norm_path(candidate)
    base = _norm_path(root).rstrip('\\/')
    return cand == base or cand.startswith(base + os.sep)


def is_protected_path(value: Path | str, protected_roots: Sequence[Path | str]) -> bool:
    """目标是否位于 Defender/卸载/本项目禁改目录。"""
    if not str(value).strip():
        return True
    return any(_is_under(value, root) for root in protected_roots if str(root).strip())


def is_protected_process(image: str) -> bool:
    """按进程名（不区分大小写）判断是否系统关键/本项目组件。"""
    if not image:
        return False
    leaf = ntpath.basename(str(image))
    stem = ntpath.splitext(leaf)[0].lower()
    return stem in PROTECTED_PROCESS_STEMS or stem in OWN_PROCESS_STEMS


def _default_protected_roots(layout: Any = None) -> List[Path]:
    roots: List[Path] = [
        Path(os.environ.get('SystemRoot', r'C:\Windows')),
    ]
    if layout is not None:
        roots.extend([Path(layout.home), Path(layout.repo_root)])
    return roots


def current_process_image(pid: int) -> str:
    """读取 PID 当前镜像路径；失败返回空串（不把未知当成目标存在）。"""
    if sys.platform != 'win32' or int(pid) <= 0:
        return ''
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)  # type: ignore[attr-defined]
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        handle = kernel32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED_INFORMATION
        if not handle:
            return ''
        try:
            size = wintypes.DWORD(32768)
            buffer = ctypes.create_unicode_buffer(size.value)
            if kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
                return buffer.value
            return ''
        finally:
            kernel32.CloseHandle(handle)
    except (AttributeError, OSError, ValueError):
        return ''


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest().upper()


def terminate_process_tree(pid: int, expected_image: str = '',
                           timeout: float = 20.0) -> Dict[str, Any]:
    """终止已确认的进程树。

    执行前重新读取 PID 的当前镜像，要求与告警时记录一致，避免 PID 复用。
    这是用户态 ``taskkill /T /F``；不宣称能阻止其他管理员再次结束本服务。
    """
    base: Dict[str, Any] = {'action': 'kill', 'pid': int(pid), 'ok': False}
    if sys.platform != 'win32':
        base['error'] = '仅支持 Windows'
        return base
    if int(pid) <= 4:
        base['error'] = '拒绝处理 PID<=4'
        return base
    current = current_process_image(int(pid))
    if not current:
        base['error'] = '目标进程不存在或无法读取镜像'
        return base
    if is_protected_process(current):
        base['error'] = '目标是系统关键进程或本项目组件，拒绝终止'
        return base
    if expected_image and _norm_path(current) != _norm_path(expected_image):
        base['error'] = 'PID 当前镜像与告警记录不一致（疑似 PID 复用），拒绝终止'
        base['current_image'] = current
        return base
    base['image'] = current
    try:
        completed = subprocess.run(
            ['taskkill.exe', '/PID', str(int(pid)), '/T', '/F'],  # noqa: S607 - 系统自带工具
            capture_output=True, text=True, encoding='utf-8', errors='replace',
            timeout=timeout, check=False,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        base['error'] = 'taskkill 执行失败：%s' % exc
        return base
    base['returncode'] = completed.returncode
    base['output'] = (completed.stdout or completed.stderr or '')[-1000:]
    if completed.returncode == 0:
        base['ok'] = True
    else:
        base['error'] = 'taskkill 返回码 %s' % completed.returncode
    return base


def quarantine_file(target_path: Path | str, quarantine_root: Path | str, item_id: str,
                    protected_roots: Optional[Sequence[Path | str]] = None) -> Dict[str, Any]:
    """复制并删除一个已确认的文件；复制校验失败绝不删除原件。"""
    result: Dict[str, Any] = {
        'action': 'quarantine', 'path': str(target_path), 'ok': False,
    }
    if not str(target_path).strip():
        result['error'] = '目标路径为空'
        return result
    source = Path(target_path)
    if not source.is_absolute():
        result['error'] = '目标不是绝对路径'
        return result
    roots = list(protected_roots or [])
    if is_protected_path(source, roots):
        result['error'] = '目标位于系统/本项目受保护目录，拒绝隔离'
        return result
    try:
        if source.is_symlink():
            result['error'] = '目标是符号链接/重解析点，拒绝隔离'
            return result
        if not source.is_file():
            result['error'] = '目标不存在或不是普通文件'
            return result
        sha256 = _sha256(source)
        size = source.stat().st_size
    except OSError as exc:
        result['error'] = '读取目标失败：%s' % exc
        return result
    target_dir = Path(quarantine_root)
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        result['error'] = '创建隔离目录失败：%s' % exc
        return result
    safe_id = ''.join(ch for ch in str(item_id) if ch.isalnum() or ch in '-_')[:80] or 'item'
    safe_name = ''.join(ch for ch in source.name if ch.isalnum() or ch in '._-')[:160] or 'file'
    destination = target_dir / ('%s_%s.quarantined' % (safe_id, safe_name))
    metadata_path = target_dir / ('%s_%s.metadata.json' % (safe_id, safe_name))
    try:
        shutil.copy2(source, destination)
        copied_sha = _sha256(destination)
        if copied_sha != sha256 or destination.stat().st_size != size:
            try:
                destination.unlink()
            except OSError:
                pass
            result['error'] = '隔离副本哈希/大小校验失败，原件保留'
            return result
        metadata = {
            'schema': 'aegis-quarantine/v1',
            'item_id': str(item_id),
            'original_path': str(source),
            'quarantine_path': str(destination),
            'sha256': sha256,
            'size': size,
            'quarantined_at': datetime.now().astimezone().isoformat(timespec='seconds'),
        }
        metadata_path.write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding='utf-8')
    except OSError as exc:
        result['error'] = '复制到隔离区失败：%s' % exc
        return result
    result.update({
        'ok': True, 'sha256': sha256, 'size': size,
        'quarantine_path': str(destination), 'metadata_path': str(metadata_path),
    })
    try:
        source.unlink()
    except OSError as exc:
        result['ok'] = False
        result['partial'] = True
        result['error'] = '隔离副本已保留，但原件删除失败：%s' % exc
    return result


def execute_actions(record: Dict[str, Any], *, quarantine_root: Path | str,
                    protected_roots: Optional[Sequence[Path | str]] = None,
                    kill_func: Any = None, quarantine_func: Any = None) -> Dict[str, Any]:
    """按待确认记录执行动作；只接受 ``kill`` / ``quarantine`` 两种动作。"""
    actions = [str(a) for a in (record.get('actions') or [])]
    roots = list(protected_roots or [])
    results: List[Dict[str, Any]] = []
    kill = kill_func or terminate_process_tree
    quarantine = quarantine_func or quarantine_file
    if 'kill' in actions:
        try:
            results.append(kill(int(record.get('target_pid') or 0),
                                expected_image=str(record.get('target_image') or '')))
        except Exception as exc:
            results.append({'action': 'kill', 'ok': False, 'error': '异常：%s' % exc})
    if 'quarantine' in actions:
        try:
            results.append(quarantine(str(record.get('target_path') or ''),
                                      quarantine_root, str(record.get('id') or ''),
                                      protected_roots=roots))
        except Exception as exc:
            results.append({'action': 'quarantine', 'ok': False, 'error': '异常：%s' % exc})
    return {
        'ok': bool(results) and all(bool(r.get('ok')) for r in results),
        'actions': results,
        'executed_at': datetime.now().astimezone().isoformat(timespec='seconds'),
    }
