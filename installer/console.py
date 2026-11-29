# -*- coding: utf-8 -*-
"""AegisConsole 安装编排（S11）：令牌下发 + 文件 ACL + 服务注册/启动/删除。

令牌从哪来、谁能读
==================

安装时用 ``secrets.token_urlsafe(32)`` 生成两枚独立随机令牌，原子写入：

    %ProgramData%\\Aegis-Immune\\console.json       （管理令牌）
    %ProgramData%\\Aegis-Immune\\console-read.json  （只读令牌）

ACL 固定为（用 SID 表达，与系统语言无关）：

===== ====================== ==========================================
文件  主体                    权限
===== ====================== ==========================================
管理  SYSTEM / Administrators 完全控制；Users **无任何 ACE**
只读  SYSTEM / Administrators 完全控制；Users 只读
===== ====================== ==========================================

**信任边界**：普通用户只能读到只读令牌，GET/HEAD 可用，**任何写操作都会 401**；
只有管理员上下文能读管理令牌并执行停服务/杀进程等 SYSTEM 动作。令牌防的是
本机网页、远程来源、没有令牌的低权限进程；它不是跨用户隔离，真正的边界仍是
Windows 账户/登录边界。

令牌不出现在：URL、命令行参数、安装日志、安装报告 JSON、服务日志。
日志里只出现令牌的 SHA-256 前 8 位（用于比对"是不是同一枚令牌"）。

服务形态
========

``AegisConsole`` 与 ``AegisEngine`` 共用打包后的 ``AegisEngine.exe``（同一个
PyInstaller 产物，避免第二份 30MB 运行时），靠隐藏子命令区分：

    "C:\\Program Files\\Aegis-Immune\\resources\\engine\\AegisEngine.exe" --console-service

SCM 参数：``AUTO_START`` / ``LocalSystem`` / 失败恢复 5/10/30 秒（复用
``installer.services.Pywin32Backend.set_recovery`` 的语义，**不用计划任务**）。
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from service import CONSOLE_DISPLAY_NAME, CONSOLE_SERVICE_NAME
from service.console_config import (
    CONSOLE_API,
    CONSOLE_HOST,
    CONSOLE_PORT,
    CONSOLE_SCHEMA,
    ConsoleConfigError,
    console_config_path,
    console_data_dir,
    console_read_config_path,
    default_ops_root,
    load_console_config,
)
from service.paths import Layout

from .services import Pywin32Backend, ServiceError

#: 令牌随机字节数（token_urlsafe(32) → 43 个 URL 安全字符）。
TOKEN_BYTES = 32
#: 服务宿主里选择控制台模式的隐藏参数。
CONSOLE_SERVICE_ARG = '--console-service'
#: pywin32 的服务类字符串（写入注册表，供排障）。
CONSOLE_CLASS_STRING = 'service.console_service.AegisConsoleService'
#: ACL 主体 SID（语言无关）。
SID_LOCAL_SYSTEM = 'S-1-5-18'
SID_ADMINISTRATORS = 'S-1-5-32-544'
SID_USERS = 'S-1-5-32-545'
#: 服务描述。
CONSOLE_DESCRIPTION = ('Aegis-Immune 控制台：在本机回环 127.0.0.1:8808 提供状态/进程/'
                       '告警接口；令牌来自 ProgramData，Session 0 常驻。')


class ConsoleSetupError(RuntimeError):
    """令牌写入 / ACL / 服务注册失败。"""


def now_text() -> str:
    """本地 ISO 风格时间（秒精度，够用于审计）。"""
    return datetime.now().strftime('%Y-%m-%dT%H:%M:%S')


def token_fingerprint(token: str) -> str:
    """令牌指纹（SHA-256 前 8 位）——只用于日志/报告，不能反推令牌。"""
    return hashlib.sha256(str(token).encode('utf-8')).hexdigest()[:8]


def generate_token() -> str:
    """生成新令牌（URL 安全、无 ``=`` 填充）。"""
    return secrets.token_urlsafe(TOKEN_BYTES)


# --------------------------------------------------------------------------- ACL
class Pywin32AclBackend:
    """用 pywin32 设置/读取文件 DACL（不依赖 icacls 的本地化输出）。"""

    def apply(self, path: Path) -> None:
        """管理令牌文件：SYSTEM/Administrators 完全控制，Users 无任何 ACE。"""
        try:
            import ntsecuritycon
            import win32security
        except ImportError as exc:  # pragma: no cover - 仅在无 pywin32 时触发
            raise ConsoleSetupError('pywin32 不可用，无法设置令牌文件 ACL：%s' % exc) from exc
        try:
            sid = win32security.ConvertStringSidToSid
            dacl = win32security.ACL()
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION,
                                     ntsecuritycon.FILE_ALL_ACCESS, sid(SID_LOCAL_SYSTEM))
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION,
                                     ntsecuritycon.FILE_ALL_ACCESS, sid(SID_ADMINISTRATORS))
            sd = win32security.GetFileSecurity(str(path), win32security.DACL_SECURITY_INFORMATION)
            sd.SetSecurityDescriptorDacl(1, dacl, 0)
            sd.SetSecurityDescriptorControl(win32security.SE_DACL_PROTECTED,
                                            win32security.SE_DACL_PROTECTED)
            win32security.SetFileSecurity(str(path), win32security.DACL_SECURITY_INFORMATION, sd)
        except ConsoleSetupError:
            raise
        except Exception as exc:  # 统一成可读错误
            raise ConsoleSetupError('设置令牌文件 ACL 失败：%s（%s）' % (path, exc)) from exc

    def apply_read(self, path: Path) -> None:
        """只读令牌文件：SYSTEM/Administrators 完全控制，Users 只读。"""
        try:
            import ntsecuritycon
            import win32security
        except ImportError as exc:  # pragma: no cover
            raise ConsoleSetupError('pywin32 不可用，无法设置只读令牌 ACL：%s' % exc) from exc
        try:
            sid = win32security.ConvertStringSidToSid
            dacl = win32security.ACL()
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION,
                                     ntsecuritycon.FILE_ALL_ACCESS, sid(SID_LOCAL_SYSTEM))
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION,
                                     ntsecuritycon.FILE_ALL_ACCESS, sid(SID_ADMINISTRATORS))
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION,
                                     ntsecuritycon.FILE_GENERIC_READ, sid(SID_USERS))
            sd = win32security.GetFileSecurity(str(path), win32security.DACL_SECURITY_INFORMATION)
            sd.SetSecurityDescriptorDacl(1, dacl, 0)
            sd.SetSecurityDescriptorControl(win32security.SE_DACL_PROTECTED,
                                            win32security.SE_DACL_PROTECTED)
            win32security.SetFileSecurity(str(path), win32security.DACL_SECURITY_INFORMATION, sd)
        except ConsoleSetupError:
            raise
        except Exception as exc:
            raise ConsoleSetupError('设置只读令牌文件 ACL 失败：%s（%s）' % (path, exc)) from exc

    def describe(self, path: Path) -> List[Dict[str, Any]]:
        """读取显式 ACE 列表（验证用；只返回 SID 与掩码）。"""
        try:
            import win32security
        except ImportError as exc:  # pragma: no cover
            raise ConsoleSetupError('pywin32 不可用，无法校验令牌文件 ACL：%s' % exc) from exc
        try:
            sd = win32security.GetFileSecurity(str(path), win32security.DACL_SECURITY_INFORMATION)
            dacl = sd.GetSecurityDescriptorDacl()
            entries: List[Dict[str, Any]] = []
            if dacl is None:
                return entries
            for index in range(dacl.GetAceCount()):
                ace = dacl.GetAce(index)
                (ace_type, _ace_flags), mask, sid = ace
                entries.append({
                    'type': int(ace_type),
                    'mask': int(mask),
                    'sid': win32security.ConvertSidToStringSid(sid),
                })
            return entries
        except Exception as exc:
            raise ConsoleSetupError('读取令牌文件 ACL 失败：%s（%s）' % (path, exc)) from exc


def describe_acl(entries: Sequence[Dict[str, Any]]) -> str:
    """把 ACE 列表转成紧凑文本（用于安装报告）。"""
    if not entries:
        return '（空 DACL）'
    return '; '.join('%s:0x%x' % (entry.get('sid', '?'), int(entry.get('mask', 0)))
                     for entry in entries)


#: 文件写权限位（Users 只要带任何一位就不合格）：
#: FILE_WRITE_DATA / FILE_APPEND_DATA / FILE_WRITE_EA / FILE_WRITE_ATTRIBUTES /
#: DELETE / WRITE_DAC / WRITE_OWNER / GENERIC_WRITE / GENERIC_ALL。
_WRITE_MASK = 0x2 | 0x4 | 0x10 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000
#: GENERIC_ALL（某些 ACL 会保留泛化位）。
_GENERIC_ALL = 0x10000000
#: FILE_ALL_ACCESS（pywin32 的 ntsecuritycon.FILE_ALL_ACCESS，落盘后再读出来是它）。
_FILE_ALL_ACCESS = 0x1F01FF


def _is_full_control(mask: int) -> bool:
    """判断掩码是否等同于「完全控制」（GENERIC_ALL 或 FILE_ALL_ACCESS）。"""
    return bool(mask & _GENERIC_ALL) or (mask & _FILE_ALL_ACCESS) == _FILE_ALL_ACCESS


def _acl_matches_policy(entries: Sequence[Dict[str, Any]]) -> bool:
    """校验管理令牌 ACL：Users 不得有任何显式 ACE，SYSTEM/Administrators 完全控制。"""
    if not entries:
        return False
    masks = {str(entry.get('sid')): int(entry.get('mask', 0)) for entry in entries}
    if SID_USERS in masks:
        return False
    for sid in (SID_LOCAL_SYSTEM, SID_ADMINISTRATORS):
        if not _is_full_control(masks.get(sid, 0)):
            return False
    return True


def _acl_matches_read_policy(entries: Sequence[Dict[str, Any]]) -> bool:
    """校验只读令牌 ACL：Users 可读不可写，SYSTEM/Administrators 完全控制。"""
    if not entries:
        return False
    masks = {str(entry.get('sid')): int(entry.get('mask', 0)) for entry in entries}
    users = masks.get(SID_USERS)
    if users is None or (users & _WRITE_MASK):
        return False
    for sid in (SID_LOCAL_SYSTEM, SID_ADMINISTRATORS):
        if not _is_full_control(masks.get(sid, 0)):
            return False
    return True


# --------------------------------------------------------------------------- 令牌文件
def read_console_payload(path: Path) -> Optional[Dict[str, Any]]:
    """读取已有 console.json（损坏/缺失返回 ``None``，不抛错）。"""
    try:
        data = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def ensure_console_config(layout: Layout, *, install_root: Optional[Path | str] = None,
                          version: str = '', force: bool = False,
                          acl_backend: Optional[Any] = None,
                          logger: Any = None) -> Dict[str, Any]:
    """生成/复用令牌文件并设置 ACL（幂等：已有合法令牌默认不轮换）。

    :return: ``{'path','created','token','fingerprint','payload','acl'}``；
        返回值里的 ``token`` 只给调用方在内存中使用，**不要写进日志/报告**。
    :raises ConsoleSetupError: 写文件或设置 ACL 失败
    """
    target = console_config_path(layout)
    read_target = console_read_config_path(layout)
    acl = acl_backend or Pywin32AclBackend()
    existing = None if force else read_console_payload(target)
    read_existing = None if force else read_console_payload(read_target)
    created = False
    read_created = False
    token = ''
    read_token = ''
    created_at = now_text()
    if existing:
        try:
            token = str(existing.get('token') or '').strip()
        except Exception:
            token = ''
        if len(token) < 24:
            token = ''
        else:
            created_at = str(existing.get('created_at') or created_at)
            if logger is not None:
                logger.info('复用已有控制台令牌（指纹 %s，文件 %s）',
                            token_fingerprint(token), target)
    if not token:
        token = generate_token()
        created = True
        if logger is not None:
            logger.info('生成新的控制台令牌（指纹 %s，文件 %s）',
                        token_fingerprint(token), target)
    if read_existing:
        try:
            read_token = str(read_existing.get('token') or '').strip()
        except Exception:
            read_token = ''
        if len(read_token) < 24 or read_token == token:
            read_token = ''
    if not read_token:
        read_token = generate_token()
        read_created = True
        if logger is not None:
            logger.info('生成新的只读控制台令牌（指纹 %s，文件 %s）',
                        token_fingerprint(read_token), read_target)

    ops_root = ''
    data_dir = str(console_data_dir(layout))
    if existing:
        ops_root = str(existing.get('ops_root') or '')
        data_dir = str(existing.get('data_dir') or data_dir)
    if not ops_root:
        ops_root = default_ops_root(install_root if install_root is not None
                                    else layout.repo_root)

    payload: Dict[str, Any] = {
        'schema': CONSOLE_SCHEMA,
        'product': 'Aegis-Immune',
        'service': CONSOLE_SERVICE_NAME,
        'host': CONSOLE_HOST,
        'port': CONSOLE_PORT,
        'api': CONSOLE_API,
        'token': token,
        'ops_root': ops_root,
        'data_dir': data_dir,
        'version': version,
        'created_at': created_at,
        'updated_at': now_text(),
        'note': ('管理令牌：Users 无任何权限；仅 SYSTEM/Administrators 可读写。'
                 '写操作必须使用本令牌；令牌不得放进 URL 或日志。'),
    }
    read_payload: Dict[str, Any] = dict(payload)
    read_payload.update({
        'token': read_token,
        'note': ('只读令牌：Users 可读；仅允许 GET/HEAD，写操作一律 401。'
                 '令牌不得放进 URL 或日志。'),
    })

    def _write_atomic(path: Path, data: Dict[str, Any], apply_acl: Any,
                      backend: Any) -> List[Dict[str, Any]]:
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_name(path.name + '.tmp')
        temp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n',
                        encoding='utf-8')
        apply_acl(temp)
        os.replace(temp, path)
        # Windows 的 MoveFileEx 会替换目标文件对象；再设一次，避免出现"继承回来的"窗口。
        apply_acl(path)
        return list(backend.describe(path))

    try:
        entries = _write_atomic(target, payload, acl.apply, acl)
        read_entries = _write_atomic(read_target, read_payload, acl.apply_read, acl)
    except ConsoleSetupError:
        raise
    except OSError as exc:
        raise ConsoleSetupError('写控制台令牌文件失败：%s（%s）' % (target, exc)) from exc

    if not _acl_matches_policy(entries):
        raise ConsoleSetupError(
            '管理令牌 ACL 不符合策略（Users 不得有任何 ACE，SYSTEM/Administrators 完全控制）：%s'
            % describe_acl(entries))
    if not _acl_matches_read_policy(read_entries):
        raise ConsoleSetupError(
            '只读令牌 ACL 不符合策略（Users 只读，SYSTEM/Administrators 完全控制）：%s'
            % describe_acl(read_entries))

    # 写入后立刻复读校验，确认落盘内容可被服务解析。
    try:
        parsed = load_console_config(target)
        parsed_read = load_console_config(read_target)
    except ConsoleConfigError as exc:
        raise ConsoleSetupError('令牌文件写入后校验失败：%s' % exc) from exc
    if parsed.token != token:
        raise ConsoleSetupError('管理令牌文件写入后令牌不一致（可能被并发改写）')
    if parsed_read.token != read_token:
        raise ConsoleSetupError('只读令牌文件写入后令牌不一致（可能被并发改写）')

    return {
        'path': str(target),
        'read_path': str(read_target),
        'created': created,
        'read_created': read_created,
        'token': token,
        'read_token': read_token,
        'fingerprint': token_fingerprint(token),
        'read_fingerprint': token_fingerprint(read_token),
        'payload': payload,
        'read_payload': read_payload,
        'acl': entries,
        'read_acl': read_entries,
    }


# --------------------------------------------------------------------------- 服务
class Win32ConsoleServiceOps:
    """注册/更新 ``AegisConsole`` 服务（与 ``AegisEngine.exe`` 共用宿主）。"""

    def configure(self, exe: Path, *, exists: bool) -> str:
        """安装或更新服务，返回 ``installed`` / ``updated``。"""
        try:
            import win32service
            import win32serviceutil
        except ImportError as exc:  # pragma: no cover
            raise ConsoleSetupError('pywin32 不可用，无法注册服务：%s' % exc) from exc
        try:
            if exists:
                win32serviceutil.ChangeServiceConfig(
                    CONSOLE_CLASS_STRING, CONSOLE_SERVICE_NAME,
                    startType=win32service.SERVICE_AUTO_START,
                    exeName=str(exe),
                    exeArgs=CONSOLE_SERVICE_ARG,
                    displayName=CONSOLE_DISPLAY_NAME,
                    description=CONSOLE_DESCRIPTION,
                )
                return 'updated'
            win32serviceutil.InstallService(
                CONSOLE_CLASS_STRING, CONSOLE_SERVICE_NAME, CONSOLE_DISPLAY_NAME,
                startType=win32service.SERVICE_AUTO_START,
                exeName=str(exe),
                exeArgs=CONSOLE_SERVICE_ARG,
                description=CONSOLE_DESCRIPTION,
            )
            return 'installed'
        except Exception as exc:
            raise ConsoleSetupError('注册服务 %s 失败：%s' % (CONSOLE_SERVICE_NAME, exc)) from exc

    def binary_path(self) -> str:
        """读取 BINARY_PATH_NAME（验收证据，不参与逻辑）。"""
        try:
            import win32service
        except ImportError:  # pragma: no cover
            return ''
        scm = None
        handle = None
        try:
            scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
            handle = win32service.OpenService(scm, CONSOLE_SERVICE_NAME,
                                              win32service.SERVICE_QUERY_CONFIG)
            return str(win32service.QueryServiceConfig(handle)[3])
        except Exception:  # 只用于证据，失败返回空串
            return ''
        finally:
            if handle is not None:
                try:
                    win32service.CloseServiceHandle(handle)
                except Exception:
                    pass
            if scm is not None:
                try:
                    win32service.CloseServiceHandle(scm)
                except Exception:
                    pass


@dataclass
class ConsoleSetupResult:
    """控制台安装/卸载结果（可直接 JSON 化，**不含令牌**）。"""

    ok: bool = False
    token_path: str = ''
    read_token_path: str = ''
    token_created: bool = False
    token_fingerprint: str = ''
    acl: str = ''
    service_state: str = ''
    binary_path_name: str = ''
    steps: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def step(self, name: str, ok: bool, detail: str) -> bool:
        """追加一步结果；失败时同时记入 ``errors``。"""
        self.steps.append({'name': name, 'ok': bool(ok), 'detail': detail})
        if not ok:
            self.errors.append('%s：%s' % (name, detail))
        return ok

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {
            'ok': self.ok,
            'token_path': self.token_path,
            'read_token_path': self.read_token_path,
            'token_created': self.token_created,
            'token_fingerprint': self.token_fingerprint,
            'acl': self.acl,
            'service_state': self.service_state,
            'binary_path_name': self.binary_path_name,
            'steps': list(self.steps),
            'errors': list(self.errors),
        }


def _query_state(backend: Any, name: str) -> str:
    """查询服务状态（后端可能没有该方法时返回 unknown）。"""
    try:
        return str(backend.query_state(name))
    except Exception:
        return 'unknown'


def install_console(layout: Layout, *, exe: Path, version: str = '',
                    install_root: Optional[Path | str] = None, start: bool = True,
                    backend: Optional[Any] = None, acl_backend: Optional[Any] = None,
                    service_ops: Optional[Any] = None,
                    logger: Any = None) -> ConsoleSetupResult:
    """安装编排：令牌 → ACL → 注册/更新服务 → 恢复动作 → 启动 → 复核。

    幂等：重复执行复用同一枚令牌，只更新 SCM 配置（不删除重建）。
    """
    result = ConsoleSetupResult()
    impl = backend or Pywin32Backend()
    ops = service_ops or Win32ConsoleServiceOps()
    try:
        token_info = ensure_console_config(
            layout, install_root=install_root, version=version,
            acl_backend=acl_backend, logger=logger)
    except ConsoleSetupError as exc:
        result.step('token', False, '令牌下发失败：%s' % exc)
        result.ok = False
        return result
    result.token_path = token_info['path']
    result.read_token_path = token_info.get('read_path', '')
    result.token_created = bool(token_info['created'])
    result.token_fingerprint = token_info['fingerprint']
    result.acl = describe_acl(token_info['acl'])
    result.step('token', True, '令牌已落盘：管理 %s（新建=%s，指纹 %s，ACL %s）；只读 %s'
                % (result.token_path, result.token_created,
                   result.token_fingerprint, result.acl, result.read_token_path))

    exists = False
    try:
        exists = bool(impl.exists(CONSOLE_SERVICE_NAME))
        action = ops.configure(Path(exe), exists=exists)
    except (ConsoleSetupError, ServiceError) as exc:
        result.step('service-register', False, '注册服务失败：%s' % exc)
        result.ok = False
        return result
    result.binary_path_name = str(getattr(ops, 'binary_path', lambda: '')() or '')
    result.step('service-register', True, '%s %s（BINARY_PATH_NAME=%s）'
                % (CONSOLE_SERVICE_NAME, '已更新' if action == 'updated' else '已注册',
                   result.binary_path_name or '（查询失败）'))

    try:
        impl.set_recovery(CONSOLE_SERVICE_NAME)
        result.step('service-recovery', True, '失败恢复动作 5/10/30 秒，reset=86400 秒')
    except ServiceError as exc:
        result.step('service-recovery', False, '设置恢复动作失败：%s' % exc)
        result.ok = False
        return result

    if start:
        try:
            impl.start(CONSOLE_SERVICE_NAME)
        except ServiceError as exc:
            result.step('service-start', False, '启动服务失败：%s' % exc)
        else:
            state = _query_state(impl, CONSOLE_SERVICE_NAME)
            result.step('service-start', state == 'running', '启动后状态 %s' % state)
    else:
        state = _query_state(impl, CONSOLE_SERVICE_NAME)
        result.step('service-start', True, '按 --no-start 跳过启动（当前 %s）' % state)
    result.service_state = _query_state(impl, CONSOLE_SERVICE_NAME)
    verify_ok = (not result.errors) and (not start or result.service_state == 'running')
    result.step('verify', verify_ok,
                'service_state=%s binary_path_name=%s'
                % (result.service_state, result.binary_path_name or '（未知）'))
    if result.binary_path_name and 'Ops-wt' in result.binary_path_name:
        result.step('verify-worktree', False,
                    '服务路径仍指向工作副本：%s' % result.binary_path_name)
    result.ok = not result.errors
    return result


def remove_console(layout: Layout, *, backend: Optional[Any] = None,
                   logger: Any = None) -> ConsoleSetupResult:
    """卸载编排：停止并删除 ``AegisConsole``（令牌文件保留，作为数据/证据）。"""
    del layout  # 卸载不依赖布局；保留参数以便与 install_console 对称
    result = ConsoleSetupResult()
    impl = backend or Pywin32Backend()
    if not impl.exists(CONSOLE_SERVICE_NAME):
        result.service_state = 'missing'
        result.step('service-stop', True, '服务不存在，无需停止')
        result.step('service-delete', True, '服务不存在（sc query 会报 1060）')
        result.ok = True
        return result
    try:
        impl.delete(CONSOLE_SERVICE_NAME)
    except ServiceError as exc:
        result.step('service-delete', False, '删除服务失败：%s' % exc)
        result.ok = False
        return result
    state = _query_state(impl, CONSOLE_SERVICE_NAME)
    result.service_state = state
    result.step('service-stop', True, '服务已停止并删除')
    result.step('service-delete', state == 'missing', '删除后状态 %s' % state)
    result.ok = state == 'missing'
    if logger is not None:
        logger.info('服务 %s 已删除（状态 %s）', CONSOLE_SERVICE_NAME, state)
    return result
