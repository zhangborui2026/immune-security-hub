# -*- coding: utf-8 -*-
"""AegisConsole 的机读配置契约（安装器写、服务读、桌面端读）。

为什么要单独一个文件
====================

S11 之前，控制台令牌只能靠环境变量 / 命令行传给 Electron，安装包装完后没人知道
令牌是什么，桌面端只能显示「控制台不可用」。S11 把令牌落成**机读文件**：

    %ProgramData%\\Aegis-Immune\\console.json

三方的分工写死在这里，避免「服务读 A、桌面端读 B」的经典错位：

* **安装器**（``installer/console.py``）：生成随机令牌、原子写入、设置 ACL；
* **服务**（``service/console_service.py``）：读令牌并把它注入 ``web/console.py``
  的 ``TOKEN`` 全局（**不走 URL、不进日志**）；
* **桌面端**（``desktop/src/console-client.js``）：读同一个文件，把令牌放进
  ``X-Aegis-Token`` 请求头。

令牌的信任边界（必须如实理解）
==============================

``console.json`` 是**管理令牌**：ACL 为 SYSTEM / Administrators 完全控制，
Users 无任何 ACE；``console-read.json`` 是**只读令牌**：Users 可读，但服务端
只允许 GET/HEAD。普通用户无法驱动 SYSTEM 服务的写操作；管理员启动的桌面端
才读取管理令牌。令牌防的是本机网页、远程来源、没有令牌的低权限进程在用户
不知情时读写接口，**不是**跨用户隔离，真正的边界仍是 Windows 账户/登录边界。

文件里还有 ``host`` / ``port`` / ``api`` 等字段：它们是给人和桌面端看的**记录**；
服务端强制使用 :data:`CONSOLE_HOST` / :data:`CONSOLE_PORT`，文件被改动也不会
静默换端口（Electron 写死了 8808 约定）。:func:`load_console_config` 对不一致的
host/port 会**明确报错**而不是悄悄接受。
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from .paths import Layout

#: 控制台只监听回环地址（硬性要求：不能是 0.0.0.0）。
CONSOLE_HOST = '127.0.0.1'
#: 控制台端口（Electron 端写死 8808，服务端不得静默换端口）。
CONSOLE_PORT = 8808
#: 机读配置/令牌文件名（位于 ``%ProgramData%\\Aegis-Immune``）。
CONSOLE_CONFIG_NAME = 'console.json'
#: 只读令牌文件名（Users 可读；只能 GET，不能写）。
CONSOLE_READ_CONFIG_NAME = 'console-read.json'
#: 控制台自己的数据目录名（``/api/status`` 的 ``_status.json``、导出报告）。
CONSOLE_DATA_DIR_NAME = 'console-data'
#: API 版本（对应 Server 头 ``AegisConsole/2.0``；Electron 期望 2.x）。
CONSOLE_API = 'AegisConsole/2.0'
#: 文件 schema 版本。
CONSOLE_SCHEMA = 1
#: 令牌来源覆盖环境变量（仅供开发/演练；安装后的服务只认文件）。
CONSOLE_TOKEN_FILE_ENV = 'AEGIS_CONSOLE_TOKEN_FILE'  # noqa: S105 - 环境变量名，非密钥字面量
#: 数据目录/布局覆盖（与 service.paths 的 AEGIS_HOME 不冲突）。
CONSOLE_OPS_ROOT_ENV = 'AEGIS_OPS_ROOT'
#: v1 生产目录：只读参考，**绝不写入**。
V1_OPS_ROOT = Path(r'C:\Ops')
#: 令牌最小长度（``secrets.token_urlsafe(32)`` 为 43 字符）。
MIN_TOKEN_LENGTH = 24


class ConsoleConfigError(RuntimeError):
    """``console.json`` 缺失/损坏/字段越界。"""


def console_config_path(layout: Layout, override: Optional[str] = None) -> Path:
    """返回令牌文件路径。

    :param layout: 安装布局（默认 ``%ProgramData%\\Aegis-Immune\\console.json``）
    :param override: 显式路径（测试/排障）
    """
    if override:
        return Path(override)
    env = os.environ.get(CONSOLE_TOKEN_FILE_ENV)
    if env:
        return Path(env)
    return layout.home / CONSOLE_CONFIG_NAME


def console_read_config_path(layout: Layout, override: Optional[str] = None) -> Path:
    """只读令牌文件路径（默认 ``%ProgramData%\\Aegis-Immune\\console-read.json``）。"""
    if override:
        return Path(override)
    env = os.environ.get('AEGIS_CONSOLE_READ_TOKEN_FILE')
    if env:
        return Path(env)
    return layout.home / CONSOLE_READ_CONFIG_NAME


def console_data_dir(layout: Layout) -> Path:
    """控制台自己的数据目录（不写 v1 的 ``C:\\Ops\\web\\data``）。"""
    return layout.home / CONSOLE_DATA_DIR_NAME


def default_ops_root(install_root: Optional[Path | str] = None) -> str:
    """控制台的 ``--ops-root`` 默认值。

    优先 ``AEGIS_OPS_ROOT``；其次本机存在 v1 的 ``C:\\Ops\\computer`` 时沿用它
    （**只读**：状态/白名单读取，写操作另说）；否则回落到安装目录。干净机器上
    ``opsFound=false`` 只会让页面显示「未连接」横幅，主机名/进程数/计划任务等
    真实数据仍照常返回。
    """
    env = os.environ.get(CONSOLE_OPS_ROOT_ENV)
    if env:
        return str(env)
    if (V1_OPS_ROOT / 'computer').is_dir():
        return str(V1_OPS_ROOT)
    if install_root:
        return str(install_root)
    return str(V1_OPS_ROOT)


@dataclass(frozen=True)
class ConsoleConfig:
    """控制台运行配置（不含任何日志输出路径，避免误把令牌写进日志）。"""

    token: str
    ops_root: str
    data_dir: str
    read_token: str = ''
    host: str = CONSOLE_HOST
    port: int = CONSOLE_PORT
    api: str = CONSOLE_API
    created_at: str = ''
    updated_at: str = ''
    source: str = 'file'

    def to_dict(self, *, include_token: bool = True) -> Dict[str, Any]:
        """转成可 JSON 化的字典（``include_token=False`` 用于日志/报告）。"""
        data: Dict[str, Any] = {
            'schema': CONSOLE_SCHEMA,
            'product': 'Aegis-Immune',
            'service': 'AegisConsole',
            'host': self.host,
            'port': self.port,
            'api': self.api,
            'ops_root': self.ops_root,
            'data_dir': self.data_dir,
            'created_at': self.created_at,
            'updated_at': self.updated_at,
        }
        if include_token:
            data['token'] = self.token
        return data

    def redacted(self) -> Dict[str, Any]:
        """用于日志/安装报告的脱敏视图。"""
        return self.to_dict(include_token=False)

    @classmethod
    def from_dict(cls, data: Any, *, source: str = 'file') -> ConsoleConfig:
        """严格解析并校验字段（越界即报错，不静默纠正）。"""
        if not isinstance(data, dict):
            raise ConsoleConfigError('console.json 顶层必须是对象')
        token = str(data.get('token') or '').strip()
        if len(token) < MIN_TOKEN_LENGTH:
            raise ConsoleConfigError('令牌缺失或过短（< %d 字符）' % MIN_TOKEN_LENGTH)
        host = str(data.get('host') or CONSOLE_HOST).strip()
        if host not in (CONSOLE_HOST, 'localhost', '::1'):
            raise ConsoleConfigError('console.json 的 host 必须是回环地址，实际 %r' % host)
        try:
            port = int(data.get('port', CONSOLE_PORT))
        except (TypeError, ValueError) as exc:
            raise ConsoleConfigError('console.json 的 port 非法：%r' % (data.get('port'),)) from exc
        if port != CONSOLE_PORT:
            raise ConsoleConfigError(
                'console.json 的 port=%d 与约定 %d 不一致：服务端不静默换端口，'
                '请重新安装或修正该文件' % (port, CONSOLE_PORT))
        api = str(data.get('api') or CONSOLE_API).strip()
        if not api.lower().startswith('aegisconsole/2.'):
            raise ConsoleConfigError('console.json 的 api 必须是 AegisConsole/2.x，实际 %r' % api)
        ops_root = str(data.get('ops_root') or '').strip()
        data_dir = str(data.get('data_dir') or '').strip()
        return cls(
            token=token, ops_root=ops_root, data_dir=data_dir,
            host=host, port=port, api=api,
            created_at=str(data.get('created_at') or ''),
            updated_at=str(data.get('updated_at') or ''),
            source=source,
        )


def load_console_config(path: Path | str) -> ConsoleConfig:
    """读取并校验 ``console.json``。

    :raises ConsoleConfigError: 文件不存在、不是合法 JSON、字段越界
    """
    target = Path(path)
    try:
        raw = target.read_text(encoding='utf-8')
    except FileNotFoundError as exc:
        raise ConsoleConfigError('控制台配置文件不存在：%s' % target) from exc
    except OSError as exc:
        raise ConsoleConfigError('控制台配置文件不可读：%s（%s）' % (target, exc)) from exc
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ConsoleConfigError('控制台配置文件不是合法 JSON：%s' % target) from exc
    return ConsoleConfig.from_dict(data)


def token_from_environment() -> str:
    """开发/演练用：从环境变量取令牌（服务不依赖它）。"""
    return str(os.environ.get('AEGIS_CONSOLE_TOKEN', '') or '').strip()
