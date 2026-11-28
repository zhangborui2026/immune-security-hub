# -*- coding: utf-8 -*-
"""计划任务工具：**只处理本体系自己的任务**（``AegisV2*`` 前缀）。

为什么单独一个模块：v1 生产环境里有 ``Aegis*`` 计划任务在跑，任何「批量清理
计划任务」的代码都是事故源。这里的规则写死：

* 只枚举/删除 ``AegisV2`` 前缀的任务（本体系命名空间）；
* 其他任何任务（包括 v1 的 ``AegisGuardian`` 等）**一律不碰**，连查询都不用
  ``Aegis*`` 通配；
* **运行路径零外部脚本宿主（任务书 C2）**：枚举与删除全部走 ``schtasks.exe``
  参数数组（``shell=False``），不拼命令字符串、不启动任何脚本宿主。

``schtasks /query /fo csv /nh`` 的两个坑（S6 已踩过一次）：

1. 首列是**任务计划程序路径**，带前导反斜杠（如 ``"\\AegisV2S6Probe"``）；
   前缀判断前必须 ``lstrip('\\')``，删除时回传去掉前导反斜杠的相对路径。
2. 输出是**本地化**的（中文系统的列名/状态是中文）。这里**不依赖列名**，
   只按 CSV 的**字段位置**取第 1 列（任务名）；``/nh`` 已去掉表头。
3. 输出字节按**来源**解码：``schtasks.exe`` 是原生命令，中文系统按 OEM
   （cp936）写 stdout。解码顺序照抄 ``adapters/windows/civ.py::decode_output``：
   UTF-8 strict → OEM/locale → UTF-8 + replace，绝不用 ``errors='ignore'``。
4. ``schtasks /delete`` 对不存在的任务返回非零 + 本地化错误。这里不猜错误文案，
   而是用一次只读查询复核：查不到即视为「本来就没有」，按幂等成功返回。

本模块**不创建**产品的自启动任务（硬性约束 3）；唯一的创建入口是
:mod:`installer.probe_session0` 里的 R2 探针任务，用后立即删除。
"""
from __future__ import annotations

import csv
import locale
import os
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

#: 本体系计划任务的命名前缀（严禁写成 ``Aegis``，那会命中 v1 生产任务）。
OWN_TASK_PREFIX = 'AegisV2'

#: 系统自带工具，按 PATH 短名调用（与 S6 打包/卸载路径保持一致即可）。
_SCHTASKS = 'schtasks.exe'
#: 枚举：``/nh`` 去表头；不要加 ``/v``（列更多且更慢，且仍只用第 1 列）。
_LIST_ARGS = (_SCHTASKS, '/query', '/fo', 'csv', '/nh')


@dataclass(frozen=True)
class TaskAction:
    """计划任务操作结果。"""

    name: str
    action: str
    ok: bool
    detail: str = ''

    def to_dict(self) -> Dict[str, object]:
        """转成可 JSON 化的字典。"""
        return {'name': self.name, 'action': self.action, 'ok': self.ok,
                'detail': self.detail}


def _native_encoding() -> str:
    """原生命令写 stdout 时用的代码页：Windows 是 OEM（中文系统 cp936）。"""
    if os.name == 'nt':
        return 'oem'
    return locale.getpreferredencoding(False)


def decode_output(raw: bytes | bytearray | memoryview | str | None) -> str:
    """把子进程输出解成文本：按来源、按顺序尝试，不假设单一编码。

    1. ``utf-8``（strict）—— 现代 Windows 上部分原生工具也会写 UTF-8；
    2. 控制台代码页（``oem``；非 Windows 用 ``locale``）—— 中文系统是 cp936；
    3. ``utf-8`` + ``replace`` —— 两种都解不开的真乱字节，留 U+FFFD 而不是吞掉。

    与 ``adapters/windows/civ.py::decode_output`` 同策略；这里自带一份是为了
    安装器不依赖采集适配层（安装期适配层未必可用）。
    """
    if raw is None:
        return ''
    if isinstance(raw, str):
        return raw
    data = bytes(raw)
    if not data:
        return ''
    for encoding in ('utf-8', _native_encoding()):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode('utf-8', 'replace')


def _run(args: Sequence[str], timeout: float = 60.0,
         env_extra: Optional[Dict[str, str]] = None,
         runner=None) -> subprocess.CompletedProcess:
    """执行命令（参数数组、传入环境变量、无 shell）。

    真实执行时**不传** ``text=True``：单一 ``encoding`` 必然解坏一端（``schtasks``
    按 OEM 写、部分工具按 UTF-8 写），所以取原始字节后交给 :func:`decode_output`。

    注入 ``runner`` 时按 ``runner(args, env=env_extra)`` 调用，便于单测断言
    「到底把哪些参数传给了 schtasks」，而不需要真的改本机计划任务。
    """
    if runner is not None:
        return runner(list(args), env=env_extra)
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(list(args), capture_output=True, timeout=timeout, check=False,
                          env=env,
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    return subprocess.CompletedProcess(
        proc.args, proc.returncode,
        decode_output(proc.stdout), decode_output(proc.stderr))


def _parse_task_names(text: str, prefix: str) -> List[str]:
    """从 ``schtasks /fo csv /nh`` 输出里取任务名（按字段位置，不认列名）。

    返回值为**去掉前导反斜杠**的相对路径（``\\AegisV2Foo`` → ``AegisV2Foo``），
    既满足调用方「名字以 ``AegisV2`` 开头」的既有契约，也能直接回传给
    ``schtasks /delete /tn``。去重保持首次出现顺序。
    """
    names: List[str] = []
    for raw_line in (text or '').splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            row = next(csv.reader([line]))
        except csv.Error:
            continue
        if not row:
            continue
        relative = row[0].strip().lstrip('\\')
        if relative.startswith(prefix) and relative not in names:
            names.append(relative)
    return names


def list_own_tasks(*, runner=None, prefix: str = OWN_TASK_PREFIX) -> List[str]:
    """列出本体系自己的计划任务名（相对路径，无前导 ``\\``）。

    :raises RuntimeError: ``schtasks`` 执行失败（不静默返回空）
    """
    proc = _run(_LIST_ARGS, runner=runner)
    if proc.returncode != 0:
        raise RuntimeError('枚举计划任务失败（rc=%d）：%s' % (
            proc.returncode, (proc.stderr or proc.stdout or '').strip()))
    return _parse_task_names(proc.stdout or '', prefix)


def _task_still_exists(name: str, *, runner=None) -> Optional[bool]:
    """只读复核任务是否还在：``True``/``False``；查询失败返回 ``None``（未知）。"""
    try:
        return name in list_own_tasks(runner=runner)
    except (RuntimeError, OSError, subprocess.SubprocessError):
        return None


def delete_own_task(name: str, *, runner=None) -> TaskAction:
    """删除一个本体系计划任务（名字必须带 ``AegisV2`` 前缀）。

    幂等：``schtasks /delete`` 对不存在的任务返回非零 + 本地化错误；此时用一次
    只读查询复核，确认查不到即按「本来就没有」成功处理，不因本地化文案崩溃。

    :raises ValueError: 名字不在本体系命名空间内（防误删 v1 任务）
    """
    if not name.startswith(OWN_TASK_PREFIX):
        raise ValueError('拒绝删除非本体系计划任务：%s' % name)
    proc = _run([_SCHTASKS, '/delete', '/tn', name, '/f'], runner=runner)
    if proc.returncode == 0:
        return TaskAction(name=name, action='delete', ok=True)
    detail = (proc.stderr or proc.stdout or '').strip()
    if _task_still_exists(name, runner=runner) is False:
        return TaskAction(name=name, action='delete', ok=True,
                          detail='任务本来就不存在（schtasks rc=%d）：%s'
                                 % (proc.returncode, detail))
    return TaskAction(name=name, action='delete', ok=False, detail=detail)


def cleanup_own_tasks(*, runner=None, prefix: str = OWN_TASK_PREFIX) -> List[TaskAction]:
    """删除全部本体系计划任务（幂等）。

    :raises RuntimeError: 枚举失败
    """
    actions: List[TaskAction] = []
    for name in list_own_tasks(runner=runner, prefix=prefix):
        actions.append(delete_own_task(name, runner=runner))
    return actions
