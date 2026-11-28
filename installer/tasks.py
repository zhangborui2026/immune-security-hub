# -*- coding: utf-8 -*-
"""计划任务工具：**只处理本体系自己的任务**（``AegisV2*`` 前缀）。

为什么单独一个模块：v1 生产环境里有 ``Aegis*`` 计划任务在跑，任何「批量清理
计划任务」的代码都是事故源。这里的规则写死：

* 只枚举/删除 ``AegisV2`` 前缀的任务（本体系命名空间）；
* 其他任何任务（包括 v1 的 ``AegisGuardian`` 等）**一律不碰**，连查询都不用
  ``Aegis*`` 通配；
* 为避免中文/本地化输出解析失败，枚举与删除走 ``Get-ScheduledTask``，并通过
  环境变量传参（不把任务名拼进命令字符串）。

本模块**不创建**产品的自启动任务（硬性约束 3）；唯一的创建入口是
:mod:`installer.probe_session0` 里的 R2 探针任务，用后立即删除。
"""
from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

#: 本体系计划任务的命名前缀（严禁写成 ``Aegis``，那会命中 v1 生产任务）。
OWN_TASK_PREFIX = 'AegisV2'

#: 枚举脚本（任务名前缀来自环境变量，避免字符串拼接注入）。
_LIST_SCRIPT = (
    '$prefix = $env:AEGIS_TASK_PREFIX; '
    'Get-ScheduledTask -ErrorAction SilentlyContinue | '
    'Where-Object { $_.TaskName -like ($prefix + "*") } | '
    'Select-Object -ExpandProperty TaskName'
)
#: 删除脚本（任务名来自环境变量）。
_DELETE_SCRIPT = (
    '$name = $env:AEGIS_TASK_NAME; '
    'Get-ScheduledTask -TaskName $name -ErrorAction Stop | '
    'Unregister-ScheduledTask -Confirm:$false'
)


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


def _run(args: Sequence[str], timeout: float = 60.0,
         env_extra: Optional[Dict[str, str]] = None,
         runner=None) -> subprocess.CompletedProcess:
    """执行命令（参数数组、传入环境变量、无 shell）。

    注入 ``runner`` 时按 ``runner(args, env=env_extra)`` 调用，便于单测断言
    「到底把哪个任务名传给了 PowerShell」，而不需要真的执行计划任务。
    """
    if runner is not None:
        return runner(list(args), env=env_extra)
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(list(args), capture_output=True, text=True, encoding='utf-8',
                          errors='replace', timeout=timeout, check=False, env=env,
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))


def list_own_tasks(*, runner=None, prefix: str = OWN_TASK_PREFIX) -> List[str]:
    """列出本体系自己的计划任务名。

    :raises RuntimeError: PowerShell 执行失败（不静默返回空）
    """
    proc = _run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', _LIST_SCRIPT],
                env_extra={'AEGIS_TASK_PREFIX': prefix}, runner=runner)
    if proc.returncode != 0:
        raise RuntimeError('枚举计划任务失败（rc=%d）：%s' % (
            proc.returncode, (proc.stderr or proc.stdout).strip()))
    names = [line.strip() for line in (proc.stdout or '').splitlines() if line.strip()]
    return [name for name in names if name.startswith(prefix)]


def delete_own_task(name: str, *, runner=None) -> TaskAction:
    """删除一个本体系计划任务（名字必须带 ``AegisV2`` 前缀）。

    :raises ValueError: 名字不在本体系命名空间内（防误删 v1 任务）
    """
    if not name.startswith(OWN_TASK_PREFIX):
        raise ValueError('拒绝删除非本体系计划任务：%s' % name)
    proc = _run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                 _DELETE_SCRIPT], env_extra={'AEGIS_TASK_NAME': name}, runner=runner)
    ok = proc.returncode == 0
    detail = '' if ok else (proc.stderr or proc.stdout).strip()
    return TaskAction(name=name, action='delete', ok=ok, detail=detail)


def cleanup_own_tasks(*, runner=None, prefix: str = OWN_TASK_PREFIX) -> List[TaskAction]:
    """删除全部本体系计划任务（幂等）。

    :raises RuntimeError: 枚举失败
    """
    actions: List[TaskAction] = []
    for name in list_own_tasks(runner=runner, prefix=prefix):
        actions.append(delete_own_task(name, runner=runner))
    return actions
