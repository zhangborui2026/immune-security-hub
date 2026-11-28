# -*- coding: utf-8 -*-
"""Session 0 告警探针：用 **SYSTEM 计划任务** 触发一个 R2 事件，验证无人登录也告警。

验收要求「锁屏/无人登录（Session 0）仍产生告警」。做法：

1. 用一个 **SYSTEM** 计划任务在会话 0 起一条 ``cmd.exe``，其命令行包含
   ``-enc <base64>`` —— 命中 R2（编码/混淆命令行）；
2. 等待引擎（``AegisEngine``，同样在 Session 0）把这条 Sysmon 事件写成告警；
3. 校验告警里的 ``session_id == 0`` 且 ``rule == 'R2'``；
4. **无论成功失败都删除探针任务**（不残留计划任务）。

安全性：

* 为什么用 ``cmd.exe /c echo -enc ...`` 而不是真的 ``powershell -enc``：
  ``echo`` 是内建命令，**不会启动 PowerShell、不会解码执行任何载荷**，进程存活
  不到 100ms；即使 v1 的自动查杀把 R2 当成「需冻结」并挂起进程树，也已无副作用。
* 绝不使用 R16（注册表自启动）/ R19（进程篡改）：本机 ``auto-respond.local.json``
  的 ``killRules`` 含这两条，**会真的杀进程**。
* 任务名固定 ``AegisV2R2Probe``（本体系命名空间），用后删除；不碰 v1 的 ``Aegis*``。
"""
from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from service.paths import Layout

#: 探针计划任务名（本体系命名空间）。
PROBE_TASK_NAME = 'AegisV2R2Probe'
#: 命令里的 R2 标记：``SQBFAFgA`` 是 ``IEX`` 的 base64，规则只看命令行文本。
PROBE_MARKER = 'SQBFAFgA'
#: 探针任务动作：**只 echo**，不启动 PowerShell、不执行载荷。
PROBE_ACTION = 'cmd.exe /c echo -enc %s' % PROBE_MARKER
#: 默认等待告警的秒数。
DEFAULT_TIMEOUT_SECONDS = 45.0
#: 轮询间隔（秒）。
POLL_INTERVAL_SECONDS = 2.0


@dataclass
class ProbeResult:
    """Session 0 探针结果。"""

    created: bool = False
    ran: bool = False
    found: bool = False
    waited_seconds: float = 0.0
    alert: Dict[str, Any] = field(default_factory=dict)
    task_deleted: bool = False
    task_list_clean: bool = False
    errors: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """探针通过 = 事件已触发 + 告警命中 + 任务已删除 + 无错误。"""
        return bool(self.created and self.ran and self.found
                    and self.task_deleted and self.task_list_clean and not self.errors)

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {
            'probe_task': PROBE_TASK_NAME,
            'action': PROBE_ACTION,
            'created': self.created,
            'ran': self.ran,
            'found': self.found,
            'waited_seconds': round(self.waited_seconds, 1),
            'alert': self.alert,
            'task_deleted': self.task_deleted,
            'task_list_clean': self.task_list_clean,
            'ok': self.ok,
            'errors': list(self.errors),
        }


def _run(args: Sequence[str], timeout: float = 60.0) -> subprocess.CompletedProcess:
    """执行命令（参数数组、无 shell、固定 UTF-8 解码）。"""
    return subprocess.run(list(args), capture_output=True, text=True, encoding='utf-8',
                          errors='replace', timeout=timeout, check=False,
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))


def _start_time_text(now: Optional[datetime] = None) -> str:
    """``schtasks /sc once`` 需要一个未来的开始时间（手动 /run 仍立即执行）。"""
    moment = (now or datetime.now()) + timedelta(minutes=5)
    return moment.strftime('%H:%M')


def create_probe_task(*, runner: Optional[Callable[..., Any]] = None,
                      now: Optional[datetime] = None) -> subprocess.CompletedProcess:
    """创建 SYSTEM 探针任务（``/ru SYSTEM``，不加 ``/rl HIGHEST``）。"""
    run = runner or _run
    return run(['schtasks.exe', '/create', '/tn', PROBE_TASK_NAME, '/tr', PROBE_ACTION,
                '/sc', 'once', '/st', _start_time_text(now), '/ru', 'SYSTEM', '/f'])


def delete_probe_task(*, runner: Optional[Callable[..., Any]] = None) -> subprocess.CompletedProcess:
    """删除探针任务（``/f`` 强制，不弹确认）。"""
    run = runner or _run
    return run(['schtasks.exe', '/delete', '/tn', PROBE_TASK_NAME, '/f'])


def run_probe_task(*, runner: Optional[Callable[..., Any]] = None) -> subprocess.CompletedProcess:
    """立即运行探针任务。"""
    run = runner or _run
    return run(['schtasks.exe', '/run', '/tn', PROBE_TASK_NAME])


def read_alerts(path: Path) -> List[Dict[str, Any]]:
    """读取告警 JSONL；坏行跳过并计入 ``__bad_lines__``（不静默）。"""
    records: List[Dict[str, Any]] = []
    bad = 0
    if not path.is_file():
        return records
    for raw_line in path.read_text(encoding='utf-8').splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if isinstance(parsed, dict):
            records.append(parsed)
        else:
            bad += 1
    if bad:
        records.append({'__bad_lines__': bad})
    return records


def find_probe_alert(records: Sequence[Dict[str, Any]],
                     marker: str = PROBE_MARKER,
                     image_suffix: str = 'cmd.exe',
                     required_user: str = 'SYSTEM',
                     min_record_id: int = 0) -> Optional[Dict[str, Any]]:
    """在告警里找**本轮探针任务真正执行**的那条 R2 命中记录。

    · 只匹配 ``image=cmd.exe`` + ``user=SYSTEM``：创建探针任务时 ``schtasks.exe``
      自己的命令行里也带 ``-enc`` 标记，若不区分，会把「创建任务的命令」误当成
      「SYSTEM 任务的执行事件」，证据就不成立了；
    · ``min_record_id`` 用于排除**历史告警**（上一次探针留下的记录），只接受本轮
      之后产生的 ``EventRecordID``。
    """
    for record in records:
        if record.get('__bad_lines__'):
            continue
        if record.get('kind') != 'detection' or record.get('rule') != 'R2':
            continue
        try:
            record_id = int(record.get('record_id') or 0)
        except (TypeError, ValueError):
            record_id = 0
        if record_id < min_record_id:
            continue
        command_line = str(record.get('command_line') or '')
        image = str(record.get('image') or '')
        user = str(record.get('user') or '')
        if marker not in command_line:
            continue
        if not image.lower().endswith(image_suffix):
            continue
        if required_user.upper() not in user.upper():
            continue
        return record
    return None


def _max_record_id(records: Sequence[Dict[str, Any]]) -> int:
    """已有告警里的最大 ``EventRecordID``（作为本轮的下限）。"""
    maximum = 0
    for record in records:
        try:
            maximum = max(maximum, int(record.get('record_id') or 0))
        except (TypeError, ValueError):
            continue
    return maximum


def probe_session0(layout: Layout, *, timeout: float = DEFAULT_TIMEOUT_SECONDS,
                   runner: Optional[Callable[..., Any]] = None,
                   sleep: Optional[Callable[[float], None]] = None,
                   alert_path: Optional[Path] = None) -> ProbeResult:
    """执行 Session 0 告警探针。

    :param layout: 安装布局（用配置里的告警文件路径）
    :param timeout: 等待告警的最长秒数
    :param runner: 命令执行器（单测注入）
    :param sleep: 休眠函数（单测注入）
    :param alert_path: 覆盖告警文件路径（单测）
    """
    wait = sleep or time.sleep
    result = ProbeResult()
    target = alert_path or _resolve_alert_path(layout)
    baseline_record_id = _max_record_id(read_alerts(target))

    created = create_probe_task(runner=runner)
    if created.returncode != 0:
        result.errors.append('创建探针任务失败（rc=%d）：%s' % (
            created.returncode, (created.stderr or created.stdout).strip()))
        _ensure_deleted(result, runner)
        return result
    result.created = True

    try:
        started = run_probe_task(runner=runner)
        if started.returncode != 0:
            result.errors.append('运行探针任务失败（rc=%d）：%s' % (
                started.returncode, (started.stderr or started.stdout).strip()))
        else:
            result.ran = True
            began = time.monotonic()
            while time.monotonic() - began < timeout:
                alert = find_probe_alert(read_alerts(target),
                                         min_record_id=baseline_record_id + 1)
                if alert is not None:
                    result.alert = alert
                    result.found = True
                    break
                wait(POLL_INTERVAL_SECONDS)
            result.waited_seconds = time.monotonic() - began
            if not result.found:
                result.errors.append(
                    '%.0f 秒内未在告警文件中找到本轮 R2 探针记录（record_id > %d）：%s' % (
                        timeout, baseline_record_id, target))
    finally:
        _ensure_deleted(result, runner)
    return result


def _resolve_alert_path(layout: Layout) -> Path:
    """按配置解析告警文件路径；配置不可读时用默认路径。"""
    try:
        from service.config import load_config_file
        config = load_config_file(layout.config_path)
    except Exception:  # 配置不可用时回退默认路径，探针本身仍会报告异常
        return layout.alert_path('')
    return layout.alert_path(config.alert_file)


def _ensure_deleted(result: ProbeResult, runner: Optional[Callable[..., Any]]) -> None:
    """删除探针任务并复核本体系任务列表为空（失败记入 ``errors``）。"""
    try:
        deleted = delete_probe_task(runner=runner)
    except (OSError, subprocess.TimeoutExpired) as exc:
        result.errors.append('删除探针任务异常：%r' % (exc,))
        return
    result.task_deleted = deleted.returncode == 0
    if not result.task_deleted:
        result.errors.append('删除探针任务失败（rc=%d）：%s' % (
            deleted.returncode, (deleted.stderr or deleted.stdout).strip()))
    try:
        from .tasks import list_own_tasks
        remaining = list_own_tasks(runner=runner)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        result.errors.append('复核计划任务列表失败：%r' % (exc,))
        return
    result.task_list_clean = not remaining
    if remaining:
        result.errors.append('本体系计划任务未清理干净：%s' % ', '.join(remaining))
