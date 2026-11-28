# -*- coding: utf-8 -*-
"""告警记录与落盘（JSONL，追加写，逐行 flush）。

为什么单独一个模块：告警是产品的输出契约。UI、AI-CAP 回执、外部 SIEM 都按
这里的字段读，**字段一旦改变就是破坏性变更**，需要升 ``schema`` 版本。

两类记录（``kind`` 区分，同一文件、同一行格式）：

* ``detection`` —— 19 条规则的命中（来自 ``core.rules_win``）；
* ``selfheal``  —— 自愈动作（配置回滚、Sysmon 配置异常、服务拉起）。

每条记录都带 ``session_id``：服务在 Session 0 运行，锁定/无人登录时该值仍为
0，这是「Session 0 仍产生告警」的机器可读证据。
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

#: 告警记录结构版本。
ALERT_SCHEMA = 'aegis-alert/v1'

#: 记录类别。
KIND_DETECTION = 'detection'
KIND_SELFHEAL = 'selfheal'


class AlertSinkError(RuntimeError):
    """告警落盘失败（磁盘满/权限/路径失效）。调用方必须记录，不能静默。"""


@dataclass(frozen=True)
class Alert:
    """一条告警记录。

    :param kind: ``detection`` / ``selfheal``
    :param time: 本地时间 ``yyyy-MM-ddTHH:mm:ss``
    :param source: 生产者标识（固定 ``aegis-engine``，便于与 v1 记录区分）
    :param session_id: 产生该记录的进程所在会话（服务为 0；拿不到为 -1）
    :param pid: 进程号
    :param rule: 规则 id（``detection`` 才有）
    :param rule_name: 规则名
    :param level: 级别（high/medium/low，来自 ``core.rules_win`` 规则表）
    :param technique: ATT&CK 编号
    :param detail: 人类可读说明
    :param event_id: Sysmon 事件 ID
    :param record_id: 事件日志 ``EventRecordID``
    :param image: 主体进程镜像路径
    :param command_line: 展示用命令行（600 字符截断，与 v1 一致）
    :param user: 事件里的账户
    :param action: ``selfheal`` 的动作名
    """

    kind: str = KIND_DETECTION
    time: str = ''
    source: str = 'aegis-engine'
    session_id: int = -1
    pid: int = 0
    rule: str = ''
    rule_name: str = ''
    level: str = ''
    technique: str = ''
    detail: str = ''
    event_id: int = 0
    record_id: int = 0
    image: str = ''
    command_line: str = ''
    user: str = ''
    action: str = ''
    schema: str = ALERT_SCHEMA

    def to_dict(self) -> Dict[str, Any]:
        """输出固定字段顺序的字典（落盘格式）。"""
        return asdict(self)


def now_text(moment: Optional[datetime] = None) -> str:
    """本地时间文本 ``yyyy-MM-ddTHH:mm:ss``。"""
    return (moment or datetime.now()).strftime('%Y-%m-%dT%H:%M:%S')


def process_session_id(pid: Optional[int] = None) -> int:
    """返回进程所在会话号；拿不到时返回 -1。

    用 ``kernel32!ProcessIdToSessionId``（ctypes，零依赖）。服务进程在 Session 0，
    这条值是「无人登录仍有告警」的机器可读证据；失败时返回 -1，**绝不假装是 0**。
    """
    target = os.getpid() if pid is None else int(pid)
    try:
        import ctypes
        session = ctypes.c_uint32(0xFFFFFFFF)
        if not ctypes.windll.kernel32.ProcessIdToSessionId(  # type: ignore[attr-defined]
                ctypes.c_uint32(target), ctypes.byref(session)):
            return -1
        value = int(session.value)
        return -1 if value == 0xFFFFFFFF else value
    except (AttributeError, OSError, ValueError):
        return -1


class AlertSink:
    """告警文件的追加写入器。

    每写一行就 ``flush``（服务可能被强杀，缓冲里的告警等于丢失）。
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def write(self, alert: Alert) -> None:
        """追加一条告警。

        :raises AlertSinkError: 目录/文件不可写
        """
        line = json.dumps(alert.to_dict(), ensure_ascii=False) + '\n'
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, 'a', encoding='utf-8') as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise AlertSinkError('告警写入失败：%s（%s）' % (self.path, exc)) from exc

    def read_all(self) -> list:
        """读取全部告警（诊断/验收用）；文件不存在返回空列表。"""
        if not self.path.exists():
            return []
        records = []
        try:
            for raw_line in self.path.read_text(encoding='utf-8').splitlines():
                line = raw_line.strip()
                if line:
                    records.append(json.loads(line))
        except (OSError, ValueError) as exc:
            raise AlertSinkError('告警文件读取失败：%s（%s）' % (self.path, exc)) from exc
        return records


@dataclass
class AlertCounters:
    """进程内告警计数（心跳与验收报告用）。

    ``suppressed`` / ``rate_limited`` 对齐 v1 ``$script:Stats`` 的
    ``suppressed`` / ``rateLimited``：前者是免疫耐受压制掉的**事件**数，
    后者是速率限制拦下的**告警**数（含首次越阈写出摘要的那一条）。
    """

    detection: int = field(default=0)
    selfheal: int = field(default=0)
    suppressed: int = field(default=0)
    rate_limited: int = field(default=0)

    def add(self, alert: Alert) -> None:
        """按类别累加。"""
        if alert.kind == KIND_SELFHEAL:
            self.selfheal += 1
        else:
            self.detection += 1

    def note_suppressed(self) -> None:
        """累加一次免疫耐受压制（整条事件被丢弃）。"""
        self.suppressed += 1

    def note_rate_limited(self) -> None:
        """累加一次速率限制命中（第 11 次及以后，含写出摘要的那一次）。"""
        self.rate_limited += 1

    def to_dict(self) -> Dict[str, int]:
        """转字典（心跳 JSON 直接内嵌）。"""
        return {
            'detection': self.detection,
            'selfheal': self.selfheal,
            'suppressed': self.suppressed,
            'rate_limited': self.rate_limited,
        }


def make_selfheal_alert(*, action: str, detail: str, session_id: int, pid: int,
                        level: str = 'warning') -> Alert:
    """构造一条自愈类告警（配置漂移 / Sysmon 异常 / 服务被拉起）。"""
    return Alert(kind=KIND_SELFHEAL, time=now_text(), session_id=session_id, pid=pid,
                 level=level, detail=detail, action=action)
