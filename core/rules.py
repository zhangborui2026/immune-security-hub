"""规则引擎（平台无关子集）。

说明：Windows 侧有 19 条规则；这里只移植"仅凭标准化事件即可判定"的部分，
以证明规则与平台解耦。适配器越丰富，可移植的规则越多——但**不追求一次全搬**。
"""
from __future__ import annotations

import re
from typing import Iterable, List, Optional

from .models import (
    Alert, Event,
    EVENT_PROCESS_CREATE, EVENT_NETWORK_CONNECT, EVENT_REGISTRY_WRITE,
)

# ---- 可移植规则清单（与 Windows 侧编号对应）----
RULE_OFFICE_SPAWNS_SHELL = ('R1', '办公软件派生脚本解释器', 'high', 'T1566.001')
RULE_ENCODED_COMMAND = ('R2', '编码/混淆命令行', 'high', 'T1059.001')
RULE_DOWNLOAD_EXEC = ('R3', '下载并执行', 'high', 'T1105')
RULE_PERSIST_REGISTRY = ('R16', '注册表自启动项被写入', 'high', 'T1547.001')
RULE_SUSPICIOUS_PORT = ('R6', '非常规端口外联', 'medium', 'T1571')

_OFFICE = re.compile(r'(?i)\\(winword|excel|powerpnt|wps|et)\.exe$|/(winword|excel|powerpnt)$')
_SHELL = re.compile(r'(?i)\\(powershell|pwsh|cmd|wscript|cscript|mshta|bash|sh)\.exe$|/(bash|sh|zsh|python3?|perl)$')
_ENCODED = re.compile(r'(?i)(-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|base64\s+-d)')
_DOWNLOAD = re.compile(r'(?i)((curl|wget|invoke-webrequest|iwr|bitsadmin|certutil)\b.*(https?://|ftp://))')
_PERSIST_TARGET = re.compile(r'(?i)(\\currentversion\\run(once)?\\|\\winlogon\\(shell|userinit|notify))')
_SUSPICIOUS_PORTS = {4444, 5555, 6666, 7777, 8888, 9200, 1337, 31337, 9001}

PORTABLE_RULES = [RULE_OFFICE_SPAWNS_SHELL, RULE_ENCODED_COMMAND,
                  RULE_DOWNLOAD_EXEC, RULE_PERSIST_REGISTRY, RULE_SUSPICIOUS_PORT]


def _mk(rule, ev: Event, target: str = '', detail: str = '') -> Alert:
    rid, name, level, tech = rule
    return Alert(
        rule=rid, rule_name=name, level=level, technique=tech,
        host=ev.host, os=ev.os,
        image=ev.image, parent=ev.parent_image, cmdline=ev.command_line,
        target=target, detail=detail, pid=ev.process.pid,
    )


def evaluate(ev: Event) -> List[Alert]:
    """对单个标准事件跑全部可移植规则，返回命中的告警列表。"""
    alerts: List[Alert] = []
    image = ev.image or ''
    parent = ev.parent_image or ''
    cmd = ev.command_line or ''

    # R1：办公软件派生 shell
    if ev.event_type == EVENT_PROCESS_CREATE and _OFFICE.search(parent) and _SHELL.search(image):
        alerts.append(_mk(RULE_OFFICE_SPAWNS_SHELL, ev, target=image,
                          detail='办公软件派生了脚本解释器：' + parent))

    # R2：编码/混淆命令行
    if ev.event_type == EVENT_PROCESS_CREATE and _ENCODED.search(cmd):
        alerts.append(_mk(RULE_ENCODED_COMMAND, ev, target=image,
                          detail='命令行含编码/隐藏执行特征'))

    # R3：下载并执行
    if ev.event_type == EVENT_PROCESS_CREATE and _DOWNLOAD.search(cmd):
        alerts.append(_mk(RULE_DOWNLOAD_EXEC, ev, target=image,
                          detail='命令行含下载行为'))

    # R16：注册表自启动项写入
    if ev.event_type == EVENT_REGISTRY_WRITE:
        tgt = str(ev.target.get('path') or ev.target.get('key') or '')
        if _PERSIST_TARGET.search(tgt):
            alerts.append(_mk(RULE_PERSIST_REGISTRY, ev, target=tgt,
                              detail='自启动项写入：' + tgt))

    # R6：非常规端口外联
    if ev.event_type == EVENT_NETWORK_CONNECT:
        try:
            port = int(ev.target.get('port') or 0)
        except (TypeError, ValueError):
            port = 0
        if port in _SUSPICIOUS_PORTS:
            alerts.append(_mk(RULE_SUSPICIOUS_PORT, ev,
                              target='%s:%s' % (ev.target.get('host', ''), port),
                              detail='非常规端口外联'))

    return alerts


def evaluate_all(events: Iterable[Event]) -> List[Alert]:
    out: List[Alert] = []
    for ev in events:
        out.extend(evaluate(ev))
    return out
