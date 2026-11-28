"""规则引擎（平台无关子集）。

**语义以 PowerShell 侧 `computer/Sysmon-Collector.ps1` 的规则表为准**——
本文件逐条镜像 R1/R2/R3/R6/R16 的判定条件（正则、名单、端口集合），
由 `tools/Compare-Adapters.ps1` 用同一批真实事件做双跑对比验证（R17 等 Windows 专属规则不在此）。

约定：PS 侧的 `CmdScan` = 完整 CommandLine（2026-11-28 起不再截断 400 字符），这里保持一致。
"""
from __future__ import annotations

import re
from typing import Iterable, List

from .models import (
    EVENT_NETWORK_CONNECT,
    EVENT_PROCESS_CREATE,
    EVENT_REGISTRY_WRITE,
    Alert,
    Event,
)

RULES = [
    ('R1', '可疑父进程派生脚本解释器', 'high', 'T1059.001 / T1566'),
    ('R2', '编码或混淆的命令行', 'high', 'T1059.001 / T1027'),
    ('R3', '下载执行或外联工具', 'high', 'T1105 / T1071'),
    ('R6', '非常规端口外联', 'medium', 'T1041 / T1571'),
    ('R16', '注册表自启动写入', 'high', 'T1547.001'),
]
PORTABLE_RULES = RULES

# ---- R1：与 PowerShell 版完全一致的父/子进程名单 ----
R1_BAD_PARENTS = ('winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe',
                  'wscript.exe', 'cscript.exe', 'mshta.exe', 'acrord32.exe')
R1_BAD_CHILDREN = ('powershell.exe', 'pwsh.exe', 'cmd.exe', 'mshta.exe',
                   'wscript.exe', 'cscript.exe', 'rundll32.exe', 'regsvr32.exe')

# ---- R2：编码/隐藏窗口/动态执行 ----
R2_RE = re.compile(r'(?i)(-enc(odedcommand)?\s|FromBase64String|IEX\s*\(|Invoke-Expression'
                   r'|-w\s+hidden|-windowstyle\s+hidden|::Load\()')

# ---- R3：下载/外联工具 ----
R3_RE = re.compile(r'(?i)(DownloadString|DownloadFile|Net\.WebClient|certutil.*-urlcache'
                   r'|bitsadmin|Invoke-WebRequest.*-out|(curl|wget)(\.exe)?\b.*\shttps?://)')

# ---- R6：非常规端口（与 PowerShell 版一致） ----
R6_PORTS = {22, 23, 445, 3389, 4444, 5555, 6379, 9200, 11211}
R6_IMAGE_EXCLUDE = re.compile(r'(?i)(system|svchost|lsass|services\.exe)')

# ---- R16：注册表自启动（与 Get-R16Pattern() 等价的四类位置） ----
# PS 侧是一个大正则；这里拆成四条独立正则，避免跨语言转义歧义，语义一一对应：
#   ① \CurrentVersion\Run(Once)?\      ② \Winlogon\(Shell|Userinit|Notify)(边界)
#   ③ \(Explorer\Run|Policies\Explorer\Run)\   ④ \Image File Execution Options\<name>\Debugger
R16_PATTERNS = [
    re.compile(r'(?i)\\CurrentVersion\\Run(Once)?\\'),
    re.compile(r'(?i)\\Winlogon\\(Shell|Userinit|Notify)(?=$|\\)'),
    re.compile(r'(?i)\\(Explorer\\Run|Policies\\Explorer\\Run)\\'),
    re.compile(r'(?i)\\Image File Execution Options\\[^\\]+\\Debugger'),
]


def match_r16(target: str) -> bool:
    return any(p.search(target or '') for p in R16_PATTERNS)


def _meta(rule_id: str):
    for r in RULES:
        if r[0] == rule_id:
            return r
    raise KeyError(rule_id)


def _cmd_scan(ev: Event) -> str:
    """使用完整 CommandLine 做规则判定（与 PS 侧一致，P0：不再截断 400 字符）。"""
    return ev.command_line or ''


def _mk(rule_id: str, ev: Event, target: str = '', detail: str = '') -> Alert:
    rid, name, level, tech = _meta(rule_id)
    return Alert(rule=rid, rule_name=name, level=level, technique=tech,
                 host=ev.host, os=ev.os,
                 image=ev.image, parent=ev.parent_image, cmdline=ev.command_line,
                 target=target, detail=detail, pid=ev.process.pid)


def _basename_lower(path: str) -> str:
    return (path or '').replace('\\', '/').split('/')[-1].lower()


def evaluate(ev: Event) -> List[Alert]:
    """对单个标准事件跑可移植规则，返回命中的告警列表。"""
    alerts: List[Alert] = []

    # R1：父进程名单 × 子进程名单（EndsWith，大小写不敏感）
    if ev.event_type == EVENT_PROCESS_CREATE:
        parent = (ev.parent_image or '').lower()
        child = (ev.image or '').lower()
        if parent and child:
            bad_p = any(parent.endswith(p) for p in R1_BAD_PARENTS)
            bad_c = any(child.endswith(c) for c in R1_BAD_CHILDREN)
            if bad_p and bad_c:
                alerts.append(_mk('R1', ev, target=ev.image,
                                  detail='父进程 %s 派生脚本宿主 %s'
                                         % (_basename_lower(ev.parent_image), _basename_lower(ev.image))))

    # R2：CmdScan 命中编码/隐藏/动态执行
    scan = _cmd_scan(ev)
    if scan and R2_RE.search(scan):
        alerts.append(_mk('R2', ev, target=ev.image,
                          detail='命令行包含编码、隐藏窗口或动态执行特征'))

    # R3：CmdScan 命中下载/外联工具
    if scan and R3_RE.search(scan):
        alerts.append(_mk('R3', ev, target=ev.image,
                          detail='命令行包含远程下载或落地特征'))

    # R6：非常规端口外联（排除系统进程）
    if ev.event_type == EVENT_NETWORK_CONNECT:
        try:
            port = int(ev.target.get('port') or 0)
        except (TypeError, ValueError):
            port = 0
        if port:
            img = (ev.image or '').lower()
            if not R6_IMAGE_EXCLUDE.search(img) and port in R6_PORTS:
                dest = '%s:%s' % (ev.target.get('host', ''), port)
                alerts.append(_mk('R6', ev, target=dest,
                                  detail='非系统进程连接 ' + dest))

    # R16：注册表自启动写入
    if ev.event_type == EVENT_REGISTRY_WRITE:
        tgt = str(ev.target.get('path') or ev.target.get('key') or '')
        if tgt and match_r16(tgt):
            alerts.append(_mk('R16', ev, target=tgt,
                              detail='注册表自启动项被写入：' + tgt))

    return alerts


def evaluate_all(events: Iterable[Event]) -> List[Alert]:
    out: List[Alert] = []
    for ev in events:
        out.extend(evaluate(ev))
    return out
