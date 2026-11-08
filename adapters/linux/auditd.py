"""auditd 日志解析：把 ``audit.log`` / ``ausearch -i`` 输出转换成 :class:`core.models.Event`。

纯标准库、纯函数、不读内核、不执行命令——因此可以在任意平台（含 Windows CI）
上验证解析逻辑；真实采集由 :class:`adapters.linux.adapter.LinuxAdapter` 负责。

支持范围
--------
* 单行格式：``type=TYPE msg=audit(<epoch>:<serial>): key=value ...``
  （可选 ``node=<主机名>`` 前缀，audit.log 在集中转发时会出现）。
* 同一 msg id（``audit(ts:serial)``）的多条记录聚合为一个事件：
  SYSCALL / EXECVE / PATH / CWD / PROCTITLE / SOCKADDR / CONNECT。
* auditd 的十六进制编码字段：裸 hex（auditd 原生）、``0x`` 前缀、
  ``ausearch -i`` 的引号形式；EXECVE 的 ``a0/a1/...`` 参数逐个解码后再拼命令行。
* ``ausearch -i`` 解释后的 ``saddr={ saddr_fam=inet laddr=... lport=... }`` 形式。

不承诺（诚实标注）
------------------
* 不还原嵌套的 ``msg='op=...'`` 子结构：保留原文即可，不影响进程/网络规则。
* IPv6 ``saddr`` 按 ``struct sockaddr_in6`` 布局尽力解析（偏移 8 取 16 字节地址），
  真实环境未在本机验证。
* 支持 auditd ``log_format=ENRICHED``：真实 ENRICHED 记录会在末尾追加
  ``ARCH=x86_64 SYSCALL=execve AUID="root" UID="root" ...`` 等解释字段，
  本解析器按 key=value 容忍这些额外大写字段（小写原字段仍为准），已用真实样例回归测试。
"""
from __future__ import annotations

import ipaddress
import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from core.models import (
    EVENT_FILE_CREATE,
    EVENT_NETWORK_CONNECT,
    EVENT_OTHER,
    EVENT_PROCESS_ACCESS,
    EVENT_PROCESS_CREATE,
    Event,
    Process,
)

# ---------------------------------------------------------------- 常量

#: 进程创建类 syscall
_EXEC_SYSCALLS = frozenset({'execve', 'execveat'})
#: 网络类 syscall（connect 是主要目标；其余为同族，避免漏报）
_CONNECT_SYSCALLS = frozenset({
    'connect', 'sendto', 'sendmsg', 'sendmmsg', 'bind', 'accept', 'accept4',
})
#: 进程访问类 syscall（对应 Event.event_type=process_access）
_PROCESS_ACCESS_SYSCALLS = frozenset({
    'ptrace', 'process_vm_readv', 'process_vm_writev',
})
#: PATH 记录的 nametype 取值（CREATE 视为"文件创建"）
_FILE_CREATE_NAMETYPES = frozenset({'CREATE'})
#: 携带 saddr 的记录类型（auparse 传统上叫 SOCKADDR；部分版本/文档写作 CONNECT）
_ADDR_RECORD_TYPES = frozenset({'SOCKADDR', 'CONNECT'})
#: 需要做十六进制解码的字符串字段
_HEX_STRING_FIELDS = frozenset({'comm', 'exe', 'name', 'key', 'cwd', 'cmd', 'acct', 'proctitle'})
#: IPv6 sockaddr 的地址偏移：sockaddr_in6 = family(2)+port(2)+flowinfo(4)+addr(16)+scope(4)
_IPV6_ADDR_OFFSET = 8

_HEXISH = re.compile(r'^[0-9A-Fa-f]+$')
_ARG_KEY = re.compile(r'^a(\d+)$')

#: 数字 syscall → 名字（x86_64 编号；aarch64 编号不同，见 docs/platforms/linux.md）
#: 真实 audit.log 里 syscall 是数字（如 execve = 59），只在 ``ausearch -i`` 里才是名字。
_NUMERIC_SYSCALL = {
    '59': 'execve', '322': 'execveat',
    '42': 'connect', '43': 'accept', '288': 'accept4',
    '44': 'sendto', '46': 'sendmsg', '307': 'sendmmsg', '49': 'bind',
    '101': 'ptrace', '310': 'process_vm_readv', '311': 'process_vm_writev',
}

#: 一条 audit 记录的头部：node= 可选、type= 可选（缺失时按 UNKNOWN 容错）
_HEADER = re.compile(
    r'^(?:node=(?P<node>\S+)\s+)?'
    r'(?:type=(?P<type>[A-Za-z0-9_]+)\s+)?'
    r'msg=audit\((?P<ts>\d+(?:\.\d+)?):(?P<serial>\d+)\):\s*(?P<body>.*)$'
)
#: key=value（值允许双引号/单引号包裹，内部可含空格与转义）
_KV = re.compile(
    r'([A-Za-z_][A-Za-z0-9_]*)=("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|\S+)'
)
#: ausearch -i 解释后的 saddr/daddr：saddr={ saddr_fam=inet laddr=1.2.3.4 lport=80 }
_INTERP_ADDR = re.compile(r'\b(saddr|daddr)=\{([^}]*)\}')
#: 原始 saddr/daddr：一串（可能被空格分组的）十六进制字节
_RAW_ADDR = re.compile(r'\b(saddr|daddr)=([0-9A-Fa-f]+(?:\s+[0-9A-Fa-f]+){0,7})(?=\s|$)')

#: ausearch -i 的地址族名字 → 归一化 family
_FAMILY_BY_NAME = {
    'inet': 'ipv4', 'ipv4': 'ipv4',
    'inet6': 'ipv6', 'ipv6': 'ipv6',
    'unix': 'unix', 'local': 'unix',
    'netlink': 'netlink',
}


# ---------------------------------------------------------------- 基础工具

def _unquote(value: str) -> str:
    """去掉 auditd 值的包裹引号并还原常见转义（不处理 hex）。"""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        inner = value[1:-1]
        inner = inner.replace('\\"', '"').replace("\\'", "'").replace('\\\\', '\\')
        return inner
    return value


def _hex_to_text(hexstr: str) -> Optional[str]:
    """十六进制串 → 可打印文本；非 UTF-8 或含控制字符时返回 None。"""
    if not hexstr or len(hexstr) % 2:
        return None
    try:
        raw = bytes.fromhex(hexstr)
    except ValueError:
        return None
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        return None
    # 允许制表/换行，其余控制字符一律视为"不是文本"（如 sockaddr 二进制、ptrace 参数）
    if any(ord(ch) < 32 and ch not in '\t\n\r' for ch in text) or '\x7f' in text:
        return None
    return text


def decode_hex(value: str) -> str:
    """把 auditd 的十六进制编码值还原成文本（纯函数，失败时原样返回）。

    支持三种写法：

    * ``6375726C``（auditd 原生裸 hex）
    * ``0x6375726C``（带前缀，便于测试与人工书写）
    * ``"6375726C"``（ausearch -i 风格引号）

    启发式：裸 hex 只有解码结果是**可打印 UTF-8 文本**时才采用，
    避免把普通参数（如 ``abcd``、``1234``）误解码。
    """
    if not value:
        return value
    text = value.strip()
    quoted = len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'")
    inner = _unquote(text) if quoted else text
    candidate = inner[2:] if inner[:2].lower() == '0x' else inner
    if _HEXISH.match(candidate) and len(candidate) >= 4 and len(candidate) % 2 == 0:
        decoded = _hex_to_text(candidate)
        if decoded is not None:
            return decoded
    return inner if quoted else value


def decode_proctitle(value: str) -> str:
    """解码 PROCTITLE 记录：hex blob 用 NUL 分隔参数（``bash\\0-c\\0id``）。"""
    text = (value or '').strip()
    if not text:
        return ''
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'"):
        return _unquote(text)  # ausearch -i 已解释，直接去引号
    candidate = text[2:] if text[:2].lower() == '0x' else text
    if _HEXISH.match(candidate) and len(candidate) % 2 == 0:
        try:
            raw = bytes.fromhex(candidate)
        except ValueError:
            return value
        return raw.decode('utf-8', errors='replace').replace('\x00', ' ').strip()
    return value


def _opt_int(value: Any) -> Optional[int]:
    if value is None or value == '':
        return None
    try:
        return int(str(value).strip(), 0)
    except (TypeError, ValueError):
        return None


def _to_int(value: Any, default: int = 0) -> int:
    parsed = _opt_int(value)
    return default if parsed is None else parsed


def _basename(path: str) -> str:
    path = (path or '').strip()
    if not path:
        return ''
    return path.replace('\\', '/').rstrip('/').split('/')[-1]


# ---------------------------------------------------------------- SOCKADDR

def parse_sockaddr(raw: str) -> Dict[str, Any]:
    """解析 SOCKADDR/CONNECT 记录的 ``saddr`` 值（纯函数）。

    返回 ``{'family': 'ipv4'|'ipv6'|'unix'|'unknown', 'port': int, 'addr': str, 'raw': str}``。

    两种输入：

    * 原始十六进制 blob（可被空格分组）：
      ``0200115C 7F0000010000000000000000 0000``
      布局按 ``struct sockaddr``：family(2，小端) + port(2，大端) + 地址。
    * ``ausearch -i`` 解释形式：
      ``{ saddr_fam=inet laddr=10.1.2.3 lport=31337 }``

    解析失败不抛异常，返回 family=unknown / port=0。
    """
    raw = (raw or '').strip()
    info: Dict[str, Any] = {'family': 'unknown', 'port': 0, 'addr': '', 'raw': raw}
    if not raw:
        return info

    # 形式二：ausearch -i 的 { saddr_fam=... laddr=... lport=... }
    if raw.startswith('{') and raw.endswith('}'):
        fields = parse_kv(raw[1:-1])
        fam = (fields.get('saddr_fam') or fields.get('fam') or '').lower()
        info['family'] = _FAMILY_BY_NAME.get(fam, 'unknown')
        info['port'] = _to_int(fields.get('lport') or fields.get('port'))
        info['addr'] = fields.get('laddr') or fields.get('addr') or ''
        return info

    # 形式一：原始 hex blob
    blob = ''.join(raw.split())
    if not blob or len(blob) % 2 or not _HEXISH.match(blob):
        return info
    try:
        data = bytes.fromhex(blob)
    except ValueError:
        return info
    if len(data) < 4:
        return info

    family = int.from_bytes(data[0:2], 'little')
    info['port'] = int.from_bytes(data[2:4], 'big')
    if family == 2 and len(data) >= 8:            # AF_INET
        info['family'] = 'ipv4'
        info['addr'] = str(ipaddress.IPv4Address(data[4:8]))
    elif family == 10 and len(data) >= _IPV6_ADDR_OFFSET + 16:  # AF_INET6
        info['family'] = 'ipv6'
        info['addr'] = str(ipaddress.IPv6Address(
            data[_IPV6_ADDR_OFFSET:_IPV6_ADDR_OFFSET + 16]))
    elif family == 1:                              # AF_UNIX（含 abstract 套接字）
        info['family'] = 'unix'
        info['port'] = 0  # unix socket 无端口概念，只有路径
        info['addr'] = _decode_unix_path(data[2:])
    return info


def _decode_unix_path(payload: bytes) -> str:
    """AF_UNIX 路径：去掉尾部 NUL；abstract 套接字以 ``@`` 表示。"""
    if not payload:
        return ''
    if payload[0:1] == b'\x00':
        decoded = payload[1:].split(b'\x00', 1)[0].decode('utf-8', errors='replace')
        return '@' + decoded if decoded else ''
    return payload.split(b'\x00', 1)[0].decode('utf-8', errors='replace')


# ---------------------------------------------------------------- key=value

def _decode_field(key: str, raw: str, record_type: str = '') -> str:
    """按字段语义决定是否做 hex 解码（只解码确定是字符串的字段）。"""
    value = _unquote(raw)
    if key == 'proctitle':
        return decode_proctitle(value)
    if key in _HEX_STRING_FIELDS:
        return decode_hex(value)
    # 只有 EXECVE 记录里的 a0/a1/... 才是"参数变量"；SYSCALL 的 a0..a3 是寄存器值
    if record_type.upper() == 'EXECVE' and _ARG_KEY.match(key):
        return decode_hex(value)
    return value


def parse_kv(body: str, record_type: str = '') -> Dict[str, str]:
    """把记录体 ``key=value ...`` 解析成字典（纯函数）。

    ``saddr``/``daddr`` 会先整体提取（它们可能被空格分成多段），
    其余字段按 :func:`_decode_field` 做必要的 hex 解码。
    """
    fields: Dict[str, str] = {}
    rest = body or ''

    for match in _INTERP_ADDR.finditer(rest):
        fields[match.group(1)] = '{' + match.group(2).strip() + '}'
    rest = _INTERP_ADDR.sub(' ', rest)

    for match in _RAW_ADDR.finditer(rest):
        fields[match.group(1)] = ' '.join(match.group(2).split())
    rest = _RAW_ADDR.sub(' ', rest)

    for match in _KV.finditer(rest):
        key, raw = match.group(1), match.group(2)
        fields[key] = _decode_field(key, raw, record_type)
    return fields


# ---------------------------------------------------------------- 记录 / 事件

@dataclass
class AuditRecord:
    """一条 audit 记录（一行）。"""

    type: str
    ts_raw: str
    serial: str
    node: str = ''
    fields: Dict[str, str] = field(default_factory=dict)
    raw: str = ''

    @property
    def raw_id(self) -> str:
        """audit 事件 id：``<epoch>:<serial>``，同一事件的多条记录共用。"""
        return '%s:%s' % (self.ts_raw, self.serial)


def parse_line(line: str) -> Optional[AuditRecord]:
    """解析单行 audit 记录；空行/分隔行/无法识别的内容返回 None（不抛异常）。"""
    if not isinstance(line, str):
        return None
    text = line.strip()
    if not text or text.startswith('#') or text.startswith('----'):
        return None
    match = _HEADER.match(text)
    if match is None:
        return None
    record_type = (match.group('type') or 'UNKNOWN').upper()
    return AuditRecord(
        type=record_type,
        ts_raw=match.group('ts'),
        serial=match.group('serial'),
        node=match.group('node') or '',
        fields=parse_kv(match.group('body'), record_type),
        raw=text,
    )


def _iso_from_epoch(ts_raw: str) -> str:
    """auditd 的 epoch 秒（可带小数）→ UTC ISO8601；失败时原样返回。"""
    try:
        timestamp = float(ts_raw)
    except (TypeError, ValueError):
        return ts_raw
    try:
        dt = datetime.fromtimestamp(timestamp, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return ts_raw
    return dt.isoformat(timespec='milliseconds')


def _execve_argv(fields: Dict[str, str]) -> List[str]:
    """EXECVE 的 a0/a1/... 按数字下标排序后返回（已解码）。"""
    indexed: List[tuple] = []
    for key, value in fields.items():
        match = _ARG_KEY.match(key)
        if match is not None:
            indexed.append((int(match.group(1)), value))
    indexed.sort(key=lambda item: item[0])
    return [value for _, value in indexed]


def _join_argv(argv: List[str]) -> str:
    if not argv:
        return ''
    return ' '.join(shlex.quote(arg) for arg in argv)


def _choose_path(path_records: List[AuditRecord]) -> Optional[AuditRecord]:
    """从多个 PATH 记录里挑一个代表路径：优先 nametype=CREATE，否则第一个有效值。"""
    candidates = [
        rec for rec in path_records
        if (rec.fields.get('name') or '') not in ('', '(null)')
    ]
    if not candidates:
        return None
    for rec in candidates:
        if (rec.fields.get('nametype') or '').upper() in _FILE_CREATE_NAMETYPES:
            return rec
    return candidates[0]


def _classify_event_type(records: List[AuditRecord]) -> str:
    """根据 syscall / 记录组合判定标准事件类型。"""
    syscall = ''
    has_execve = False
    has_addr = False
    nametypes = set()
    for rec in records:
        if rec.type == 'SYSCALL':
            raw = (rec.fields.get('syscall') or '').strip().lower()
            syscall = _NUMERIC_SYSCALL.get(raw, raw)
        elif rec.type == 'EXECVE':
            has_execve = True
        elif rec.type in _ADDR_RECORD_TYPES:
            has_addr = True
        elif rec.type == 'PATH':
            nametypes.add((rec.fields.get('nametype') or '').upper())

    if syscall in _EXEC_SYSCALLS or (not syscall and has_execve):
        return EVENT_PROCESS_CREATE
    if syscall in _CONNECT_SYSCALLS or (not syscall and has_addr):
        return EVENT_NETWORK_CONNECT
    if syscall in _PROCESS_ACCESS_SYSCALLS:
        return EVENT_PROCESS_ACCESS
    if nametypes & _FILE_CREATE_NAMETYPES:
        return EVENT_FILE_CREATE
    return EVENT_OTHER


def _build_event(records: List[AuditRecord], host: str = '') -> Event:
    """把同一 msg id 的记录聚合为一个 :class:`core.models.Event`。"""
    syscall_rec = next((r for r in records if r.type == 'SYSCALL'), None)
    base = syscall_rec.fields if syscall_rec is not None else {}
    execve_rec = next((r for r in records if r.type == 'EXECVE'), None)
    path_records = [r for r in records if r.type == 'PATH']
    addr_rec = next((r for r in records if r.type in _ADDR_RECORD_TYPES), None)
    proctitle_rec = next((r for r in records if r.type == 'PROCTITLE'), None)

    argv = _execve_argv(execve_rec.fields) if execve_rec is not None else []
    exe = base.get('exe', '') or ''
    comm = base.get('comm', '') or ''
    chosen_path = _choose_path(path_records)
    path_name = chosen_path.fields.get('name', '') if chosen_path is not None else ''

    name = comm or _basename(argv[0] if argv else '') or _basename(exe) or _basename(path_name)
    pid = _opt_int(base.get('pid'))
    ppid = _opt_int(base.get('ppid'))

    command_line = _join_argv(argv)
    if not command_line and proctitle_rec is not None:
        command_line = proctitle_rec.fields.get('proctitle', '') or ''

    target: Dict[str, Any] = {}
    if chosen_path is not None:
        target['path'] = path_name
        if chosen_path.fields.get('nametype'):
            target['nametype'] = chosen_path.fields['nametype']
        if chosen_path.fields.get('inode'):
            target['inode'] = chosen_path.fields['inode']
    if syscall_rec is not None:
        if base.get('syscall'):
            target['syscall'] = base['syscall']
        if base.get('success'):
            target['success'] = base['success']

    addr_fields = addr_rec.fields if addr_rec is not None else {}
    raw_addr = (addr_fields.get('saddr') or addr_fields.get('daddr')
                or base.get('saddr') or base.get('daddr') or '')
    if raw_addr:
        sock = parse_sockaddr(raw_addr)
        if sock.get('addr'):
            target['host'] = sock['addr']
        if sock.get('port'):
            target['port'] = sock['port']
        target['family'] = sock.get('family', 'unknown')
        # 保留原始 hex，便于取证与后续扩展（也解释了 target 为何有 host/port）
        target['saddr'] = raw_addr

    event_host = next((r.node for r in records if r.node), '') or (host or '')
    primary_type = (syscall_rec.type if syscall_rec is not None
                    else (records[0].type if records else 'UNKNOWN'))

    return Event(
        event_type=_classify_event_type(records),
        ts=_iso_from_epoch(records[0].ts_raw if records else ''),
        host=event_host,
        os='linux',
        process=Process(name=name, path=exe, pid=pid, ppid=ppid,
                        command_line=command_line),
        parent=Process(pid=ppid),
        target=target,
        raw_source='auditd:' + primary_type,
        raw_id=records[0].raw_id if records else '',
    )


def parse_events(lines: Iterable[str], host: str = '') -> List[Event]:
    """解析多行 audit 日志，按 msg id 聚合成事件列表（保持首次出现的顺序）。

    同一 msg id 的记录即使被其他事件的记录穿插，也仍会被正确归并。
    无法识别的行自动跳过，不中断解析。
    """
    groups: Dict[tuple, List[AuditRecord]] = {}
    order: List[tuple] = []
    for line in lines or ():
        record = parse_line(line)
        if record is None:
            continue
        key = (record.node, record.raw_id)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(record)
    return [_build_event(groups[key], host=host) for key in order]


def parse_text(text: str, host: str = '') -> List[Event]:
    """解析整段 auditd 文本（``ausearch -i`` 的输出可直接喂进来）。"""
    return parse_events((text or '').splitlines(), host=host)
