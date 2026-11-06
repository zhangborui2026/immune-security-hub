"""OpenBSM / ``praudit`` 文本解析：把 macOS audit 记录转换成 :class:`core.models.Event`。

纯标准库、纯函数、不读磁盘、不执行命令——因此在任意平台（含 Windows CI）上都能
验证解析逻辑；真实的 ``praudit`` 调用与日志定位由
:class:`adapters.macos.adapter.MacOSAdapter` 负责。

支持范围（P2 / Tier 2）
-----------------------
* ``praudit`` 文本记录：``header`` 行 + 其后的 token 行（``argument`` / ``path`` /
  ``attribute`` / ``return`` / ``trailer`` / ``socket-inet`` / ``socket-inet6``）。
* ``praudit -l`` 的单行形态：header 段与后续 token 在同一行，按已知 token 名切分。
* 事件映射：``execve`` → ``process_create``；``open`` 家族（含 flags 里的
  ``O_CREAT``/``O_TRUNC``）→ ``file_create``；``connect`` → ``network_connect``；
  其余 → ``other``。
* 时间：praudit 用 ctime 形式（``Wed Nov  6 16:00:00 2026``）+ ``+ 123 msec``，
  解析成 UTC ISO8601。

参考样例（``praudit`` 风格，字段位置即本模块的解析依据）::

    header,133,11,execve(2),0,Wed Nov  6 16:00:00 2026, + 123 msec, login,root,root,1234,1000,0,0.0.0.0,text,success,0
    argument,0,0x00000000,execve
    path,/bin/zsh
    attribute,100555,root,wheel,0,0,0

header 行的 17 个字段按位置解释为：``header``、记录长度、记录版本、事件名、
事件修饰符、时间、毫秒、终端、用户、组、pid、session id、audit id、IP、
``text`` 占位、返回状态（success/failure）、返回码。

不承诺（诚实标注）
-----------------
* 时间戳：praudit 打印的是**产生日志机器的本地时间**，文本里不含时区；离线回放
  无法恢复时区，统一按 UTC 标注（``+00:00``），跨时区比对会有偏差。
* ``host``：OpenBSM 文本不含主机名，由适配器注入（默认本机 hostname）。
* 父进程：header 里没有 ppid，``parent`` 只有空值；未做 pid → 进程名回溯。
* ``text`` token 以及逗号切分的单行记录：token 文本自身含逗号时，单行切分可能不准；
  多行（每行一个 token）形态没有这个问题。
* ESF（EndpointSecurity）与统一日志（``log show --style json``）**未实现**，
  本模块只解析 OpenBSM/praudit 文本。
"""
from __future__ import annotations

import ipaddress
import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from core.models import (
    EVENT_FILE_CREATE,
    EVENT_NETWORK_CONNECT,
    EVENT_OTHER,
    EVENT_PROCESS_CREATE,
    Event,
    Process,
)

# ---------------------------------------------------------------- 常量

#: praudit 事件名 → 标准事件类型（P2 只承诺这三类，其余归入 other）
_EXECVE_EVENTS = frozenset({'execve(2)', 'execve'})
_OPEN_EVENTS = frozenset({
    'open(2)', 'open',
    'open_extended(2)', 'open_extended',
    'openat(2)', 'openat',
    'creat(2)', 'creat',
})
_CONNECT_EVENTS = frozenset({'connect(2)', 'connect'})

#: macOS/BSD ``open(2)`` flags（sys/fcntl.h）：O_CREAT=0x0200、O_TRUNC=0x0400。
#: 只有带这两个位才把 open 事件判成 file_create（纯读的 open 归入 other）。
_O_CREAT = 0x0200
_O_TRUNC = 0x0400
_CREATE_FLAGS = _O_CREAT | _O_TRUNC

#: 已知 token 名（用于单行形态的切分与 token 行识别；未知 token 行直接跳过）
_KNOWN_TOKENS = frozenset({
    'argument', 'path', 'attribute', 'subject', 'return', 'trailer', 'text',
    'socket-inet', 'socket-inet6', 'exec_args', 'exec_env',
    'process', 'file', 'file_flags', 'group', 'seq', 'privilege', 'acl',
})

#: 单行记录里的 token 起点；长的名字放前面（``socket-inet6`` 先于 ``socket-inet``）
_INLINE_TOKEN_RE = re.compile(
    r'(?:(?<=,)|^)('
    r'socket-inet6|socket-inet|argument|path|attribute|subject|return|'
    r'trailer|text|exec_args|exec_env|process|file_flags|file|group|seq|'
    r'privilege|acl'
    r'),'
)

#: 事件名形态：``execve(2)`` 或 ``execve``（praudit 正常都带 ``(数字)``）
_EVENT_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*(?:\(\d+\))?$')
#: ``+ 123 msec``
_MSEC_RE = re.compile(r'(\d+)\s*msec')

#: 地址族数字（BSD 取值）→ 归一化 family
_FAMILY_NUMBERS = {1: 'unix', 2: 'ipv4', 10: 'ipv6', 28: 'ipv6', 30: 'ipv6'}


# ---------------------------------------------------------------- 基础工具

def _opt_int(value: Any) -> Optional[int]:
    """宽松整数解析：失败返回 None（不抛异常）。"""
    if value is None or value == '':
        return None
    try:
        return int(str(value).strip(), 0)
    except (TypeError, ValueError):
        return None


def _parse_msec(value: Any) -> int:
    """``+ 123 msec`` / ``123`` / ``123``(int) → 0..999 的毫秒数。"""
    if isinstance(value, int) and not isinstance(value, bool):
        return max(0, min(999, value))
    match = _MSEC_RE.search(str(value or ''))
    if match is not None:
        value = match.group(1)
    parsed = _opt_int(value)
    if parsed is None:
        return 0
    return max(0, min(999, parsed))


def _parse_datetime(time_raw: Any, msec: Any = 0) -> Optional[datetime]:
    """praudit 时间字符串 → 带 UTC 时区的 datetime；无法解析返回 None。"""
    text = re.sub(r'\s+', ' ', str(time_raw or '').strip())
    if not text:
        return None
    try:
        parsed = datetime.strptime(text, '%a %b %d %H:%M:%S %Y')
    except ValueError:
        # 容错：少数导出工具会写 epoch 秒
        try:
            return datetime.fromtimestamp(float(text), tz=timezone.utc)
        except (TypeError, ValueError, OverflowError, OSError):
            return None
    return parsed.replace(microsecond=_parse_msec(msec) * 1000, tzinfo=timezone.utc)


def parse_timestamp(time_raw: str, msec: Any = 0) -> str:
    """把 praudit 时间字符串转成 UTC ISO8601；失败时原样返回输入。

    >>> parse_timestamp('Wed Nov  6 16:00:00 2026', '+ 123 msec')
    '2026-11-06T16:00:00.123+00:00'
    """
    parsed = _parse_datetime(time_raw, msec)
    if parsed is None:
        return str(time_raw or '')
    return parsed.isoformat(timespec='milliseconds')


def _basename(path: str) -> str:
    path = (path or '').strip()
    if not path:
        return ''
    return path.replace('\\', '/').rstrip('/').split('/')[-1]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------- socket token

def parse_socket(rest: str) -> Dict[str, Any]:
    """解析 ``socket-inet`` / ``socket-inet6`` token 的剩余字段（纯函数）。

    返回 ``{'family': 'ipv4'|'ipv6'|'unix'|'unknown', 'port': int,
    'addr': str, 'raw': str}``。

    能识别的典型写法::

        socket-inet,2,4444,203.0.113.7
        socket-inet6,30,443,2001:db8::1

    不同 OpenBSM/praudit 版本里 family/port/address 的先后顺序不完全一致，
    因此按**类型**识别而不是按固定下标：能 ``ipaddress`` 解析的字段当地址，
    落在地址族集合（1/2/10/28/30）的整数当 family，其余 0..65535 的整数当端口。
    解析失败不抛异常，返回 family=unknown / port=0。
    """
    raw = (rest or '').strip()
    info: Dict[str, Any] = {'family': 'unknown', 'port': 0, 'addr': '', 'raw': raw}
    if not raw:
        return info

    parts = [part.strip() for part in raw.split(',') if part.strip()]
    numbers: List[int] = []
    for part in parts:
        if not info['addr'] and _is_ip(part):
            info['addr'] = part
            info['family'] = 'ipv6' if ':' in part else 'ipv4'
            continue
        number = _opt_int(part)
        if number is not None:
            numbers.append(number)

    family_number: Optional[int] = None
    for number in numbers:
        if number in _FAMILY_NUMBERS:
            family_number = number
            info['family'] = _FAMILY_NUMBERS[number]
            break
    for number in numbers:
        if number == family_number:
            continue
        if 0 <= number <= 65535:
            info['port'] = number
            break
    return info


# ---------------------------------------------------------------- token 解析

def _parse_argument(rest: str) -> Optional[Tuple[int, str]]:
    """``argument,<下标>,<值hex>,<文本>`` → ``(下标, 文本)``。

    文本允许含逗号（用 ``split(',', 2)`` 保留剩余部分）。
    """
    parts = rest.split(',', 2)
    if len(parts) < 2:
        return None
    index = _opt_int(parts[0])
    if index is None:
        return None
    text = parts[2] if len(parts) > 2 else ''
    return index, text


def _parse_attribute(rest: str) -> Dict[str, str]:
    """``attribute,<mode>,<uid>,<gid>,...`` → ``{'mode','uid','gid'}``（保留原字符串）。"""
    parts = [part.strip() for part in (rest or '').split(',')]
    result: Dict[str, str] = {}
    if parts and parts[0]:
        result['mode'] = parts[0]
    if len(parts) > 1 and parts[1]:
        result['uid'] = parts[1]
    if len(parts) > 2 and parts[2]:
        result['gid'] = parts[2]
    return result


def _split_inline_tokens(segment: str) -> List[Tuple[str, str]]:
    """把单行记录里 header 之后的部分按已知 token 名切开（尽力而为）。"""
    segment = segment or ''
    matches = list(_INLINE_TOKEN_RE.finditer(segment))
    tokens: List[Tuple[str, str]] = []
    for position, match in enumerate(matches):
        name = match.group(1)
        start = match.end()
        end = (matches[position + 1].start()
               if position + 1 < len(matches) else len(segment))
        rest = segment[start:end]
        if rest.endswith(','):
            rest = rest[:-1]  # 去掉与下一个 token 之间的分隔逗号
        tokens.append((name, rest))
    return tokens


def _first_token(tokens: Iterable[Tuple[str, str]], name: str) -> str:
    for token_name, rest in tokens:
        if token_name == name:
            return rest
    return ''


def _argv(tokens: Iterable[Tuple[str, str]]) -> List[str]:
    """``argument`` token 按参数下标排序后返回参数数组（保留原始文本）。"""
    indexed: List[Tuple[int, str]] = []
    for name, rest in tokens:
        if name != 'argument':
            continue
        parsed = _parse_argument(rest)
        if parsed is not None:
            indexed.append(parsed)
    indexed.sort(key=lambda item: item[0])
    return [text for _, text in indexed]


def _join_argv(argv: List[str]) -> str:
    if not argv:
        return ''
    return ' '.join(shlex.quote(argument) for argument in argv)


def _open_flags(tokens: Iterable[Tuple[str, str]]) -> Optional[int]:
    """从 ``argument`` 文本里取 open flags（如 ``0x0202``）；取不到返回 None。"""
    for name, rest in tokens:
        if name != 'argument':
            continue
        parsed = _parse_argument(rest)
        if parsed is None:
            continue
        text = (parsed[1] or '').strip()
        if not text:
            continue
        try:
            if text.lower().startswith('0x'):
                return int(text, 16)
            if text.isdigit():
                return int(text, 10)
        except ValueError:  # pragma: no cover - 上面的判断已排除
            continue
    return None


# ---------------------------------------------------------------- 记录 / 事件

@dataclass
class AuditRecord:
    """一条 OpenBSM 审计记录（一个 header + 若干 token）。"""

    event: str = ''
    ts_raw: str = ''
    msec: int = 0
    terminal: str = ''
    user: str = ''
    group: str = ''
    pid: Optional[int] = None
    sid: Optional[int] = None
    auid: Optional[int] = None
    ip: str = ''
    status: str = ''
    retval: str = ''
    tokens: List[Tuple[str, str]] = field(default_factory=list)
    raw: str = ''

    @property
    def ts(self) -> str:
        return parse_timestamp(self.ts_raw, self.msec)

    @property
    def raw_id(self) -> str:
        """记录标识：praudit 文本没有 serial，用 ``<时间>:<事件名>`` 代替。"""
        parsed = _parse_datetime(self.ts_raw, self.msec)
        if parsed is None:
            return '%s:%s' % ((self.ts_raw or '').strip(), self.event)
        return '%s:%s' % (parsed.strftime('%Y%m%dT%H%M%S.%f')[:-3], self.event)


def _parse_header_line(line: str) -> Optional[Tuple[AuditRecord, List[Tuple[str, str]]]]:
    """解析 header 行；无法识别返回 None（不抛异常）。

    返回 ``(记录, 同一行内后续 token)`` 二元组。
    """
    fields = line.split(',')
    if len(fields) < 14:  # 至少要解析到 IP 字段
        return None
    event = fields[3].strip()
    if _EVENT_NAME_RE.match(event) is None:
        return None

    header_count = len(fields)
    inline: List[Tuple[str, str]] = []
    # 形态 ①「参考样例」：...,ip,text,status,retval → header 共 17 段
    if (len(fields) >= 16 and fields[14].strip() == 'text'
            and fields[15].strip() in ('success', 'failure')):
        header_count = min(len(fields), 17)
        inline = _split_inline_tokens(','.join(fields[header_count:]))
    else:
        # 形态 ②「praudit -l 单行」/ 缩短的 header：找第一个已知 token 名作为分界
        for index in range(14, len(fields)):
            if fields[index].strip() in _KNOWN_TOKENS:
                header_count = index
                inline = _split_inline_tokens(','.join(fields[index:]))
                break

    def field(index: int, default: str = '') -> str:
        return fields[index].strip() if index < len(fields) else default

    record = AuditRecord(
        event=event,
        ts_raw=field(5),
        msec=_parse_msec(field(6)),
        terminal=field(7),
        user=field(8),
        group=field(9),
        pid=_opt_int(field(10)),
        sid=_opt_int(field(11)),
        auid=_opt_int(field(12)),
        ip=field(13),
        status=field(15) if header_count >= 16 else '',
        retval=field(16) if header_count >= 17 else '',
        tokens=inline,
        raw=line,
    )
    return record, inline


def _parse_token_line(line: str) -> Optional[Tuple[str, str]]:
    """解析一行 token（``name,rest``）；未知/畸形返回 None。"""
    name, _, rest = line.partition(',')
    name = name.strip()
    if name not in _KNOWN_TOKENS:
        return None
    return name, rest


def _classify(record: AuditRecord) -> str:
    """根据事件名（+ open flags）判定标准事件类型。"""
    event = (record.event or '').strip()
    if event in _EXECVE_EVENTS:
        return EVENT_PROCESS_CREATE
    if event in _CONNECT_EVENTS:
        return EVENT_NETWORK_CONNECT
    if event in _OPEN_EVENTS:
        flags = _open_flags(record.tokens)
        if flags is not None and (flags & _CREATE_FLAGS):
            return EVENT_FILE_CREATE
        return EVENT_OTHER
    return EVENT_OTHER


def _build_event(record: AuditRecord, host: str = '') -> Event:
    """把一条 :class:`AuditRecord` 转成 :class:`core.models.Event`。"""
    event_type = _classify(record)
    argv = _argv(record.tokens)
    path = (_first_token(record.tokens, 'path') or '').strip()
    attribute = _parse_attribute(_first_token(record.tokens, 'attribute'))

    socket_token = ''
    for name, rest in record.tokens:
        if name in ('socket-inet', 'socket-inet6'):
            socket_token = rest
            break
    socket = parse_socket(socket_token) if socket_token else {}

    # 进程：execve 的 path token 就是被执行文件；其它事件没有进程镜像
    is_exec = event_type == EVENT_PROCESS_CREATE
    process_name = ''
    process_path = ''
    command_line = ''
    if is_exec:
        process_name = _basename(path) or _basename(argv[0] if argv else '')
        process_path = path
        command_line = _join_argv(argv)

    target: Dict[str, Any] = {}
    if path:
        target['path'] = path
    if attribute:
        target.update(attribute)
    if event_type == EVENT_FILE_CREATE:
        flags = _open_flags(record.tokens)
        if flags is not None:
            target['flags'] = hex(flags)
    if socket_token:
        target['saddr'] = socket.get('raw', socket_token)
        if event_type == EVENT_NETWORK_CONNECT or socket.get('addr'):
            if socket.get('addr'):
                target['host'] = socket['addr']
            if socket.get('port'):
                target['port'] = socket['port']
            target['family'] = socket.get('family', 'unknown')
    if record.status:
        target['status'] = record.status
    if record.retval:
        target['retval'] = record.retval

    return Event(
        event_type=event_type,
        ts=record.ts,
        host=host or '',
        os='macos',
        process=Process(name=process_name, path=process_path,
                        pid=record.pid, ppid=None, command_line=command_line),
        target=target,
        raw_source='openbsm:' + (record.event or 'UNKNOWN'),
        raw_id=record.raw_id,
    )


def parse_records(lines: Iterable[str]) -> List[AuditRecord]:
    """解析多行 praudit 文本，返回记录列表（以 ``header`` 行为分界）。

    无法识别的行（空行、注释、畸形 header、未知 token）自动跳过，不中断解析。
    """
    records: List[AuditRecord] = []
    current: Optional[AuditRecord] = None
    for raw_line in lines or ():
        if not isinstance(raw_line, str):
            continue
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('header,'):
            if current is not None:
                records.append(current)
            parsed = _parse_header_line(line)
            current = parsed[0] if parsed is not None else None
            continue
        if current is None:
            continue  # header 之前/畸形 header 之后的孤立 token：跳过
        token = _parse_token_line(line)
        if token is not None:
            current.tokens.append(token)
    if current is not None:
        records.append(current)
    return records


def parse_events(lines: Iterable[str], host: str = '') -> List[Event]:
    """解析多行 praudit 文本，返回标准事件列表（保持记录出现顺序）。"""
    return [_build_event(record, host=host) for record in parse_records(lines)]


def parse_text(text: str, host: str = '') -> List[Event]:
    """解析整段 praudit 文本（``praudit -l`` / 逐行 token 两种形态均可）。"""
    return parse_events((text or '').splitlines(), host=host)
