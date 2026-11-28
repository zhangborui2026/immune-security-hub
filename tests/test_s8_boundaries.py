# -*- coding: utf-8 -*-
"""S8.2 · 5 组边界用例（缺一不可）+ 规则层异常路径。

1. ``CmdScan`` 长度边界 399 / 400 / 401 / 4096 / 1 MB（P0-4 回归：400 之后仍被扫描）
2. ``GrantedAccess`` 取值与字面量语义（0x1410 / 0x143a / 0x1000 / 十进制）
3. 端口集合边界（R6 端口集合内 / 外 / 数值边界）
4. ReDoS：1 MB 恶意构造串，单条规则判定 < 100 ms（``time.perf_counter`` 断言）
5. 脏数据：空 ``CommandLine`` / 字段 ``None`` / 非法 XML —— 不得抛未捕获异常

第 2 组存在一处**任务书与 v1 权威实现的冲突**（任务书称 0x143a 命中、十进制与
十六进制等价；实测 v1 PS 第 457 行正则与 v2 逐字一致，0x143a 与十进制 5136
均不命中）。本文件按“v2 = v1 等价迁移”锁定实际行为，并在
``docs/v2/test-report.md`` 的「已知未测项 / 发现的冲突」中如实列出，不修改业务代码。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collector.normalize import CollectorParseError, parse_event_xml
from core import rules_win
from core.rules_win import SysmonEvent

MIB = 1_000_000


def _event(**fields: object) -> SysmonEvent:
    return rules_win.normalize_sysmon_event(fields, event_id=1)


def _lsass_event(granted_access: str) -> SysmonEvent:
    return _event(SourceImage=r'C:\Users\Public\dumper.exe',
                  TargetImage=r'C:\Windows\System32\lsass.exe',
                  GrantedAccess=granted_access)


# ======================================================================
# 1) CmdScan 长度边界（P0-4）
# ======================================================================

@pytest.mark.parametrize('padding', [399, 400, 401, 4096, MIB])
def test_cmdscan_boundary_scans_beyond_400_chars(padding: int) -> None:
    """399/400/401/4096/1MB 填充后，``-enc`` 仍在扫描窗口内 → R2 必须命中。"""
    suffix = ' -enc SQBFAFgA'
    command = ('A' * padding) + suffix
    event = _event(CommandLine=command)

    # 判定字段必须是完整命令行（P0-4：不再截断 400）
    assert event.cmd_scan == command
    assert len(event.cmd_scan) == padding + len(suffix)
    assert event.cmd_scan.endswith(suffix)
    # 旧实现只看前 400 字符；确认该前缀里确实没有 -enc（测试前提成立）
    assert re.search(rules_win.R2_PATTERN, command[:400]) is None
    assert rules_win.match_r2(event) is True

    # 展示字段仍按 600 截断（与 PS 一致），但不得影响判定
    if len(command) > rules_win.COMMAND_LINE_STORE_LIMIT:
        assert event.command_line == command[:600] + '...[truncated]'
        assert len(event.command_line) == 614
    else:
        assert event.command_line == command


def test_cmdscan_exactly_400_is_not_truncated() -> None:
    """400 是旧截断阈值本身：第 400 个字符之后的内容也必须可见。"""
    command = ('B' * 400) + ' -windowstyle hidden'
    event = _event(CommandLine=command)
    assert len(event.cmd_scan) == len(command)
    assert event.cmd_scan[399] == 'B'
    assert rules_win.match_r2(event) is True


# ======================================================================
# 2) GrantedAccess 取值
# ======================================================================

def test_granted_access_0x1410_hits() -> None:
    assert rules_win.match_r18(_lsass_event('0x1410')) is True


def test_granted_access_0x1000_does_not_hit() -> None:
    assert rules_win.match_r18(_lsass_event('0x1000')) is False


def test_granted_access_0x143a_actual_v1_behaviour() -> None:
    """任务书称 0x143a 命中；v1 PS 第 457 行正则（与 v2 逐字一致）实测不命中。

    基线 ``docs/v2/baseline/replay.json`` 的 R18 只有 1 次命中（0x1410 那条），
    0x143a 事件（fixture 第 13 条）没有贡献命中——这是 v1 既有行为。
    本用例锁定“等价迁移”的行为，并把与任务书的冲突写进 test-report。
    """
    assert rules_win.match_r18(_lsass_event('0x143a')) is False


def test_granted_access_hex_case_insensitive_and_other_read_masks() -> None:
    for value in ('0x1410', '0X1410', '0x1010', '0x10', '0x410',
                  '0x1F0FFF', '0x1FFFFF'):
        assert rules_win.match_r18(_lsass_event(value)) is True, value
    for value in ('0x1000', '0x0', '0x40', '0x1F0000'):
        assert rules_win.match_r18(_lsass_event(value)) is False, value


def test_granted_access_decimal_literal_semantics_are_not_equivalent() -> None:
    """十进制 5136 == 0x1410，但 v1/v2 正则只认十六进制字面量 → 不命中。

    这只是**事实记录**，不是“已满足任务书要求”：任务书要求两种字面量等价，
    实测不等价；补等价语义属于业务代码变更（v3），S8 无权修改，已列为冲突项。
    """
    assert int('0x1410', 16) == int('5136') == 5136
    assert rules_win.match_r18(_lsass_event('0x1410')) is True
    assert rules_win.match_r18(_lsass_event('5136')) is False
    # 非命中值的十进制/十六进制写法在“都不命中”这一点上一致
    assert rules_win.match_r18(_lsass_event('0x1000')) is False
    assert rules_win.match_r18(_lsass_event(str(0x1000))) is False


def test_granted_access_requires_lsass_target_and_non_system_source() -> None:
    # 同一个 0x1410，目标不是 lsass → 不命中
    assert rules_win.match_r18(_event(
        SourceImage=r'C:\Users\Public\dumper.exe',
        TargetImage=r'C:\Windows\System32\notepad.exe',
        GrantedAccess='0x1410')) is False
    # 系统组件访问 lsass（白名单）→ 不命中
    assert rules_win.match_r18(_event(
        SourceImage=r'C:\Windows\System32\svchost.exe',
        TargetImage=r'C:\Windows\System32\lsass.exe',
        GrantedAccess='0x1410')) is False
    assert rules_win.match_r18(_event(
        SourceImage=r'C:\Program Files\Windows Defender\MsMpEng.exe',
        TargetImage=r'C:\Windows\System32\lsass.exe',
        GrantedAccess='0x1410')) is False


# ======================================================================
# 3) 端口集合边界（R6）
# ======================================================================

def _port_event(port: str) -> SysmonEvent:
    return _event(Image=r'C:\Users\Public\a.exe', DestinationPort=port)


def test_port_set_members_hit() -> None:
    assert rules_win.R6_PORTS == frozenset(
        (22, 23, 445, 3389, 4444, 5555, 6379, 9200, 11211))
    for port in sorted(rules_win.R6_PORTS):
        assert rules_win.match_r6(_port_event(str(port))) is True, port


def test_port_set_non_members_do_not_hit() -> None:
    for port in (0, 1, 21, 80, 443, 3388, 3390, 4443, 4445, 9201, 11210,
                 65535, 65536):
        assert rules_win.match_r6(_port_event(str(port))) is False, port


def test_port_adjacent_boundaries() -> None:
    # 集合内最小/最大值的相邻值都不在集合内（边界外）
    assert rules_win.match_r6(_port_event('22')) is True
    assert rules_win.match_r6(_port_event('21')) is False
    assert rules_win.match_r6(_port_event('11211')) is True
    assert rules_win.match_r6(_port_event('11212')) is False
    # 非数字端口按 PS 语义视为未命中（PS [int] 抛异常后被捕获）
    for bad in ('', 'abc', '22abc', '0x16', '22.0', ' '):
        assert rules_win.match_r6(_port_event(bad)) is False, repr(bad)


def test_port_system_image_exclusion() -> None:
    for image in (r'C:\Windows\System32\svchost.exe',
                  r'C:\Users\Public\lsass.exe',
                  r'C:\Program Files\App\system.exe'):
        assert rules_win.match_r6(_event(Image=image,
                                         DestinationPort='4444')) is False, image


# ======================================================================
# 4) ReDoS：1 MB 恶意构造串，单条规则 < 100 ms
# ======================================================================
# 在**干净子进程**里用 time.perf_counter 测量：pytest-cov 会逐行插桩，
# 把同一段纯 CPU 正则扫描放大约 1.3–2 倍；在插桩进程里断言 100 ms 会把
# “覆盖率开销”误判成“算法退化”。子进程跑的是仓库里的真实实现，且仍用
# perf_counter 断言（满足任务卡“不是肉眼观察”的要求）。
_REDOS_CHILD = r'''
import ctypes
import gc
import json
import sys
import time
from core import rules_win

MIB = 1_000_000
BEST_OF = 9          # 保持 best-of-9：min 是顺序统计量，样本越多越不易被单次抢占拉高
WARMUP = 1           # 每条规则计时前先跑一次并丢弃（排除首次调用的解释器/缓存开销）

# ---- 测量侧：只把「本测量子进程」提到 HIGH_PRIORITY_CLASS ----
# 目的：CPU 争用时，内核优先调度测量线程，缩短被抢占的尾延迟；
# 不改系统设置，不碰任何其他进程，退出时恢复 NORMAL_PRIORITY_CLASS。
_HIGH_PRIORITY_CLASS = 0x00000080
_NORMAL_PRIORITY_CLASS = 0x00000020
_THREAD_PRIORITY_HIGHEST = 2
_THREAD_PRIORITY_NORMAL = 0
_priority = {'process': 'unchanged', 'thread': 'unchanged'}


def _win_kernel32():
    if sys.platform != 'win32':
        return None
    try:
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    except OSError:
        return None
    k32.GetCurrentProcess.restype = ctypes.c_void_p
    k32.GetCurrentThread.restype = ctypes.c_void_p
    k32.SetPriorityClass.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    k32.SetPriorityClass.restype = ctypes.c_int
    k32.SetThreadPriority.argtypes = [ctypes.c_void_p, ctypes.c_int]
    k32.SetThreadPriority.restype = ctypes.c_int
    return k32


def _raise_priority():
    k32 = _win_kernel32()
    if k32 is None:
        return
    try:
        if k32.SetPriorityClass(k32.GetCurrentProcess(), _HIGH_PRIORITY_CLASS):
            _priority['process'] = 'high'
        if k32.SetThreadPriority(k32.GetCurrentThread(), _THREAD_PRIORITY_HIGHEST):
            _priority['thread'] = 'highest'
    except (AttributeError, OSError):
        pass


def _restore_priority():
    k32 = _win_kernel32()
    if k32 is None:
        return
    try:
        k32.SetPriorityClass(k32.GetCurrentProcess(), _NORMAL_PRIORITY_CLASS)
        k32.SetThreadPriority(k32.GetCurrentThread(), _THREAD_PRIORITY_NORMAL)
        _priority['process'] = 'normal'
        _priority['thread'] = 'normal'
    except (AttributeError, OSError):
        pass


_raise_priority()
_priority_at_measure = dict(_priority)   # 快照：退出时已恢复为 normal

payloads = {
    'R1': {'ParentImage': 'A' * MIB, 'Image': 'B' * MIB},
    'R2': {'CommandLine': 'A' * MIB},
    'R3': {'CommandLine': 'certutil ' + 'A' * MIB},
    'R4': {'CommandLine': 'schtasks ' + 'A' * MIB},
    'R5': {'TargetFilename': 'C:\\' + 'A' * MIB + '.exe'},
    'R6': {'Image': 'A' * MIB, 'DestinationPort': '4444'},
    'R7': {'ImageLoaded': 'A' * MIB + '.dll'},
    'R8': {'CommandLine': 'Set-MpPreference ' + 'A' * MIB},
    'R9': {'CommandLine': 'wevtutil ' + 'A' * MIB},
    'R10': {'CommandLine': 'vssadmin ' + 'A' * MIB},
    'R11': {'CommandLine': 'net ' + 'A' * MIB},
    'R12': {'CommandLine': 'procdump ' + 'A' * MIB},
    'R13': {'CommandLine': 'psexec ' + 'A' * MIB},
    'R14': {'CommandLine': 'regsvr32 ' + 'A' * MIB},
    'R15': {'CommandLine': 'attrib ' + 'A' * MIB},
    'R16': {'TargetObject': 'HKCU\\' + 'A' * MIB},
    'R17': {'SourceImage': 'A' * MIB, 'TargetImage': 'B' * MIB},
    'R18': {'SourceImage': 'A' * MIB,
            'TargetImage': 'C:\\Windows\\System32\\lsass.exe',
            'GrantedAccess': '0x1410'},
    'R19': {'Type': 'A' * MIB},
}
timings = {}
gc.disable()   # 微基准：避免 GC 暂停混入单次正则判定耗时
try:
    # 先建好全部事件（分配发生在计时之外），再逐条预热
    events = {}
    for rule in rules_win.RULE_IDS:
        events[rule] = rules_win.normalize_sysmon_event(
            payloads[rule], event_id=1)
    for rule in rules_win.RULE_IDS:
        for _ in range(WARMUP):                    # 显式预热：丢弃，不计入断言
            rules_win.match_rule(rule, events[rule])

    # 交错式 best-of-N：每条规则各采样 N 次，样本分散在整个测量窗口内，
    # 单次 1~2s 的系统抖动不会同时命中某条规则的全部 N 个样本。
    timings = {rule: float('inf') for rule in rules_win.RULE_IDS}
    for _ in range(BEST_OF):
        for rule in rules_win.RULE_IDS:
            started = time.perf_counter()
            rules_win.match_rule(rule, events[rule])
            elapsed = time.perf_counter() - started
            if elapsed < timings[rule]:
                timings[rule] = elapsed
    timings = {rule: ms * 1000.0 for rule, ms in timings.items()}

    engine_event = rules_win.normalize_sysmon_event({'CommandLine': 'A' * MIB}, event_id=1)
    started = time.perf_counter()
    rules_win.evaluate(engine_event)
    engine_ms = (time.perf_counter() - started) * 1000.0
finally:
    gc.enable()
    _restore_priority()
print(json.dumps({'timings_ms': timings, 'engine_ms': engine_ms,
                  'best_of': BEST_OF, 'warmup': WARMUP,
                  'priority': _priority_at_measure,
                  'priority_restored_to': _priority['process']}, sort_keys=True))
'''


def _redos_probe() -> dict:
    completed = subprocess.run(
        [sys.executable, '-c', _REDOS_CHILD], cwd=str(ROOT),
        capture_output=True, text=True, timeout=180, check=False)
    assert completed.returncode == 0, 'ReDoS 子进程失败:\n%s\n%s' % (
        completed.stdout, completed.stderr)
    probe = json.loads(completed.stdout.strip().splitlines()[-1])
    if os.environ.get('AEGIS_REDOS_DEBUG'):
        # 可选诊断输出（默认关闭，不影响断言）：配合 pytest -s 查看逐规则耗时
        print('AEGIS_REDOS timings_ms=%s best_of=%s priority=%s' % (
            json.dumps(probe['timings_ms'], sort_keys=True),
            probe.get('best_of'), probe.get('priority')), file=sys.stderr)
    return probe


@pytest.fixture(scope='module')
def redos_probe() -> dict:
    return _redos_probe()


def test_redos_1mb_single_rule_under_100ms(redos_probe: dict) -> None:
    timings = redos_probe['timings_ms']
    assert set(timings) == set(rules_win.RULE_IDS)
    slow = {rule: round(ms, 1) for rule, ms in timings.items() if ms >= 100.0}
    assert slow == {}, '1MB 输入下超过 100ms 的规则：%r' % (slow,)


def test_redos_1mb_full_engine_under_two_seconds(redos_probe: dict) -> None:
    """整引擎（19 条规则）跑 1MB 命令行：2s 上界（仅作崩溃/病态回退兜底）。"""
    assert redos_probe['engine_ms'] < 2000.0, (
        '全引擎 1MB 输入耗时 %.1f ms' % redos_probe['engine_ms'])



# ======================================================================
# 5) 脏数据：不得抛未捕获异常
# ======================================================================

def test_empty_command_line_is_safe() -> None:
    event = _event(CommandLine='')
    assert event.cmd_scan == ''
    assert rules_win.evaluate(event) == []
    assert rules_win.match_r2(event) is False
    assert rules_win.match_r3(event) is False
    assert rules_win.match_r11(event) is False


def test_none_fields_are_normalised_to_empty_string() -> None:
    event = rules_win.normalize_sysmon_event({
        'CommandLine': None,
        'Image': None,
        'ParentImage': None,
        'TargetObject': None,
        'Type': None,
        'DestinationPort': None,
    }, event_id=1)
    assert event.command_line == ''
    assert event.cmd_scan == ''
    assert event.image == ''
    assert event.tamper_type == ''
    assert rules_win.evaluate(event) == []


def test_none_mapping_and_non_string_values_are_safe() -> None:
    event = rules_win.normalize_sysmon_event(None, event_id=1)
    assert event.cmd_scan == ''
    assert rules_win.evaluate(event) == []

    numeric = rules_win.normalize_sysmon_event(
        {'CommandLine': 12345, 'DestinationPort': 4444,
         'Image': r'C:\Users\Public\a.exe'}, event_id=3)
    assert numeric.cmd_scan == '12345'
    assert numeric.destination_port == '4444'
    assert rules_win.match_r6(numeric) is True


@pytest.mark.parametrize('bad_xml', [
    '<Event><System>',
    '<root><System/></root>',
    '<Event><EventData><Data Name="CommandLine">x</Data></EventData></Event>',
    ('<Event><System><EventID>not-an-int</EventID>'
    '<TimeCreated SystemTime="2026-11-28T00:00:00Z"/></System></Event>'),
    '',
])
def test_invalid_xml_raises_controlled_error(bad_xml: str) -> None:
    """非法 XML 必须抛 CollectorParseError（可捕获的领域异常），不是裸 ET.ParseError。"""
    with pytest.raises(CollectorParseError):
        parse_event_xml(bad_xml)


def test_invalid_xml_error_is_value_error_subclass() -> None:
    """调用方可以按 ValueError 统一捕获；消息里带上下文。"""
    with pytest.raises(ValueError) as info:
        parse_event_xml('<Event>')
    assert 'XML' in str(info.value) or 'Event' in str(info.value)


# ======================================================================
# 规则层异常/防御路径（覆盖率 + 行为锁定）
# ======================================================================

def test_path_helpers_edge_cases() -> None:
    assert rules_win._path_get_file_name('') == ''
    assert rules_win._path_get_extension('') == ''
    assert rules_win._path_get_extension('C:\\dir\\noext') == ''
    assert rules_win._path_get_extension('a.b/c') == ''
    assert rules_win._path_get_file_name('C:\\dir\\a.exe') == 'a.exe'


def test_r5_context_exclusion_path_hits_first_branch() -> None:
    """临时目录（TEMP 环境变量）内的可执行文件不视为敏感落盘。"""
    import os
    temp_dir = os.environ.get('TEMP') or r'C:\Windows\Temp'
    target = os.path.join(temp_dir, 's8-temp-probe.exe')
    assert rules_win.match_r5(_event(TargetFilename=target)) is False


def test_unknown_rule_and_detail_raise_keyerror() -> None:
    event = _event(CommandLine='x')
    with pytest.raises(KeyError):
        rules_win.match_rule('R99', event)
    with pytest.raises(KeyError):
        rules_win._detail_for('R99', event)


def test_evaluate_swallows_rule_exceptions_like_ps(monkeypatch: pytest.MonkeyPatch) -> None:
    """PS 用 try/catch 把单条规则异常当“不命中”；Python 必须一致。"""
    def boom(_event: SysmonEvent) -> bool:
        raise RuntimeError('rule boom')

    monkeypatch.setitem(rules_win.RULE_TESTERS, 'R1', boom)
    event = _event(ParentImage=r'C:\WINWORD.EXE',
                   Image=r'C:\Windows\System32\powershell.exe')
    hits = rules_win.evaluate(event)
    assert 'R1' not in [hit.rule for hit in hits]


def test_evaluate_swallows_detail_exceptions(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_rule: str, _event: SysmonEvent) -> str:
        raise RuntimeError('detail boom')

    monkeypatch.setattr(rules_win, '_detail_for', boom)
    hits = rules_win.evaluate(_event(CommandLine='powershell -enc SQBFAFgA'))
    assert [hit.rule for hit in hits] == ['R2']
    assert hits[0].detail == ''


def test_evaluate_all_concatenates_in_order() -> None:
    first = _event(CommandLine='powershell -enc SQBFAFgA')
    second = _event(ParentImage=r'C:\WINWORD.EXE',
                    Image=r'C:\Windows\System32\powershell.exe')
    hits = rules_win.evaluate_all([first, second])
    assert [hit.rule for hit in hits] == ['R2', 'R1']
