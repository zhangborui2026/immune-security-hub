#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S7 双跑长稳：v1 PowerShell 与 v2 Python 消费**同一批 Sysmon 事件**并逐条对齐比较。

## 为什么要“同一批”

``tools/compare-collectors.py``（S1）已经证明两套实现能把同一条 Sysmon 事件
规范化成**逐字段一致**的对象。S7 要证明的是再往上一层：**同一批事件喂进两套
规则引擎，产出的告警流也一致**。因此本工具不依赖“两边各自订阅、事后碰运气对齐”，
而是每个周期把一段**闭合时间窗**读成一个中立批次（``batch.jsonl``），再把它
原样交给两边：

* v1：临时 PS 脚本 dot-source ``C:\\Ops\\computer\\Sysmon-Collector.ps1 -LoadOnly``
  （**只读**，不修改 ``C:\\Ops`` 任何文件），调用 v1 自己的
  ``ConvertFrom-SysmonEventData`` + ``Invoke-RuleEngine``；
* v2：``core.rules_win.normalize_sysmon_event`` + ``core.rules_win.evaluate``。

两边都以 ``(EventRecordID, rule)`` 为身份键逐条比较 14 个告警字段。

## 两级口径（报告里必须分开写，不得混用）

**Tier A · 规则层（主指标，``--accept-diff-pct`` 只对这一层生效）**

    同一 batch → 两边都跑“纯规则”（v1 传 ``-Immune $null``，即不做免疫耐受压制；
    也不经过 ``Write-Alert`` 的速率限制）→ 逐条比较。

这一层隔离了规则语义：任何差异都只能是规则实现不等价。

**Tier B · 生产流水线（观测口径，只报告不判定）**

    v1：``Sysmon-Collector.ps1 -Follow -Quiet``（真实生产路径：免疫耐受 + 速率限制
        + 每轮 200 条采集上限）
    v2：``collector.sysmon.subscribe`` → ``core.rules_win.evaluate`` → JSONL
        （v2 目前**尚未实现**免疫耐受与速率限制，见 docs/v2/soak-report.md）
    → 两边的告警流按 (rule, ts, image, cmdline, target, dest, pid, parentPid) 对齐。

Tier B 的差异按四类归因（A 白名单压制 / B 速率抑制或采集上限丢事件 / C 边界时差 /
D v2 遗漏）。归因 A 是**精确的**：每周期额外用 v1 自己的白名单跑一遍，直接记录
被压制事件的 ``EventRecordID``，不做任何反推。

## 安全红线（本工具遵守）

* 只读 ``C:\\Ops``：v1 侧仅执行 ``Sysmon-Collector.ps1``（``-Follow`` / ``-LoadOnly``），
  ``-OutFile`` 一律指向本次运行目录，绝不写 ``C:\\Logs`` 或 ``C:\\Ops``；
* 不停止 Sysmon、不动 ``AegisEngine`` / ``AegisWatchdog`` 服务、不写注册表 Run 键；
* 不修改任何判���条件；差异只报告，不“抹平”。

## 用法

    # 冒烟 / 分段实测（分钟）
    & 'C:\\Tools\\Miniconda3\\python.exe' tools/soak-v2.py --minutes 35

    # 24 小时全量（本卡未执行，见报告）
    & 'C:\\Tools\\Miniconda3\\python.exe' tools/soak-v2.py --hours 24 \\
        --out docs/v2/soak-24h.json --out-md docs/v2/soak-24h-report.md

    # 由已有结果重新生成 Markdown（不重跑）
    & 'C:\\Tools\\Miniconda3\\python.exe' tools/soak-v2.py report \\
        --result <result.json> --out-md docs/v2/soak-report.md

退出码：0 = 达标（差异率 ≤ 阈值且无内存泄漏）；1 = 未达标；2 = 运行失败。
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collector import CORE_EVENT_IDS, INJECTION_EVENT_IDS, read_events  # noqa: E402
from core import rules_win  # noqa: E402
from core.rules_win import _FIELD_MAP, normalize_sysmon_event  # noqa: E402
from service.engine import to_rules_event  # noqa: E402

try:  # 内存采样优先用 psutil；缺失时退回 ctypes（本项目零依赖原则）
    import psutil  # type: ignore
except ImportError:  # pragma: no cover - 本机有 psutil，回退分支仅在精简环境触发
    psutil = None  # type: ignore


# ======================================================================
# 常量
# ======================================================================

#: v1 生产实现的**唯一**来源（只读）。AMSI/杀软按路径白名单，只有这个路径可执行。
PS_COLLECTOR = Path(r'C:\Ops\computer\Sysmon-Collector.ps1')
#: v1 侧一律以 ``C:\Ops`` 为工作目录执行（任务卡 §“本机实测约束”）。
OPS_ROOT = Path(r'C:\Ops')
#: worktree 内的 v1 副本：仅用于**比对哈希**（证明来源一致），永不执行。
PS_COLLECTOR_WORKTREE = ROOT / 'computer' / 'Sysmon-Collector.ps1'
#: Windows PowerShell 5.1（本机无 pwsh 7）。
POWERSHELL = shutil.which('powershell') or 'powershell.exe'

_AMSI_MARKERS = ('blocked by your antivirus', 'contained malicious content')

#: 告警记录里参与逐字段比较的键（**v1 告警对象的原字段名**，不重命名，
#: 便于人工拿 ``C:\Logs\Sysmon-Alerts.jsonl`` 直接对照）。
ALERT_FIELDS: Tuple[str, ...] = (
    'ts', 'rule', 'ruleName', 'level', 'technique',
    'image', 'parent', 'cmdline', 'target', 'dest', 'detail',
    'pid', 'parentPid',
)

#: 中性批次的字段全集：键是 Sysmon ``EventData`` 的 ``Name``，值是 v2 事件属性名。
#: 直接复用 :data:`core.rules_win._FIELD_MAP`，两处映射不可能漂移。
#:
#: **一处刻意覆盖**：``CommandLine`` 必须携带**完整**命令行（``cmd_scan``）。
#: 若携带 ``command_line``（600 字符截断后的展示字段），两边都会按截断文本判定，
#: 直接丢掉 v1.4.4 / P0-4 修好的“超长命令行”检测能力 —— R2/R13 会漏检。
#: 实测证据：本工具首跑（用 ``command_line``）40 分钟 Tier A 只有 404 条命中，
#: 而生产流 v2 侧 492 条，差的 88 条全部是 R13(44)/R2(43)/R4(1) —— 即长命令行样本。
_BATCH_FIELD_OVERRIDES: Dict[str, str] = {'CommandLine': 'cmd_scan'}
BATCH_FIELDS: Tuple[Tuple[str, str], ...] = tuple(
    (ps_name, _BATCH_FIELD_OVERRIDES.get(ps_name, py_name))
    for ps_name, py_name in _FIELD_MAP.items()
)

#: 实时窗口终点比“现在”早多少秒（保证窗口已闭合，两边读到的是同一段）。
END_GUARD_SECONDS = 5
#: 每次时间窗读取的事件上限（远大于实测速率 ~8.5 条/秒 × 10 分钟，截断即告警）。
DEFAULT_MAX_EVENTS = 60000
DEFAULT_INJECTION_MAX_EVENTS = 20000
#: 边界时差的判定带宽：运行开始/结束前后这段时间内的告警允许“只在一边出现”。
START_BOUNDARY_SECONDS = 120
END_BOUNDARY_SECONDS = 90


# ======================================================================
# 小工具
# ======================================================================

def now_text(moment: Optional[datetime] = None) -> str:
    """本地时间文本 ``yyyy-MM-ddTHH:mm:ss``（与 v1 告警 ``ts`` 同格式）。"""
    return (moment or datetime.now()).strftime('%Y-%m-%dT%H:%M:%S')


def parse_ts(text: str) -> Optional[datetime]:
    """解析告警 ``ts``/时间窗文本；失败返回 ``None``（不抛异常，避免整轮崩）。"""
    for fmt in ('%Y-%m-%dT%H:%M:%S', '%Y-%m-%dT%H:%M:%S.%f'):
        try:
            return datetime.strptime(text, fmt)
        except (TypeError, ValueError):
            continue
    try:
        return datetime.fromisoformat(str(text))
    except (TypeError, ValueError):
        return None


def sha256_file(path: Path) -> str:
    """返回文件 SHA256（小写十六进制）；文件不存在返回 ``''``。"""
    if not path.is_file():
        return ''
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def git_head(root: Path) -> str:
    """读 ``.git`` 得到当前 commit（git 不在 PATH，故不用子进程；兼容 worktree）。"""
    dot_git = root / '.git'
    gitdir = dot_git
    try:
        if dot_git.is_file():
            # worktree：``.git`` 是文本文件，内容形如 ``gitdir: C:/Ops/.git/worktrees/S7``
            text = dot_git.read_text(encoding='utf-8', errors='replace').strip()
            if not text.lower().startswith('gitdir:'):
                return ''
            target = text.split(':', 1)[1].strip()
            gitdir = Path(target)
            if not gitdir.is_absolute():
                gitdir = (root / target).resolve()
    except OSError:
        return ''
    # worktree 的分支 ref 在“公共 gitdir”里（``commondir`` 指向），只有 HEAD/index 在本地
    bases = [gitdir]
    try:
        common_file = gitdir / 'commondir'
        if common_file.is_file():
            common = Path(common_file.read_text(encoding='utf-8', errors='replace').strip())
            if not common.is_absolute():
                common = (gitdir / common).resolve()
            bases.append(common)
    except OSError:
        pass
    try:
        head = (gitdir / 'HEAD').read_text(encoding='utf-8', errors='replace').strip()
    except OSError:
        return ''
    if not head.startswith('ref: '):
        return head
    ref = head[5:].strip()
    for base in bases:
        ref_path = base / ref
        if ref_path.is_file():
            return ref_path.read_text(encoding='utf-8', errors='replace').strip()
    for base in bases:
        packed = base / 'packed-refs'
        if packed.is_file():
            found = _scan_packed_refs(packed, ref)
            if found:
                return found
    return head


def _scan_packed_refs(path: Path, ref: str) -> str:
    """在 ``packed-refs`` 里查某个 ref 的 commit。"""
    try:
        for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
            parts = line.strip().split()
            if len(parts) == 2 and parts[1] == ref:
                return parts[0]
    except OSError:
        pass
    return ''


def read_jsonl(path: Path) -> Tuple[List[Dict[str, Any]], int]:
    """读 JSONL，返回（记录列表, 损坏行数）。空行忽略；损坏行计数不抛异常。"""
    records: List[Dict[str, Any]] = []
    if not path.is_file():
        return records, 0
    broken = 0
    with path.open('r', encoding='utf-8-sig', errors='replace') as handle:
        for line in handle:
            # PS 5.1 的 ``Add-Content -Encoding UTF8`` 可能反复写入 BOM，逐行剥掉
            text = line.strip().lstrip('\ufeff')
            if not text:
                continue
            try:
                item = json.loads(text)
            except ValueError:
                broken += 1
                continue
            if isinstance(item, dict):
                records.append(item)
            else:
                broken += 1
    return records, broken


def write_json(path: Path, payload: Any) -> None:
    """写 JSON（UTF-8 无 BOM、缩进 2、保留中文）。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


class _MemoryCounters(ctypes.Structure):
    """``PROCESS_MEMORY_COUNTERS``（只用到 WorkingSetSize）。"""

    _fields_ = [
        ('cb', ctypes.c_ulong),
        ('PageFaultCount', ctypes.c_ulong),
        ('PeakWorkingSetSize', ctypes.c_size_t),
        ('WorkingSetSize', ctypes.c_size_t),
        ('QuotaPeakPagedPoolUsage', ctypes.c_size_t),
        ('QuotaPagedPoolUsage', ctypes.c_size_t),
        ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t),
        ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
        ('PagefileUsage', ctypes.c_size_t),
        ('PeakPagefileUsage', ctypes.c_size_t),
    ]


def working_set_bytes(pid: int) -> Optional[int]:
    """返回进程工作集字节数；进程已退出/无权限返回 ``None``（绝不伪造 0）。

    先试 psutil（偶发 ``AccessDenied``/``NoSuchProcess``，重试两次），再退回 ctypes。
    """
    if not pid:
        return None
    if psutil is not None:
        for attempt in range(3):
            try:
                return int(psutil.Process(pid).memory_info().rss)
            except (psutil.NoSuchProcess,):
                return None
            except (psutil.AccessDenied, OSError):
                if attempt == 2:
                    break
                time.sleep(0.2)
    try:  # 零依赖回退（也覆盖 psutil 读不到的情况）
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        psapi = ctypes.WinDLL('psapi', use_last_error=True)
        handle = kernel32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            counters = _MemoryCounters()
            counters.cb = ctypes.sizeof(_MemoryCounters)
            if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return None
            return int(counters.WorkingSetSize)
        finally:
            kernel32.CloseHandle(handle)
    except (AttributeError, OSError, ValueError):
        return None


def mb(value: Optional[int]) -> Optional[float]:
    """字节 → MB（两位小数）；``None`` 原样返回。"""
    return None if value is None else round(value / (1024.0 * 1024.0), 2)


def pct(new: Optional[float], old: Optional[float]) -> Optional[float]:
    """增长率百分比；分母缺失/为 0 返回 ``None``。"""
    if new is None or old in (None, 0):
        return None
    return round((new - old) / old * 100.0, 2)


def _peak(values: Iterable[Optional[float]]) -> Optional[float]:
    """非空最大值；全为 ``None`` 时返回 ``None``（不把缺失当成 0）。"""
    present = [v for v in values if v is not None]
    return max(present) if present else None


def _ensure_utf8_stdout() -> None:
    """把 stdout/stderr 切到 UTF-8：本机默认 GBK，打印含 ``\\ufffd`` 的日志会崩。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding='utf-8', errors='replace')  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def _rule_sort_key(rule: str) -> int:
    """``R1`` < ``R2`` < … < ``R19``（按数字而非字典序）。"""
    digits = str(rule)[1:]
    return int(digits) if digits.isdigit() else 99


# ======================================================================
# v1 侧：临时 PS 脚本（只 dot-source，不修改 C:\Ops）
# ======================================================================

#: 把一批事件按 v1 自己的口径跑两遍规则引擎：
#:   ① ``-Immune $null``  —— 纯规则命中（Tier A，与 v2 口径一致）；
#:   ② ``-Immune $immune`` —— 带上 v1 真实白名单，只为记录**被压制事件的 RecordId**
#:      （Tier B 归因用；不反推、不重实现 ``Test-ImmuneSuppressed``）。
#: 输出全为 ASCII（PS 5.1 ``ConvertTo-Json`` 会把非 ASCII 转成 ``\uXXXX``），
#: 读取侧按 UTF-8 解析即可。
_PS_REPLAY_SCRIPT = r"""
param(
    [Parameter(Mandatory=$true)][string]$Collector,
    [Parameter(Mandatory=$true)][string]$Batch,
    [Parameter(Mandatory=$true)][string]$OutRule,
    [Parameter(Mandatory=$true)][string]$OutSuppressed,
    [Parameter(Mandatory=$true)][string]$OutImmuneHits,
    [switch]$WithImmune
)
$ErrorActionPreference = 'Stop'
. $Collector -LoadOnly

$inv = [System.Globalization.CultureInfo]::InvariantCulture
$ruleLines = New-Object 'System.Collections.Generic.List[string]'
$immuneLines = New-Object 'System.Collections.Generic.List[string]'
$suppressedIds = New-Object 'System.Collections.Generic.List[string]'

$immune = $null
if ($WithImmune) { $immune = Get-ImmuneTolerance }
# dot-source 后 $script:Stats 属于本脚本作用域；缺失时补一个，避免压制计数读成 $null
if ($null -eq $script:Stats) {
    $script:Stats = [ordered]@{ collected = 0; matched = 0; suppressed = 0; rateLimited = 0; elapsedMs = 0 }
}

function ConvertTo-HitLine {
    param($RecordId, $Hit)
    $o = [ordered]@{}
    $o['record_id'] = [long]$RecordId
    $o['ts']        = ([datetime]$Hit.ts).ToString('yyyy-MM-ddTHH:mm:ss')
    $o['rule']      = [string]$Hit.rule
    $o['ruleName']  = [string]$Hit.ruleName
    $o['level']     = [string]$Hit.level
    $o['technique'] = [string]$Hit.technique
    $o['image']     = [string]$Hit.image
    $o['parent']    = [string]$Hit.parent
    $o['cmdline']   = [string]$Hit.cmdline
    $o['target']    = [string]$Hit.target
    $o['dest']      = [string]$Hit.dest
    $o['detail']    = [string]$Hit.detail
    $o['pid']       = [string]$Hit.pid
    $o['parentPid'] = [string]$Hit.parentPid
    return ($o | ConvertTo-Json -Compress -Depth 4)
}

foreach ($line in [System.IO.File]::ReadLines($Batch)) {
    if (-not $line.Trim()) { continue }
    $o = $line | ConvertFrom-Json
    $data = @{}
    foreach ($p in $o.data.PSObject.Properties) { $data[$p.Name] = [string]$p.Value }
    $time = [datetime]::Parse([string]$o.time, $inv,
                              [System.Globalization.DateTimeStyles]::RoundtripKind)
    $norm = ConvertFrom-SysmonEventData -Data $data -TimeCreated $time -EventId ([int]$o.event_id)

    # ① 纯规则（Tier A 口径）
    foreach ($hit in @(Invoke-RuleEngine -Event $norm -Immune $null)) {
        $ruleLines.Add((ConvertTo-HitLine $o.record_id $hit))
    }

    # ② 真实白名单（只取压制决策）
    if ($WithImmune) {
        $before = [int]$script:Stats.suppressed
        foreach ($hit in @(Invoke-RuleEngine -Event $norm -Immune $immune)) {
            $immuneLines.Add((ConvertTo-HitLine $o.record_id $hit))
        }
        if ([int]$script:Stats.suppressed -gt $before) {
            $suppressedIds.Add([string]$o.record_id)
        }
    }
}

$utf8 = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($OutRule, $ruleLines, $utf8)
[System.IO.File]::WriteAllLines($OutImmuneHits, $immuneLines, $utf8)
[System.IO.File]::WriteAllLines($OutSuppressed, $suppressedIds, $utf8)
Write-Output ('PS_RULE_HITS=' + $ruleLines.Count + ' PS_IMMUNE_HITS=' + $immuneLines.Count +
              ' PS_SUPPRESSED=' + $suppressedIds.Count)
"""


def _write_ps_script(path: Path) -> None:
    """写临时 PS 脚本（正文全 ASCII；BOM 让 PS 5.1 无歧义解析）。"""
    path.write_text(_PS_REPLAY_SCRIPT, encoding='utf-8-sig')


def run_ps_replay(script_path: Path, batch_path: Path, out_dir: Path, *,
                  with_immune: bool = True) -> Dict[str, Any]:
    """用 v1 实现回放一批事件，返回（rule 命中, 白名单压制 id, 白名单命中, 耗时）。

    :raises RuntimeError: PS 侧执行失败（含 AMSI 拦截的明确提示）
    """
    rule_out = out_dir / 'ps-hits.jsonl'
    suppressed_out = out_dir / 'ps-suppressed.txt'
    immune_out = out_dir / 'ps-hits-immune.jsonl'
    command = [
        POWERSHELL, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', str(script_path),
        '-Collector', str(PS_COLLECTOR),
        '-Batch', str(batch_path),
        '-OutRule', str(rule_out),
        '-OutSuppressed', str(suppressed_out),
        '-OutImmuneHits', str(immune_out),
    ]
    if with_immune:
        command.append('-WithImmune')
    started = time.monotonic()
    completed = subprocess.run(command, capture_output=True, cwd=str(OPS_ROOT), timeout=1800)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    stdout = completed.stdout.decode('utf-8', 'replace')
    stderr = completed.stderr.decode('utf-8', 'replace')
    if completed.returncode != 0:
        combined = (stdout + stderr).lower()
        if any(marker in combined for marker in _AMSI_MARKERS):
            raise RuntimeError(
                'v1 侧被 AMSI 拦截（杀软只放行 C:\\Ops 路径）。请确认以 %s 为工作目录、'
                '采集器路径为 %s。\n--- stdout ---\n%s\n--- stderr ---\n%s'
                % (OPS_ROOT, PS_COLLECTOR, stdout, stderr)
            )
        raise RuntimeError(
            'v1 侧回放失败（exit=%d）\n--- stdout ---\n%s\n--- stderr ---\n%s'
            % (completed.returncode, stdout, stderr)
        )
    hits, broken = read_jsonl(rule_out)
    immune_hits, _ = read_jsonl(immune_out)
    suppressed_ids = set()
    if suppressed_out.is_file():
        for line in suppressed_out.read_text(encoding='utf-8-sig', errors='replace').splitlines():
            line = line.strip()
            if line:
                suppressed_ids.add(int(line))
    return {
        'hits': hits,
        'immune_hits': immune_hits,
        'suppressed_ids': suppressed_ids,
        'elapsed_ms': elapsed_ms,
        'broken_lines': broken,
        'stdout': stdout.strip(),
    }


# ======================================================================
# 批次：把一段闭合时间窗读成中立 JSONL（Python 侧读通道，两边共用）
# ======================================================================

def dump_batch(since: datetime, until: datetime, path: Path, *,
               include_image_load: bool = False,
               max_events: int = DEFAULT_MAX_EVENTS,
               injection_max_events: int = DEFAULT_INJECTION_MAX_EVENTS) -> Dict[str, Any]:
    """读 ``[since, until]`` 的 Sysmon 事件并写成中立批次文件，返回统计。

    先读成列表再落盘：``read_events`` 本身返回列表，分开做便于在日志里
    区分「卡在读取」与「卡在写盘」。
    """
    started = time.monotonic()
    events = read_events(
        since=since,
        until=until,
        include_image_load=include_image_load,
        max_events=max_events,
        injection_max_events=injection_max_events,
    )
    read_ms = int((time.monotonic() - started) * 1000)
    by_event_id: Counter = Counter()
    lines: List[str] = []
    for collected in events:
        event = collected.event
        data = {ps_name: getattr(event, py_name) for ps_name, py_name in BATCH_FIELDS}
        record = {
            'record_id': collected.record_id,
            'event_id': event.event_id,
            'time': now_text(event.time_created or datetime.now()),
            'data': data,
        }
        lines.append(json.dumps(record, ensure_ascii=False))
        by_event_id[event.event_id] += 1
    path.write_text('\n'.join(lines) + ('\n' if lines else ''), encoding='utf-8')
    core_ids = set(CORE_EVENT_IDS)
    injection_ids = set(INJECTION_EVENT_IDS)
    core_count = sum(count for eid, count in by_event_id.items() if eid in core_ids)
    injection_count = sum(count for eid, count in by_event_id.items() if eid in injection_ids)
    return {
        'events': len(lines),
        'by_event_id': dict(sorted(by_event_id.items())),
        'truncated': core_count >= max_events or injection_count >= injection_max_events,
        'read_ms': read_ms,
    }


# ======================================================================
# v2 侧：纯规则命中（与 v1 ``-Immune $null`` 同口径）
# ======================================================================

def python_hits(batch_path: Path) -> Tuple[List[Dict[str, Any]], int]:
    """对中立批次跑 v2 规则引擎，返回（v1 字段名的告警列表, 坏行数）。"""
    hits: List[Dict[str, Any]] = []
    broken = 0
    with batch_path.open('r', encoding='utf-8') as handle:
        for line in handle:
            text = line.strip()
            if not text:
                continue
            try:
                record = json.loads(text)
            except ValueError:
                broken += 1
                continue
            # 必须把批次里的时间戳传进规范化：否则 ``time_created`` 为 None，
            # 告警 ``ts`` 会变成“当前时刻”，与 v1 对不上（也就无法逐字段比 ts）。
            event = normalize_sysmon_event(record.get('data'), int(record['event_id']),
                                           parse_ts(record.get('time')))
            for hit in rules_win.evaluate(event):
                dest = ('%s:%s' % (event.destination_ip, event.destination_port)
                        if event.destination_ip else '')
                hits.append({
                    'record_id': int(record['record_id']),
                    'ts': now_text(event.time_created or datetime.now()),
                    'rule': hit.rule,
                    'ruleName': hit.rule_name,
                    'level': hit.level,
                    'technique': hit.technique,
                    'image': event.image,
                    'parent': event.parent_image,
                    'cmdline': event.command_line,
                    'target': event.target_filename or event.image_loaded,
                    'dest': dest,
                    'detail': hit.detail,
                    'pid': event.process_id,
                    'parentPid': event.parent_process_id,
                })
    return hits, broken


# ======================================================================
# 比较
# ======================================================================

def _normalize(value: Any) -> str:
    """统一成字符串比较（PS 侧 ``$null`` 已在脚本里转成 ``''``）。"""
    return '' if value is None else str(value)


def compare_hits(python: Sequence[Dict[str, Any]], ps: Sequence[Dict[str, Any]], *,
                 max_details: int = 500) -> Dict[str, Any]:
    """逐条逐字段比较两边的规则命中，返回差异明细。

    身份键 ``(record_id, rule)``：同一条事件允许命中多条规则，但一条事件对同一条
    规则只可能命中一次，因此该键唯一。
    """
    py_map = {(int(h['record_id']), _normalize(h['rule'])): h for h in python}
    ps_map = {(int(h['record_id']), _normalize(h['rule'])): h for h in ps}
    diffs: List[Dict[str, Any]] = []
    for key in sorted(set(py_map) | set(ps_map)):
        if key not in py_map:
            diffs.append({'kind': 'MISSING_IN_V2', 'record_id': key[0], 'rule': key[1]})
            continue
        if key not in ps_map:
            diffs.append({'kind': 'MISSING_IN_V1', 'record_id': key[0], 'rule': key[1]})
            continue
        left, right = py_map[key], ps_map[key]
        for field in ALERT_FIELDS:
            if field == 'rule':
                continue  # 已是身份键之一
            a, b = _normalize(left.get(field)), _normalize(right.get(field))
            if a != b:
                diffs.append({
                    'kind': 'FIELD_DIFF', 'record_id': key[0], 'rule': key[1],
                    'field': field, 'v2': a, 'v1': b,
                })
    return {
        'v2_count': len(python),
        'v1_count': len(ps),
        'diff_count': len(diffs),
        'diff_rate_pct': round(
            (len(diffs) / max(len(python), len(ps), 1)) * 100.0, 4) if diffs else 0.0,
        'diffs': diffs[:max_details],
        'diffs_truncated': max(0, len(diffs) - max_details),
    }


# ======================================================================
# v2 长跑 worker（子进程；独立进程才谈得上内存曲线）
# ======================================================================

def _v2_alert_line(collected: Any, session_id: int) -> List[Dict[str, Any]]:
    """把一个订阅事件的所有命中转成告警行（字段与 v1 告警同义，另附 record_id）。"""
    from service.alerts import Alert  # 局部导入：worker 之外不需要

    event = collected.event
    topic = to_rules_event(event)
    lines: List[Dict[str, Any]] = []
    for hit in rules_win.evaluate(topic):
        alert = Alert(
            time=now_text(event.time_created or datetime.now()),
            session_id=session_id,
            rule=hit.rule,
            rule_name=hit.rule_name,
            level=hit.level,
            technique=hit.technique,
            detail=hit.detail,
            event_id=int(event.event_id),
            record_id=int(collected.record_id),
            image=event.image,
            command_line=event.command_line,
            user=event.user,
            pid=os.getpid(),
        )
        record = alert.to_dict()
        # 对齐用附加字段（v1 告警里有、v2 Alert 契约里没有的）
        record['parent'] = event.parent_image
        record['parentPid'] = event.parent_process_id
        record['event_pid'] = event.process_id
        record['target'] = event.target_filename or event.image_loaded
        record['dest'] = ('%s:%s' % (event.destination_ip, event.destination_port)
                          if event.destination_ip else '')
        lines.append(record)
    return lines


def cmd_v2follow(args: argparse.Namespace) -> int:
    """长跑 worker：实时订阅 Sysmon，跑 v2 规则，写告警 JSONL，直到 stop 文件出现。"""
    from collector import subscribe
    from service.alerts import process_session_id

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    stop_file = Path(args.stop_file) if args.stop_file else None
    stop = threading.Event()

    def _watch_stop() -> None:
        """轮询 stop 文件；出现即置位（worker 无控制台，不能靠 Ctrl+C）。"""
        while not stop.is_set():
            if stop_file is not None and stop_file.exists():
                stop.set()
                return
            stop.wait(0.5)

    if stop_file is not None:
        threading.Thread(target=_watch_stop, daemon=True).start()

    session_id = process_session_id()
    written = 0
    with out.open('a', encoding='utf-8', newline='\n') as handle:
        for collected in subscribe(include_image_load=args.include_image_load, stop_event=stop):
            for record in _v2_alert_line(collected, session_id):
                handle.write(json.dumps(record, ensure_ascii=False) + '\n')
                written += 1
            if written:
                handle.flush()
                os.fsync(handle.fileno())
    print('v2follow 退出：写出告警 %d 条' % written)
    return 0


# ======================================================================
# Tier B：生产流水线口径的事后对齐
# ======================================================================

def _v1_key(alert: Dict[str, Any]) -> Tuple[str, ...]:
    """v1 告警的流水线对齐键（**不含 level/ruleName/detail**：速率抑制会改写它们）。"""
    return (
        _normalize(alert.get('rule')), _normalize(alert.get('ts')),
        _normalize(alert.get('image')), _normalize(alert.get('cmdline')),
        _normalize(alert.get('target')), _normalize(alert.get('dest')),
        _normalize(alert.get('pid')), _normalize(alert.get('parentPid')),
    )


def _v2_key(alert: Dict[str, Any]) -> Tuple[str, ...]:
    """v2 告警的流水线对齐键（与 :func:`_v1_key` 逐位对应）。"""
    return (
        _normalize(alert.get('rule')), _normalize(alert.get('time')),
        _normalize(alert.get('image')), _normalize(alert.get('command_line')),
        _normalize(alert.get('target')), _normalize(alert.get('dest')),
        _normalize(alert.get('event_pid')), _normalize(alert.get('parentPid')),
    )


def compare_pipelines(v1_alerts: Sequence[Dict[str, Any]],
                      v2_alerts: Sequence[Dict[str, Any]], *,
                      run_start: datetime, run_end: datetime,
                      suppressed_ids: Iterable[int],
                      v1_gaps: Optional[Sequence[Dict[str, str]]] = None,
                      sample_limit: int = 40) -> Dict[str, Any]:
    """对齐两条生产流水线的告警流并按五类归因（A/B/C/D/E）。

    归因依据（按顺序判定，写明依据，不猜）：

    * **A 白名单压制**：v2 多出的告警其 ``EventRecordID`` 出现在 v1 白名单压制集合里
      （该集合由 v1 自己的 ``Test-ImmuneSuppressed`` 产生，非反推）。
    * **E v1 重启空洞**：``ts`` 落在 v1 ``-Follow`` 死亡→重启的时间窗内
      （v1 被 ``Image="<unknown process>"`` 撞死，见报告 §11）。
    * **C 边界时差**：``ts`` 落在运行开始/结束的边界带内（订阅/轮询启停不同步）。
    * **B 速率抑制或采集上限**：其余 v2 多出的告警 —— v1 ``-Follow`` 同一维度
      5 分钟超 10 次即静默，且每轮最多 200 条（突发时旧事件被挤掉）。
    * **D v2 遗漏**：v1 有、v2 没有的告警（本工具 0 容忍项，必须逐条查）。
    """
    v1_counter = Counter(_v1_key(a) for a in v1_alerts)
    v2_counter = Counter(_v2_key(a) for a in v2_alerts)
    common = v1_counter & v2_counter

    suppressed = set(int(x) for x in suppressed_ids)
    start_lo = run_start - timedelta(seconds=START_BOUNDARY_SECONDS)
    start_hi = run_start + timedelta(seconds=START_BOUNDARY_SECONDS)
    end_lo = run_end - timedelta(seconds=END_BOUNDARY_SECONDS)
    end_hi = run_end + timedelta(seconds=END_BOUNDARY_SECONDS)

    gaps: List[Tuple[datetime, datetime]] = []
    for gap in (v1_gaps or []):
        lo, hi = parse_ts(str(gap.get('from'))), parse_ts(str(gap.get('to')))
        if lo is not None and hi is not None:
            gaps.append((lo, hi))

    v2_only = list((v2_counter - common).elements())
    v1_only = list((v1_counter - common).elements())

    # 同一键可能对应多条记录，逐条消费，保证 record_id 归因精确
    by_key: Dict[Tuple[str, ...], List[Dict[str, Any]]] = {}
    for alert in v2_alerts:
        by_key.setdefault(_v2_key(alert), []).append(alert)

    categories: Counter = Counter()
    samples: List[Dict[str, Any]] = []
    for key in v2_only:
        bucket = by_key.get(key) or []
        alert = bucket.pop() if bucket else {}
        stamp = parse_ts(str(alert.get('time') or key[1]))
        record_id = int(alert.get('record_id') or 0)
        if record_id and record_id in suppressed:
            category = 'A'
        elif stamp is not None and any(lo <= stamp <= hi for lo, hi in gaps):
            category = 'E'
        elif stamp is not None and (start_lo <= stamp <= start_hi or end_lo <= stamp <= end_hi):
            category = 'C'
        else:
            category = 'B'
        categories[category] += 1
        if len(samples) < sample_limit:
            samples.append({
                'category': category, 'rule': key[0], 'time': key[1],
                'record_id': record_id, 'image': alert.get('image', ''),
                'cmdline': (alert.get('command_line') or '')[:160],
                'detail': alert.get('detail', ''),
            })

    for key in v1_only:
        categories['D'] += 1
        if len(samples) < sample_limit:
            samples.append({'category': 'D', 'rule': key[0], 'time': key[1],
                            'record_id': 0, 'image': key[2],
                            'cmdline': key[3][:160], 'detail': ''})

    # 速率抑制会改写 level/ruleName/detail，这里单独统计“静默汇总”条数
    muted = sum(1 for a in v1_alerts
                if '静默' in str(a.get('ruleName', '')) or str(a.get('level')) == 'low')
    return {
        'v1_count': len(v1_alerts),
        'v2_count': len(v2_alerts),
        'matched': sum(common.values()),
        'v2_only': len(v2_only),
        'v1_only': len(v1_only),
        'diff_rate_pct': round(
            abs(len(v2_alerts) - len(v1_alerts)) / max(len(v1_alerts), len(v2_alerts), 1) * 100.0,
            4),
        'categories': dict(sorted(categories.items())),
        'v1_muted_summary': muted,
        'samples': samples,
        'v1_by_rule': dict(sorted(Counter(_normalize(a.get('rule')) for a in v1_alerts).items())),
        'v2_by_rule': dict(sorted(Counter(_normalize(a.get('rule')) for a in v2_alerts).items())),
    }


# ======================================================================
# 主流程
# ======================================================================

class SoakRun:
    """一次双跑长稳运行的状态容器（进程句柄、采样、事件记录）。"""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
        self.workdir = Path(args.workdir or
                            Path(os.environ.get('TEMP', str(ROOT))) / ('aegis-soak-%s' % stamp))
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.run_start = datetime.now().replace(microsecond=0)
        self.run_end: Optional[datetime] = None
        self.cutoff = self.run_start + timedelta(minutes=args.duration_minutes)
        self.cycles: List[Dict[str, Any]] = []
        self.memory: List[Dict[str, Any]] = []
        self.incidents: List[Dict[str, Any]] = []
        self.v1_proc: Optional[subprocess.Popen] = None
        self.v2_proc: Optional[subprocess.Popen] = None
        self.v1_log = self.workdir / 'v1-follow.log'
        self.v2_log = self.workdir / 'v2-follow.log'
        self.v1_alerts_path = self.workdir / 'v1-alerts.jsonl'
        self.v2_alerts_path = self.workdir / 'v2-alerts.jsonl'
        self.suppressed_all: set = set()
        self.batches_kept: int = 0
        self.abort_reason: str = ''
        self.windows: List[Dict[str, Any]] = []
        # v1 `-Follow` 在本机会被 Sysmon 的 ``Image="<unknown process>"`` 撞死
        # （``GetFileNameWithoutExtension`` 抛 ArgumentException，v1 既有缺陷）。
        # 因此这里按看门狗语义自动重启，并记录每次死亡/重启的时间窗（Tier B 归因 E）。
        self.v1_restarts: int = 0
        self.v2_restarts: int = 0
        self.v1_gaps: List[Dict[str, str]] = []
        self.v2_gaps: List[Dict[str, str]] = []
        self.stopping: bool = False
        self.log_path = self.workdir / 'soak.log'
        self._log_handle = self.log_path.open('w', encoding='utf-8', newline='\n')

    # ---------------------------------------------------------- 记录
    def log(self, message: str) -> None:
        """同时写控制台与 ``<workdir>/soak.log``（后台跑时以文件为准）。"""
        text = str(message)
        print(text, flush=True)
        try:
            self._log_handle.write(text + '\n')
            self._log_handle.flush()
        except (OSError, ValueError):
            pass

    def close_log(self) -> None:
        """关闭日志文件（幂等）。"""
        try:
            self._log_handle.close()
        except (OSError, ValueError):
            pass

    def incident(self, kind: str, detail: str) -> None:
        """记录一条异常/中断（**不静默**：写盘 + 报告里逐条列出）。"""
        item = {'t': now_text(), 'kind': kind, 'detail': str(detail)}
        self.incidents.append(item)
        self.log('[incident] %s: %s' % (kind, detail))

    # ---------------------------------------------------------- 子进程
    def start_v1(self, *, append: bool = False) -> None:
        """启动 v1 生产长跑：``-Follow -Quiet -OutFile <本次运行目录>``（cwd=C:\\Ops）。

        :param append: 重启时为 ``True``（告警文件追加、日志追加），首启时为 ``False``
        """
        if not append and self.v1_alerts_path.exists():
            self.v1_alerts_path.unlink()
        # 记录日志当前长度：重启后只读“本实例”写的字节，避免把上一次的证据重复一遍
        try:
            self.v1_log_offset = self.v1_log.stat().st_size
        except OSError:
            self.v1_log_offset = 0
        handle = self.v1_log.open('ab' if append else 'wb')
        command = [
            POWERSHELL, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
            '-File', str(PS_COLLECTOR),
            '-Follow', '-Quiet',
            '-OutFile', str(self.v1_alerts_path),
        ]
        if self.args.include_image_load:
            command.append('-IncludeImageLoad')
        self.v1_proc = subprocess.Popen(
            command, cwd=str(OPS_ROOT), stdout=handle, stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )
        self.log('[start] v1 -Follow pid=%d（cwd=%s）%s'
                 % (self.v1_proc.pid, OPS_ROOT, '（重启）' if append else ''))

    def start_v2(self, *, append: bool = False) -> None:
        """启动 v2 生产长跑 worker（独立进程，内存曲线才可比）。"""
        if not append and self.v2_alerts_path.exists():
            self.v2_alerts_path.unlink()
        stop_file = self.workdir / 'v2.stop'
        if stop_file.exists():
            stop_file.unlink()
        self.stop_file = stop_file
        handle = self.v2_log.open('ab' if append else 'wb')
        env = dict(os.environ)
        env['PYTHONIOENCODING'] = 'utf-8'
        env['PYTHONUTF8'] = '1'
        command = [sys.executable, str(Path(__file__).resolve()), 'v2follow',
                   '--out', str(self.v2_alerts_path), '--stop-file', str(stop_file)]
        if self.args.include_image_load:
            command.append('--include-image-load')
        self.v2_proc = subprocess.Popen(
            command, cwd=str(ROOT), stdout=handle, stderr=subprocess.STDOUT,
            env=env, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )
        self.log('[start] v2 follow pid=%d（cwd=%s）%s'
                 % (self.v2_proc.pid, ROOT, '（重启）' if append else ''))

    def _stop_proc(self, proc: Optional[subprocess.Popen], name: str,
                   stop_file: Optional[Path] = None) -> None:
        """优雅停止：先写 stop 文件（v2），再 terminate，最后 kill。"""
        if proc is None or proc.poll() is not None:
            return
        if stop_file is not None:
            try:
                stop_file.write_text('stop', encoding='utf-8')
            except OSError as exc:
                self.incident('stop_file_failed', '%s：%s' % (name, exc))
        try:
            proc.terminate()
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.incident('forced_kill', '%s 未在 15s 内退出，已强杀' % name)
            proc.kill()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.incident('kill_failed', '%s 强杀后仍未退出' % name)

    def stop_all(self) -> None:
        """停止两个长跑进程（顺序无关，互不依赖）。"""
        self.stopping = True
        self._stop_proc(self.v2_proc, 'v2 follow', getattr(self, 'stop_file', None))
        self._stop_proc(self.v1_proc, 'v1 -Follow')

    def _log_tail(self, log: Path, size: int = 4000,
                  offset: int = 0) -> str:
        """读子进程日志 ``[offset:]`` 的末尾。

        PS 5.1 的 ``Write-Host`` 重定向到文件时按**控制台代码页**（本机 936/GBK）写字节，
        因此先按 UTF-8 试探，出现替换字符就退回 ``mbcs``（系统 ANSI）。
        """
        try:
            raw = log.read_bytes()
        except OSError:
            return ''
        if offset > 0:
            raw = raw[offset:]
        raw = raw[-size:]
        text = raw.decode('utf-8', 'replace')
        if '\ufffd' in text or '\x00' in text:
            try:
                text = raw.decode('mbcs', 'replace')
            except (LookupError, UnicodeDecodeError):
                pass
        return text

    def _log_key_lines(self, log: Path, offset: int = 0) -> str:
        """从子进程日志里挑出“有诊断价值”的行（统计行 + 异常行），去重后返回。"""
        text = self._log_tail(log, offset=offset)
        keep: List[str] = []
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if ('统计：' in stripped or '异常' in stripped or 'Exception' in stripped
                    or 'ArgumentException' in stripped or 'ErrorActionPreference' in stripped):
                if stripped not in keep:  # 同一段证据可能因 append 重复出现
                    keep.append(stripped)
        joined = '\n'.join(keep[-6:])
        return joined[:900] if joined else text.strip()[-400:]

    def check_children(self) -> bool:
        """检查子进程是否存活；v1 被撞死时自动重启（并记录空洞），v2 死则本轮判失败。"""
        ok = True
        if self.v1_proc is not None and self.v1_proc.poll() is not None:
            code = self.v1_proc.poll()
            died_at = datetime.now()
            evidence = self._log_key_lines(self.v1_log, getattr(self, 'v1_log_offset', 0))
            lowered = evidence.lower()
            hint = ''
            if any(marker in lowered for marker in _AMSI_MARKERS):
                hint = ('（AMSI 拦截：v1 侧必须以 C:\\Ops 为工作目录执行，'
                        '本工具已固定 cwd=C:\\Ops；若仍被拦截请检查杀软规则）')
            if self.stopping:
                return ok
            self.incident('v1_exit', 'v1 -Follow 提前退出（exit=%s）%s\n关键日志：\n%s'
                          % (code, hint, evidence))
            # v1 的已知崩溃点：Sysmon 会把无法解析来源的进程写成 Image="<unknown process>"，
            # 而 v1 的 Test-ImmuneSuppressed 直接把它丢给 GetFileNameWithoutExtension。
            # 重启时把 [死亡, 重启后 3s] 记为空洞，Tier B 归因用。
            gap = {'from': now_text(died_at), 'to': now_text(died_at + timedelta(seconds=3))}
            if self.v1_restarts < 500:
                self.start_v1(append=True)
                self.v1_restarts += 1
                gap['to'] = now_text(datetime.now() + timedelta(seconds=3))
                self.v1_gaps.append(gap)
                self.log('[restart] v1 -Follow 已重启（第 %d 次），空洞 %s .. %s'
                         % (self.v1_restarts, gap['from'], gap['to']))
            else:
                self.incident('v1_restart_limit', 'v1 重启次数已达上限 500，放弃重启')
                ok = False
        if self.v2_proc is not None and self.v2_proc.poll() is not None:
            if self.stopping:
                return ok
            code = self.v2_proc.poll()
            self.incident('v2_exit', 'v2 follow 提前退出（exit=%s，**这是 v2 的缺陷**）\n关键日志：\n%s'
                          % (code, self._log_key_lines(self.v2_log)))
            if self.v2_restarts < 50:
                self.start_v2(append=True)
                self.v2_restarts += 1
                self.v2_gaps.append({'from': now_text(),
                                     'to': now_text(datetime.now() + timedelta(seconds=3))})
            else:
                ok = False
        return ok

    # ---------------------------------------------------------- 采样
    def sample_memory(self, note: str = '') -> None:
        """采一次工作集内存（v1 PS / v2 Python / 本工具三路）。"""
        v1_ws = working_set_bytes(self.v1_proc.pid) if self.v1_proc else None
        v2_ws = working_set_bytes(self.v2_proc.pid) if self.v2_proc else None
        soak_ws = working_set_bytes(os.getpid())
        elapsed_min = round((datetime.now() - self.run_start).total_seconds() / 60.0, 1)
        item = {
            't': now_text(),
            'elapsed_min': elapsed_min,
            'v1_ws_mb': mb(v1_ws),
            'v2_ws_mb': mb(v2_ws),
            'soak_ws_mb': mb(soak_ws),
            'v1_pid': self.v1_proc.pid if self.v1_proc else None,
            'v2_pid': self.v2_proc.pid if self.v2_proc else None,
            'v1_restarts': self.v1_restarts,
            'note': note,
        }
        self.memory.append(item)
        self.log('[mem] +%5.1fmin v1=%sMB v2=%sMB soak=%sMB v1重启=%d %s'
                 % (elapsed_min, item['v1_ws_mb'], item['v2_ws_mb'], item['soak_ws_mb'],
                    self.v1_restarts, note))

    # ---------------------------------------------------------- 一个对比周期
    def run_cycle(self, window_start: datetime, window_end: datetime) -> None:
        """读一个闭合窗口 → 两边跑纯规则 → 逐条比较（Tier A）。"""
        index = len(self.cycles) + 1
        batch = self.workdir / 'batch.jsonl'
        self.log('[cycle %d] %s .. %s'
                 % (index, now_text(window_start), now_text(window_end)))
        try:
            dumped = dump_batch(
                window_start, window_end, batch,
                include_image_load=self.args.include_image_load,
                max_events=self.args.max_events,
                injection_max_events=self.args.injection_max_events,
            )
        except Exception as exc:  # noqa: BLE001 - 采集失败必须记录后继续
            self.incident('batch_failed', '周期 %d 读取事件失败：%s' % (index, exc))
            return
        self.log('  批次：%d 条事件（从通道读取 %d ms）'
                 % (dumped['events'], dumped['read_ms']))
        if dumped['truncated']:
            self.incident('batch_truncated',
                          '周期 %d 事件数达到读取上限（可能截断）：%s'
                          % (index, dumped['by_event_id']))

        script_path = self.workdir / 'ps-replay.ps1'
        if not script_path.exists():
            _write_ps_script(script_path)
        try:
            ps = run_ps_replay(script_path, batch, self.workdir,
                               with_immune=not self.args.no_immune_pass)
        except Exception as exc:  # noqa: BLE001
            self.incident('ps_replay_failed', '周期 %d v1 回放失败：%s' % (index, exc))
            return

        py, py_broken = python_hits(batch)
        if py_broken:
            self.incident('batch_corrupt', '周期 %d 批次有 %d 行无法解析' % (index, py_broken))

        comparison = compare_hits(py, ps['hits'], max_details=self.args.max_diff_details)
        self.suppressed_all |= ps['suppressed_ids']
        cycle = {
            'cycle': index,
            'since': now_text(window_start),
            'until': now_text(window_end),
            'events': dumped['events'],
            'by_event_id': dumped['by_event_id'],
            'v1_hits': comparison['v1_count'],
            'v2_hits': comparison['v2_count'],
            'diff_count': comparison['diff_count'],
            'diff_rate_pct': comparison['diff_rate_pct'],
            'diffs': comparison['diffs'],
            'ps_elapsed_ms': ps['elapsed_ms'],
            'tolerance_suppressed': len(ps['suppressed_ids']),
            'v1_by_rule': dict(sorted(Counter(_normalize(h['rule']) for h in ps['hits']).items())),
            'v2_by_rule': dict(sorted(Counter(_normalize(h['rule']) for h in py).items())),
        }
        self.cycles.append(cycle)
        self.log('  events=%d v1=%d v2=%d diff=%d (%.4f%%) ps=%dms 压制=%d'
                 % (cycle['events'], cycle['v1_hits'], cycle['v2_hits'], cycle['diff_count'],
                    cycle['diff_rate_pct'], cycle['ps_elapsed_ms'],
                    cycle['tolerance_suppressed']))

        # 有差异才留证据文件（24h 跑不会攒出几百份批次）
        if comparison['diff_count'] and self.batches_kept < 20:
            keep = self.workdir / ('diff-cycle-%03d.jsonl' % index)
            shutil.copyfile(batch, keep)
            write_json(keep.with_suffix('.json'), cycle)
            self.batches_kept += 1
        if batch.exists():
            batch.unlink()

    # ---------------------------------------------------------- 主循环
    def run(self) -> int:
        """执行双跑长稳并落盘结果；返回退出码。"""
        args = self.args
        self.start_v1()
        self.start_v2()
        # 给两个消费端 ~20s 完成进程启动/订阅建立，避免把启动期算成差异
        time.sleep(20)
        self.sample_memory('启动后基线')

        window_start = self.run_start
        next_mem = datetime.now() + timedelta(minutes=args.mem_interval_minutes)
        failures = 0
        # 首个对比周期等满一个完整周期，避免开局出现十几秒的碎片窗口
        first_target = self.run_start + timedelta(minutes=args.cycle_minutes)
        while datetime.now() < min(first_target, self.cutoff):
            time.sleep(min(10.0, (min(first_target, self.cutoff) - datetime.now())
                           .total_seconds()))
        try:
            while True:
                now = datetime.now()
                if now >= self.cutoff:
                    break
                if not self.check_children():
                    failures += 1
                    if failures >= 3:
                        self.abort_reason = '子进程连续 3 次检查已退出，主动中止'
                        break
                window_end = now.replace(microsecond=0) - timedelta(seconds=END_GUARD_SECONDS)
                if window_end <= window_start:
                    time.sleep(5)
                    continue
                self.run_cycle(window_start, window_end)
                if datetime.now() >= next_mem:
                    self.sample_memory('周期采样')
                    next_mem += timedelta(minutes=args.mem_interval_minutes)
                # 窗口首尾相接：下一个周期从**同一秒**起算。
                # 为什么不是 +1s：Sysmon 的 TimeCreated 有亚秒精度，而这里的窗口端点
                # 是整秒（``until`` = 整秒 .000）。此刻 ``read_events`` 用
                # ``time_created > until`` 过滤，会把 ``X.001~X.999`` 的事件排除；
                # 下一个窗口用 ``TimeCreated >= X`` 查询，正好把它们捞回来。
                # 若写成 ``+1s``，这不到一秒的事件会被两个窗口同时漏掉
                # （实测：40 分钟跑漏了末尾 R17/R2 共 12 条）。
                window_start = window_end
                next_at = window_end + timedelta(minutes=args.cycle_minutes)
                remaining = (self.cutoff - datetime.now()).total_seconds()
                if remaining <= 0:
                    break
                sleep_for = min((next_at - datetime.now()).total_seconds(), remaining)
                if sleep_for < 30:
                    # 剩余时间不足以再凑一个像样的窗口：收尾（<30s 的碎片周期没有统计意义）
                    break
                time.sleep(sleep_for)
        except KeyboardInterrupt:
            self.abort_reason = '收到 Ctrl+C（人工中断）'
            self.incident('interrupted', self.abort_reason)
        finally:
            self.run_end = datetime.now().replace(microsecond=0)
            # 收尾：把最后一段窗口也对比掉（≥10s 就值得；否则末尾几秒会漏出 Tier A 覆盖）
            tail = (self.run_end - timedelta(seconds=END_GUARD_SECONDS)) - window_start
            if tail.total_seconds() >= 10:
                try:
                    self.run_cycle(window_start,
                                   self.run_end - timedelta(seconds=END_GUARD_SECONDS))
                except Exception as exc:  # noqa: BLE001
                    self.incident('final_cycle_failed', str(exc))
            self.stop_all()
            self.sample_memory('停止后')

        out_path = Path(args.out) if args.out else (self.workdir / 'result.json')
        result = self.build_result()
        write_json(out_path, result)
        self.log('[done] 结果已写入 %s' % out_path)
        if args.out_md:
            md_path = Path(args.out_md)
            md_path.parent.mkdir(parents=True, exist_ok=True)
            md_path.write_text(render_markdown(result), encoding='utf-8')
            self.log('[done] 报告已写入 %s' % md_path)
        print_verdict(result)
        self.close_log()
        return 0 if result['verdict']['passed'] else 1

    # ---------------------------------------------------------- 结果汇总
    def build_result(self) -> Dict[str, Any]:
        """汇总 Tier A（规则层）、Tier B（生产流水线）与内存曲线。"""
        args = self.args
        run_end = self.run_end or datetime.now().replace(microsecond=0)
        duration_min = round((run_end - self.run_start).total_seconds() / 60.0, 1)

        # ---- Tier A 汇总
        total_v1 = sum(c['v1_hits'] for c in self.cycles)
        total_v2 = sum(c['v2_hits'] for c in self.cycles)
        total_diff = sum(c['diff_count'] for c in self.cycles)
        by_rule_a: Dict[str, Dict[str, int]] = {}
        for cycle in self.cycles:
            for rule, count in cycle['v1_by_rule'].items():
                by_rule_a.setdefault(rule, {'v1': 0, 'v2': 0})['v1'] += count
            for rule, count in cycle['v2_by_rule'].items():
                by_rule_a.setdefault(rule, {'v1': 0, 'v2': 0})['v2'] += count
        diff_rate_a = round(total_diff / max(total_v1, total_v2, 1) * 100.0, 4)

        # ---- Tier B 汇总
        v1_alerts, v1_broken = read_jsonl(self.v1_alerts_path)
        v2_alerts, v2_broken = read_jsonl(self.v2_alerts_path)
        tier_b = compare_pipelines(
            v1_alerts, v2_alerts,
            run_start=self.run_start, run_end=run_end,
            suppressed_ids=self.suppressed_all,
            v1_gaps=self.v1_gaps,
            sample_limit=args.max_diff_details,
        )
        tier_b['v1_parse_errors'] = v1_broken
        tier_b['v2_parse_errors'] = v2_broken
        tier_b['v1_restarts'] = self.v1_restarts
        tier_b['v2_restarts'] = self.v2_restarts
        tier_b['v1_gaps'] = self.v1_gaps

        # ---- 内存（只取“进程存活时”的采样：停止后的那次 WS 必为 None，不能当终点）
        mem = self.memory
        live_notes = ('停止后',)
        v1_series = [m for m in mem
                     if m.get('v1_ws_mb') is not None and m.get('note') not in live_notes]
        v2_series = [m for m in mem
                     if m.get('v2_ws_mb') is not None and m.get('note') not in live_notes]
        soak_series = [m for m in mem if m.get('soak_ws_mb') is not None]

        def _ends(series: List[Dict[str, Any]], key: str) -> Tuple[Any, Any, Any, Any]:
            """返回（起点, 稳态起点, 终点, 峰值）。"""
            if not series:
                return None, None, None, None
            first = series[0].get(key)
            last = series[-1].get(key)
            steady = next((m.get(key) for m in series
                           if m['elapsed_min'] >= args.mem_interval_minutes), last)
            peak = _peak([m.get(key) for m in series])
            return first, steady, last, peak

        v1_first, v1_steady, v1_last, v1_peak = _ends(v1_series, 'v1_ws_mb')
        v2_first, v2_steady, v2_last, v2_peak = _ends(v2_series, 'v2_ws_mb')
        soak_first, _, soak_last, soak_peak = _ends(soak_series, 'soak_ws_mb')
        growth = {
            'v1_start_mb': v1_first, 'v1_end_mb': v1_last, 'v1_peak_mb': v1_peak,
            'v1_start_to_end_pct': pct(v1_last, v1_first),
            'v1_steady_pct': pct(v1_last, v1_steady),
            'v2_start_mb': v2_first, 'v2_end_mb': v2_last, 'v2_peak_mb': v2_peak,
            'v2_start_to_end_pct': pct(v2_last, v2_first),
            'v2_steady_pct': pct(v2_last, v2_steady),
            'soak_start_mb': soak_first, 'soak_end_mb': soak_last, 'soak_peak_mb': soak_peak,
            'v1_samples': len(v1_series), 'v2_samples': len(v2_series),
        }

        # ---- 判定
        checks: List[Dict[str, Any]] = [
            {
                'name': 'Tier A 告警条数差异率',
                'measured': '%.4f%%（%d/%d）' % (diff_rate_a, total_diff, max(total_v1, total_v2, 1)),
                'limit': '≤ %.2f%%' % args.accept_diff_pct,
                'passed': diff_rate_a <= args.accept_diff_pct,
            },
            {
                'name': 'v1 工作集增长',
                'measured': '%s%%（起始→结束）/ %s%%（稳态段）'
                            % (growth['v1_start_to_end_pct'], growth['v1_steady_pct']),
                'limit': '< %.2f%%' % args.accept_mem_pct,
                'passed': (growth['v1_start_to_end_pct'] is None
                           or growth['v1_start_to_end_pct'] < args.accept_mem_pct),
            },
            {
                'name': 'v2 工作集增长',
                'measured': '%s%%（起始→结束）/ %s%%（稳态段）'
                            % (growth['v2_start_to_end_pct'], growth['v2_steady_pct']),
                'limit': '< %.2f%%' % args.accept_mem_pct,
                'passed': (growth['v2_start_to_end_pct'] is None
                           or growth['v2_start_to_end_pct'] < args.accept_mem_pct),
            },
            {
                'name': '运行完整性',
                'measured': '周期 %d 个；v1 自动重启 %d 次；v2 崩溃 %d 次；异常 %d 条'
                            % (len(self.cycles), self.v1_restarts, self.v2_restarts,
                               len(self.incidents)),
                'limit': 'v2 不得崩溃；v1 崩溃须被自动重启并逐次记录',
                'passed': (self.v2_restarts == 0
                           and not any(i['kind'] in ('v2_exit', 'ps_replay_failed',
                                                     'kill_failed', 'v1_restart_limit')
                                       for i in self.incidents)),
            },
        ]
        return {
            'schema': 'aegis-soak/v1',
            'tool': 'tools/soak-v2.py',
            'args': {
                'duration_minutes': args.duration_minutes,
                'cycle_minutes': args.cycle_minutes,
                'mem_interval_minutes': args.mem_interval_minutes,
                'include_image_load': args.include_image_load,
                'immune_pass': not args.no_immune_pass,
                'accept_diff_pct': args.accept_diff_pct,
                'accept_mem_pct': args.accept_mem_pct,
            },
            'env': {
                'host': os.environ.get('COMPUTERNAME', ''),
                'os': _os_caption(),
                'powershell': _ps_version(),
                'python': sys.version.split()[0],
                'python_exe': sys.executable,
                'worktree': str(ROOT),
                'git_head': git_head(ROOT),
                'v1_collector': str(PS_COLLECTOR),
                'v1_collector_sha256': sha256_file(PS_COLLECTOR),
                'v1_collector_worktree_sha256': sha256_file(PS_COLLECTOR_WORKTREE),
                'v1_worktree_matches_production': (sha256_file(PS_COLLECTOR)
                                                   == sha256_file(PS_COLLECTOR_WORKTREE)),
                'v2_rules': str(ROOT / 'core' / 'rules_win.py'),
                'v2_rules_sha256': sha256_file(ROOT / 'core' / 'rules_win.py'),
                'v2_collector_sha256': sha256_file(ROOT / 'collector' / 'sysmon.py'),
                'workdir': str(self.workdir),
            },
            'timing': {
                'start': now_text(self.run_start),
                'end': now_text(run_end),
                'duration_minutes': duration_min,
                'duration_hours': round(duration_min / 60.0, 2),
                'cutoff_planned': now_text(self.cutoff),
                'completed_naturally': (self.run_end is not None
                                        and self.run_end >= self.cutoff - timedelta(seconds=60)),
            },
            'tier_a': {
                'label': '规则层（同一 batch，v1 传 -Immune $null，v2 cargo-cult 无白名单/无速率限制）',
                'v1_hits': total_v1,
                'v2_hits': total_v2,
                'diff_count': total_diff,
                'diff_rate_pct': diff_rate_a,
                'by_rule': dict(sorted(by_rule_a.items())),
                'cycles': self.cycles,
                'events_total': sum(c['events'] for c in self.cycles),
            },
            'tier_b': tier_b,
            'memory': {'samples': mem, 'growth': growth},
            'incidents': self.incidents,
            'abort_reason': self.abort_reason,
            'verdict': {
                'checks': checks,
                'passed': all(c['passed'] for c in checks),
            },
            'known_gaps': _known_gaps(),
            'cmd_24h': _cmd_24h(),
        }


def _os_caption() -> str:
    """Windows 版本描述（零依赖；失败返回空串）。"""
    try:
        return '%s %s' % (os.environ.get('OS', 'Windows'),
                          platform_release())
    except Exception:  # noqa: BLE001
        return ''


def platform_release() -> str:
    """``platform.release()`` 的安全包装。"""
    import platform
    try:
        return platform.release()
    except Exception:  # noqa: BLE001
        return ''


def _ps_version() -> str:
    """PowerShell 版本（子进程取一次，失败返回空串）。"""
    try:
        completed = subprocess.run(
            [POWERSHELL, '-NoProfile', '-NonInteractive', '-Command',
             '$PSVersionTable.PSVersion.ToString()'],
            capture_output=True, timeout=60,
        )
        return completed.stdout.decode('utf-8', 'replace').strip()
    except (OSError, subprocess.SubprocessError):
        return ''


def _known_gaps() -> List[str]:
    """已知未完成项（**如实列出**，不粉饰）。"""
    return [
        '🔴 24 小时全量双跑**未执行**（本回合墙钟时间不够，只做了分段实测）；'
        '且**必须在 S10（耐受压制+速率限制）合并之后重跑**，见 §10',
        '本次对比**不含**免疫耐受压制与速率限制（范围声明见文首）：v2 侧这两项由 S10 承接，'
        '因此 Tier B 的差异不代表生产告警条数会不一致',
        'v2 尚未实现免疫耐受压制（v1 Test-ImmuneSuppressed）——S10 范围',
        'v2 尚未实现速率抑制（v1 同维度 5 分钟 >10 次转入静默）——S10 范围',
        'v2 未实现“每轮采集上限”语义（v1 -Follow 每轮 200 条，突发时旧事件被挤出）',
        'Tier B 的 B 类差异无法逐条区分“速率抑制”“采集上限丢事件”“轮询耗时”'
        '（v1 被强杀，进程内统计未落盘）',
        '🔴 v1 既有缺陷（本次实测发现，未修，禁止修 C:\\Ops）：'
        'Sysmon 的 Image="<unknown process>" 会让 Sysmon-Collector.ps1 第 160 行 '
        'GetFileNameWithoutExtension 抛 ArgumentException，-Follow 直接退出；'
        '本工具只能自动重启并记录空洞',
        '🔴 v1 既有缺陷（§8.6 实测）：`-Follow` 每轮上限 200 条 + 轮询耗时，'
        '高事件速率下漏掉大量事件（覆盖率见 §8.6）；Tier B 因此只能作观测口径',
    ]


def _cmd_24h() -> str:
    """24h 全量运行的完整可复现命令（本卡未执行）。"""
    return (
        "& 'C:\\Tools\\Miniconda3\\python.exe' tools/soak-v2.py run --hours 24 "
        "--cycle-minutes 10 --out docs/v2/soak-24h.json "
        "--out-md docs/v2/soak-24h-report.md"
    )


# ======================================================================
# Markdown 报告
# ======================================================================

def _fmt(value: Any, suffix: str = '') -> str:
    """表格单元格：``None`` 显示 ``n/a``。"""
    if value is None:
        return 'n/a'
    return '%s%s' % (value, suffix)


def _duration_text(minutes: float) -> str:
    """``N 分钟（约 H 小时 M 分）``。"""
    hours, mins = divmod(int(round(minutes)), 60)
    if hours:
        return '%d 分钟（约 %d 小时 %d 分）' % (minutes, hours, mins)
    return '%d 分钟' % minutes


def _v1_coverage(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    """按 v1 ``-Follow`` 的每个实例统计“自报采集数 / 同区间 Tier A 事件数”。

    v1 ``-Follow`` 用 ``Get-WinEvent -MaxEvents 200`` 做增量轮询：每轮最多 200 条，
    而一轮查询本身要花好几秒。事件速率高时，一轮之间到达的事件超过 200 条就会被跳过。
    这里把 v1 **自己报的** ``采集`` 数与同区间的 Tier A 事件数放在一起，
    让“漏了多少”变成可核对的数字（而不是推断）。
    """
    gaps = result.get('tier_b', {}).get('v1_gaps') or []
    stats = _v1_self_stats(result.get('incidents') or [])['rows']
    cycles = result.get('tier_a', {}).get('cycles') or []
    run_start = parse_ts(result.get('timing', {}).get('start', ''))
    if run_start is None or not cycles:
        return []
    spans: List[Tuple[Optional[datetime], Optional[datetime]]] = []
    current = run_start
    for gap in gaps:
        spans.append((current, parse_ts(str(gap.get('from')))))
        current = parse_ts(str(gap.get('to'))) or current
    spans.append((current, None))  # 最后一个实例：被终止，没有自报统计
    rows: List[Dict[str, Any]] = []
    for index, (lo, hi) in enumerate(spans):
        if lo is None:
            continue
        # 按“时间重叠比例”把窗口事件摊到实例区间：窗口常常跨实例边界，
        # 直接按窗口起点归属会把覆盖率算成 >100% 的荒谬值。
        span_events = 0.0
        for cycle in cycles:
            since = parse_ts(cycle['since'])
            until = parse_ts(cycle['until'])
            if since is None or until is None:
                continue
            win = (until - since).total_seconds()
            if win <= 0:
                continue
            start = max(since, lo)
            end = min(until, hi) if hi is not None else until
            overlap = (end - start).total_seconds()
            if overlap <= 0:
                continue
            span_events += float(cycle['events']) * (overlap / win)
        span_events_int = int(round(span_events))
        collected = stats[index]['collected'] if index < len(stats) else None
        rows.append({
            'index': index + 1,
            'from': now_text(lo), 'to': now_text(hi) if hi else '（运行结束/被终止）',
            'self_collected': collected,
            'self_matched': stats[index]['matched'] if index < len(stats) else None,
            'self_suppressed': stats[index]['suppressed'] if index < len(stats) else None,
            'self_rate_limited': stats[index]['rate_limited'] if index < len(stats) else None,
            'tier_a_events': span_events_int,
            'coverage_pct': (round(collected / span_events_int * 100.0, 1)
                             if collected is not None and span_events_int else None),
        })
    return rows


def _coverage_summary(coverage: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """覆盖率三件套：最小值、最大值、按事件数加权的合计。"""
    measured = [row for row in coverage if row['coverage_pct'] is not None]
    if not measured:
        return {'min': None, 'max': None, 'overall': None, 'self': 0, 'span': 0}
    total_self = sum(int(row['self_collected'] or 0) for row in measured)
    total_span = sum(int(row['tier_a_events']) for row in measured)
    return {
        'min': min(row['coverage_pct'] for row in measured),
        'max': max(row['coverage_pct'] for row in measured),
        'overall': round(total_self / total_span * 100.0, 1) if total_span else None,
        'self': total_self, 'span': total_span,
    }


def _coverage(cycles: Sequence[Dict[str, Any]], timing: Dict[str, Any]) -> Dict[str, Any]:
    """计算 Tier A 窗口对运行时段的覆盖情况（未覆盖部分必须如实写进报告）。"""
    if not cycles:
        return {'first': 'n/a', 'last': 'n/a', 'covered': 0, 'total': 0, 'uncovered': 0}
    first = cycles[0]['since']
    last = cycles[-1]['until']
    lo, hi = parse_ts(first), parse_ts(last)
    start, end = parse_ts(timing.get('start', '')), parse_ts(timing.get('end', ''))
    covered = int((hi - lo).total_seconds()) if lo and hi else 0
    total = int((end - start).total_seconds()) if start and end else 0
    return {'first': first, 'last': last, 'covered': covered, 'total': total,
            'uncovered': max(0, total - covered)}


def _dedupe_lines(text: str) -> str:
    """去掉重复行（保留首次出现顺序）：append 日志会把同一段证据重复记进 incident。"""
    seen: set = set()
    out: List[str] = []
    for line in text.splitlines():
        if line.strip() and line in seen:
            continue
        seen.add(line)
        out.append(line)
    return '\n'.join(out).strip()


def _v1_self_stats(incidents: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """从 ``v1_exit`` 记录的日志证据里提取 v1 自报统计（采集/命中/压制/速率抑制）。

    v1 ``-Follow`` 退出时 ``finally`` 里会打一行 ``统计：``；这是**v1 自己算的数**，
    与 Tier B 的 A/B 归因互为交叉验证。同一条统计行按原样去重（append 日志会重复）。
    """
    pattern = re.compile(
        r'统计：采集\s*(\d+)\s*条事件\s*/\s*命中\s*(\d+)\s*条告警\s*/\s*白名单压制\s*(\d+)\s*条'
        r'\s*/\s*速率抑制\s*(\d+)\s*条')
    rows: List[Dict[str, int]] = []
    seen: set = set()
    for incident in incidents:
        if incident.get('kind') != 'v1_exit':
            continue
        for line in str(incident.get('detail', '')).splitlines():
            match = pattern.search(line)
            if not match:
                continue
            key = match.group(0)
            if key in seen:
                continue
            seen.add(key)
            rows.append({
                'collected': int(match.group(1)), 'matched': int(match.group(2)),
                'suppressed': int(match.group(3)), 'rate_limited': int(match.group(4)),
            })
    totals = {key: sum(row[key] for row in rows)
              for key in ('collected', 'matched', 'suppressed', 'rate_limited')}
    return {'rows': rows, 'totals': totals}


def render_markdown(result: Dict[str, Any]) -> str:
    """由结果 JSON 生成 ``docs/v2/soak-report.md`` 的完整正文。"""
    timing = result['timing']
    tier_a = result['tier_a']
    tier_b = result['tier_b']
    env = result['env']
    growth = result['memory']['growth']
    samples = result['memory']['samples']
    checks = result['verdict']['checks']
    lines: List[str] = []
    add = lines.append

    add('# S7 双跑长稳报告（v1 PowerShell vs v2 Python）')
    add('')
    add('> 生成工具：`tools/soak-v2.py`（本文件由工具自动生成，数字直接来自实测 JSON，人工只补充解读）。')
    add('> 机器可读原始数据：`%s`' % env['workdir'])
    add('')
    add('## 范围声明（先读这条）')
    add('')
    add('本次双跑是**规则层等价**对比：v1 与 v2 均以 `-Immune $null` / 无白名单、无限速的方式'
        '喂同一批事件，**不包含**免疫耐受压制与速率限制。'
        '这两项在 v2 服务侧当前尚未接入（见 **S10 告警链路补全**），故**不在本次对比范围内**。')
    add('')
    add('- 因此：本次对比结果**不能**代表“生产环境下告警条数一致”。'
        '生产口径的差异见 §8（**观测**，不计入 1% 验收），其成因已由 S10 承接。')
    add('- 因此：**24 小时全量双跑必须在 S10 合并之后重跑**（见 §10），本报告只覆盖实际实测时长。')
    add('- 本次唯一断言的是：**同一批 Sysmon 事件、同一条规则语义，两套实现产出的告警逐条逐字段一致**。')
    add('')

    # ---------------- 0 结论速览
    add('## 0. 结论速览')
    add('')
    add('| 验收项 | 实测 | 判据 | 结果 |')
    add('| :--- | :--- | :--- | :--- |')
    for check in checks:
        add('| %s | %s | %s | %s |'
            % (check['name'], check['measured'], check['limit'],
               '✅ 通过' if check['passed'] else '❌ 未通过'))
    add('')
    if timing['duration_minutes'] < 23.5 * 60:
        add('> ⚠️ **本次实测时长 = %s（非 24h）**。24 小时全量运行命令见 §10，'
            '**尚未执行**；且必须在 **S10 合并之后**重跑。' % _duration_text(timing['duration_minutes']))
        add('')
        add('> 内存两条读法注意：v1 侧被自动重启 **%d 次**（§8.4），其“起始/结束”分属不同进程实例，'
            '**不能当连续泄漏结论**；v2 侧“起始→结束”为负是 Python 释放在启动阶段为导入/编译'
            '分配的 arena（RSS 回落），泄漏判据请看“稳态段”。'
            % int(tier_b.get('v1_restarts') or 0))
        add('')
    add('**一句话结论**：同一批 Sysmon 事件喂给两套实现，规则层告警逐条逐字段'
        '%s（差异 %d 条，差异率 %.4f%%）——这一层可以断言等价。'
        '生产口径（含 v1 的白名单/限速）差异见 §8，成因是 v2 侧这两项尚未接入（S10 承接），'
        '**不构成“生产告警条数一致”的结论**。'
        % ('完全一致' if tier_a['diff_count'] == 0 else '存在差异',
           tier_a['diff_count'], tier_a['diff_rate_pct']))
    add('')

    # ---------------- 1 环境与证据
    add('## 1. 运行环境与证据')
    add('')
    add('| 项 | 值 |')
    add('| :--- | :--- |')
    add('| 主机 | %s |' % env['host'])
    add('| OS | %s |' % env['os'])
    add('| PowerShell | %s（`powershell.exe`，无 pwsh 7） |' % (env['powershell'] or 'n/a'))
    add('| Python | %s（`%s`） |' % (env['python'], env['python_exe']))
    add('| v2 工作副本 | `%s` |' % env['worktree'])
    add('| v2 git HEAD | `%s` |' % (env['git_head'] or 'n/a'))
    add('| v1 采集器（只读执行） | `%s` |' % env['v1_collector'])
    add('| v1 采集器 SHA256 | `%s` |' % env['v1_collector_sha256'])
    add('| worktree 副本 SHA256 | `%s` |' % env['v1_collector_worktree_sha256'])
    add('| worktree 与生产副本是否一致 | %s |'
        % ('✅ 一致' if env['v1_worktree_matches_production'] else '❌ 不一致（报告以生产副本为准）'))
    add('| v2 规则 SHA256 | `%s` |' % env['v2_rules_sha256'])
    add('| v2 采集 SHA256 | `%s` |' % env['v2_collector_sha256'])
    add('| 运行目录 | `%s` |' % env['workdir'])
    add('')
    add('复现命令：')
    add('')
    add('```powershell')
    add("& 'C:\\Tools\\Miniconda3\\python.exe' tools/soak-v2.py run --minutes %d "
        "--cycle-minutes %d --out <result.json> --out-md <report.md>"
        % (int(result['args']['duration_minutes']), int(result['args']['cycle_minutes'])))
    add('```')
    add('')
    add('> v1 侧一律以 `C:\\Ops` 为工作目录、执行 `C:\\Ops\\computer\\Sysmon-Collector.ps1`：'
        '杀软按路径白名单，worktree 里的同名脚本会被 AMSI 拦截'
        '（`ScriptContainedMaliciousContent`）。本工具只读执行该脚本，'
        '`-OutFile` 指向本次运行目录，**未写入 `C:\\Ops` 或 `C:\\Logs` 任何文件**。')
    add('')

    # ---------------- 2 时间
    add('## 2. 起止时间与实际时长')
    add('')
    add('| 项 | 值 |')
    add('| :--- | :--- |')
    add('| 开始 | `%s`（本地时间） |' % timing['start'])
    add('| 结束 | `%s`（本地时间） |' % timing['end'])
    add('| **实际时长** | **%s** |' % _duration_text(timing['duration_minutes']))
    add('| 计划时长 | %d 分钟 |' % int(result['args']['duration_minutes']))
    add('| 是否自然跑完 | %s |' % ('是' if timing['completed_naturally'] else '否（提前中断/中止）'))
    if result.get('abort_reason'):
        add('| 中止原因 | %s |' % result['abort_reason'])
    add('')

    # ---------------- 3 口径
    add('## 3. 对比口径（两层，不可混用）')
    add('')
    add('### Tier A · 规则层（主指标，§4–§7）')
    add('')
    add('每个周期把一段**闭合时间窗**读成一个中立批次 `batch.jsonl`，原样喂给两边：')
    add('')
    add('- **v1**：临时 PS 脚本 dot-source `Sysmon-Collector.ps1 -LoadOnly`，调用 v1 自己的 '
        '`ConvertFrom-SysmonEventData` + `Invoke-RuleEngine -Event $norm -Immune $null`；')
    add('- **v2**：`core.rules_win.normalize_sysmon_event` + `core.rules_win.evaluate`。')
    add('')
    add('两边都以 `(EventRecordID, rule)` 为身份键，逐条比较 14 个告警字段'
        '（`ts/rule/ruleName/level/technique/image/parent/cmdline/target/dest/detail/pid/parentPid`）。')
    add('这一层**刻意绕过** v1 的免疫耐受与速率限制（传 `-Immune $null`），'
        '隔离出“规则语义是否等价”这一个变量。')
    add('')
    add('两个实现细节（决定这一层能不能真的“覆盖全部事件”）：')
    add('')
    add('1. 批次里的 `CommandLine` 携带**完整**命令行（`cmd_scan`），不是 600 字符截断后的展示字段。'
        '否则两边都按截断文本判定，会丢掉超长命令行的 R2/R13 命中'
        '（`tools/soak-v2.py` 首跑即因这个错误少了 88 条命中，已修）。')
    add('2. 窗口端点是整秒，而 Sysmon 的 `TimeCreated` 有亚秒精度：'
        '`until` 用 `time_created > until` 过滤，`X.001~X.999` 的事件会落到下一个窗口'
        '（其查询条件是 `TimeCreated >= X`）。窗口因此**首尾相接、互不重叠又不留缝**。')
    add('')
    add('### Tier B · 生产流水线（观测口径，§8）')
    add('')
    add('- **v1**：`Sysmon-Collector.ps1 -Follow -Quiet`（完整生产路径：免疫耐受 + 速率限制 + 每轮采集上限）；')
    add('- **v2**：`collector.sysmon.subscribe` → `core.rules_win.evaluate` → JSONL'
        '（耐受压制与速率限制尚未接入，由 **S10** 承接）。')
    add('')
    add('两条告警流按 `(rule, ts, image, cmdline, target, dest, pid, parentPid)` 对齐'
        '（**不含** `level/ruleName/detail`：v1 的静默汇总会改写这三项），'
        '并按 A/B/C/D/E 五类归因。')
    add('')

    # ---------------- 4 告警条数
    add('## 4. 告警条数（Tier A，同一批事件）')
    add('')
    add('| 项 | 值 |')
    add('| :--- | :--- |')
    add('| 对比周期数 | %d |' % len(tier_a['cycles']))
    add('| 消费事件总数 | %d |' % tier_a['events_total'])
    add('| **v1 告警数** | **%d** |' % tier_a['v1_hits'])
    add('| **v2 告警数** | **%d** |' % tier_a['v2_hits'])
    add('| **差异数** | **%d** |' % tier_a['diff_count'])
    add('| **差异率** | **%.4f%%**（判据 ≤ %.2f%%） |'
        % (tier_a['diff_rate_pct'], result['args']['accept_diff_pct']))
    add('')

    # ---------------- 5 分布
    add('## 5. 按规则分布（Tier A）')
    add('')
    add('| 规则 | 名称 | v1 | v2 | 差 |')
    add('| :--- | :--- | ---: | ---: | ---: |')
    for rule in sorted(tier_a['by_rule'], key=_rule_sort_key):
        counts = tier_a['by_rule'][rule]
        meta = rules_win.RULE_META.get(rule)
        add('| %s | %s | %d | %d | %d |'
            % (rule, meta.name if meta else '', counts['v1'], counts['v2'],
               counts['v2'] - counts['v1']))
    add('| **合计** | | **%d** | **%d** | **%d** |'
        % (tier_a['v1_hits'], tier_a['v2_hits'], tier_a['v2_hits'] - tier_a['v1_hits']))
    add('')

    # ---------------- 6 差异清单
    add('## 6. 差异逐条清单（Tier A）')
    add('')
    diff_items: List[Dict[str, Any]] = []
    for cycle in tier_a['cycles']:
        for diff in cycle['diffs']:
            diff_items.append(dict(diff, cycle=cycle['cycle'], window=cycle['since']))
    if not diff_items:
        add('**无**。%d 个周期、%d 次命中，逐条逐字段零差异。'
            % (len(tier_a['cycles']), tier_a['v1_hits']))
    else:
        add('| # | 周期 | 窗口 | 规则 | EventRecordID | 差异类型 | 字段 | v1 值 | v2 值 |')
        add('| ---: | ---: | :--- | :--- | ---: | :--- | :--- | :--- | :--- |')
        for index, diff in enumerate(diff_items, start=1):
            add('| %d | %d | %s | %s | %s | %s | %s | `%s` | `%s` |'
                % (index, diff['cycle'], diff['window'], diff.get('rule', ''),
                   diff.get('record_id', ''), diff.get('kind', ''),
                   diff.get('field', '—'),
                   str(diff.get('v1', ''))[:120], str(diff.get('v2', ''))[:120]))
        add('')
        add('> 每条的判定：`MISSING_IN_V1` = v1 少一条（v2 多检）；'
            '`MISSING_IN_V2` = v2 少一条（v2 漏检）；`FIELD_DIFF` = 同一条命中但字段不同。')
    add('')

    # ---------------- 7 周期明细
    add('## 7. 逐周期明细（Tier A）')
    add('')
    cover = _coverage(tier_a['cycles'], timing)
    add('| 覆盖项 | 值 |')
    add('| :--- | :--- |')
    add('| 首个窗口起点 | `%s` |' % cover['first'])
    add('| 末个窗口终点 | `%s` |' % cover['last'])
    add('| 已覆盖时长 | %s 秒 |' % cover['covered'])
    add('| 运行总时长 | %s 秒 |' % cover['total'])
    add('| **未覆盖时长** | **%s 秒**（运行末尾保护带：`until` 刻意落在当前时刻之前，保证窗口已落盘；'
        '末尾不足 10 秒不再单开一个周期） |' % cover['uncovered'])
    add('')
    add('| 周期 | 窗口起 | 窗口止 | 事件数 | v1 | v2 | 差异 | PS 耗时 ms | v1 白名单压制 |')
    add('| ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |')
    for cycle in tier_a['cycles']:
        add('| %d | %s | %s | %d | %d | %d | %d | %d | %d |'
            % (cycle['cycle'], cycle['since'], cycle['until'], cycle['events'],
               cycle['v1_hits'], cycle['v2_hits'], cycle['diff_count'],
               cycle['ps_elapsed_ms'], cycle['tolerance_suppressed']))
    add('')

    # ---------------- 8 Tier B
    add('## 8. 生产流水线口径（Tier B，观测；**不计入 1% 验收**）')
    add('')
    add('> 这一节**只是观测**，不是等价性断言：v1 走真实生产路径（白名单 + 速率限制 + 每轮采集上限），'
        'v2 侧这两项能力尚未接入（S10）。差异先在这里如实量化、归因；'
        'S10 合并后应重跑本工具，并同时核对 Tier A 与 Tier B。')
    add('')
    add('| 项 | v1（`-Follow`，含白名单+速率限制） | v2（纯规则） |')
    add('| :--- | ---: | ---: |')
    add('| 告警条数 | %d | %d |' % (tier_b['v1_count'], tier_b['v2_count']))
    add('| 对齐上的共同条数 | %d | %d |' % (tier_b['matched'], tier_b['matched']))
    add('| 仅本侧有 | %d | %d |' % (tier_b['v1_only'], tier_b['v2_only']))
    add('| 条数差异率 | %.4f%% | %.4f%% |'
        % (tier_b['diff_rate_pct'], tier_b['diff_rate_pct']))
    add('| 静默汇总记录（level=low / ruleName 含“静默”） | %d | 0 |'
        % tier_b['v1_muted_summary'])
    add('')
    add('### 8.1 归因汇总')
    add('')
    add('| 类别 | 含义 | 条数 |')
    add('| :--- | :--- | ---: |')
    add('| A | v1 免疫耐受压制（v2 未实现该能力） | %d |' % tier_b['categories'].get('A', 0))
    add('| B | v1 没采集到这些事件（§8.6）/ 速率抑制 | %d |'
        % tier_b['categories'].get('B', 0))
    add('| C | 边界时差（订阅/轮询启停不同步） | %d |' % tier_b['categories'].get('C', 0))
    add('| D | v1 有、v2 没有（**v2 遗漏，必须查**） | %d |'
        % tier_b['categories'].get('D', 0))
    add('| E | v1 `-Follow` 崩溃→重启的空洞 | %d |' % tier_b['categories'].get('E', 0))
    add('')
    add('> A 类归因是**精确的**：每周期用 v1 自己的 `Get-ImmuneTolerance` + '
        '`Invoke-RuleEngine -Immune $immune` 跑一遍，直接记录被压制事件的 `EventRecordID`，'
        '不是反推。E 类依据 v1 每次死亡/重启的时间窗（见 §11）。B/C 类依据时间与集合关系推断。')
    add('')
    if tier_b['samples']:
        shown = tier_b['samples'][:30]
        add('### 8.2 差异逐条样本（共 %d 条，下表列前 %d 条）'
            % (tier_b['v2_only'] + tier_b['v1_only'], len(shown)))
        add('')
        add('| # | 类别 | 规则 | 时间 | EventRecordID | 说明 | 告警 detail |')
        add('| ---: | :--- | :--- | :--- | ---: | :--- | :--- |')
        for index, sample in enumerate(shown, start=1):
            reason = {
                'A': 'v1 白名单压制，v2 无白名单',
                'B': 'v1 没采集到（覆盖率见 §8.6）/ 速率抑制',
                'C': '运行边界时差',
                'D': 'v2 遗漏（需排查）',
                'E': 'v1 崩溃重启空洞',
            }.get(sample['category'], '')
            detail = str(sample.get('detail', '')).replace('|', '\\|')[:120]
            image = str(sample.get('image', ''))
            origin = '%s（`%s`）' % (reason, image) if image else reason
            add('| %d | %s | %s | %s | %s | %s | %s |'
                % (index, sample['category'], sample['rule'], sample['time'],
                   sample['record_id'] or '—', origin, detail))
        add('')
        if tier_b['v2_only'] + tier_b['v1_only'] > len(shown):
            add('> 其余 %d 条同口径，完整清单在结果 JSON 的 `tier_b.samples` 里。'
                % (tier_b['v2_only'] + tier_b['v1_only'] - len(shown)))
            add('')
    add('### 8.3 按规则分布（Tier B）')
    add('')
    add('| 规则 | v1 | v2 |')
    add('| :--- | ---: | ---: |')
    for rule in sorted(set(tier_b['v1_by_rule']) | set(tier_b['v2_by_rule']),
                       key=_rule_sort_key):
        add('| %s | %d | %d |' % (rule, tier_b['v1_by_rule'].get(rule, 0),
                                  tier_b['v2_by_rule'].get(rule, 0)))
    add('')
    add('### 8.4 v1 `-Follow` 退出与重启记录')
    add('')
    if not tier_b.get('v1_restarts'):
        add('本次运行 v1 `-Follow` 未提前退出（0 次重启）。')
    else:
        add('v1 `-Follow` **提前退出 %d 次，已全部自动重启**。'
            '每次死亡都由 Sysmon 的 `Image="<unknown process>"` 事件触发：'
            '`Test-ImmuneSuppressed` 该值交给 '
            '`[System.IO.Path]::GetFileNameWithoutExtension()`，'
            '`<` `>` 是非法路径字符 → `ArgumentException` 从 `Invoke-Follow` 的 '
            '`while` 循环抛出 → 脚本退出（v1 既有缺陷，**不是本工具引入的**）。'
            % tier_b['v1_restarts'])
        add('')
        add('| # | 死亡时间 | 恢复时间（含 3s 宽限） |')
        add('| ---: | :--- | :--- |')
        for index, gap in enumerate(tier_b.get('v1_gaps') or [], start=1):
            add('| %d | %s | %s |' % (index, gap.get('from', ''), gap.get('to', '')))
        add('')
        add('> 这些空洞内 v1 完全没有消费事件，因此不会产出告警；对应的 v2 告警在 §8.1 '
            '被归入 E 类。**这是 v1 的可用性缺陷，S7 只能如实记录，不能修改 '
            '`C:\\Ops` 的脚本去修它。**')
        if tier_b['categories'].get('E', 0) == 0:
            add('>')
            add('> 本次 E 类为 **0**：每次空洞只有约 3 秒（死亡→重启），'
                '这 3 秒内恰好没有产生告警的事件。')
    add('')
    self_stats = _v1_self_stats(result.get('incidents') or [])
    add('### 8.5 v1 自报统计（交叉验证 A/B 归因）')
    add('')
    if not self_stats['rows']:
        add('v1 进程被正常终止，未打印自报统计行（`finally` 只在脚本自身退出时执行）。')
    else:
        add('| # | 采集事件 | 命中告警 | 白名单压制 | 速率抑制 |')
        add('| ---: | ---: | ---: | ---: | ---: |')
        for index, row in enumerate(self_stats['rows'], start=1):
            add('| %d | %d | %d | %d | %d |'
                % (index, row['collected'], row['matched'], row['suppressed'],
                   row['rate_limited']))
        totals = self_stats['totals']
        add('| **合计** | **%d** | **%d** | **%d** | **%d** |'
            % (totals['collected'], totals['matched'], totals['suppressed'],
               totals['rate_limited']))
        add('')
        add('> 这几列是 **v1 自己算的**（`Show-Stats`），与 §8.1 的归因互相独立，两者对得上：')
        add('')
        add('- v1 白名单压制的是**事件**（共 %d 条），其中只有一部分会产生告警 → 对应 A 类 %d 条；'
            % (totals['suppressed'], tier_b['categories'].get('A', 0)))
        add('- v1 速率抑制 %d 条 + **采集漏事件**（§8.6，合计覆盖率约 %s%%）→ 对应 B 类 %d 条。'
            'B 类的大头是“v1 没采集到”，不是“v1 判得不一样”。'
            % (totals['rate_limited'],
               _fmt(_coverage_summary(_v1_coverage(result))['overall']),
               tier_b['categories'].get('B', 0)))
        add('')
        add('> 提醒：被强杀的那个 v1 实例不会打印统计行，所以合计是**下界**。')
    add('')
    coverage = _v1_coverage(result)
    measured = [row for row in coverage if row['coverage_pct'] is not None]
    if measured:
        add('### 8.6 v1 `-Follow` 的事件覆盖率（实测，非推断）')
        add('')
        add('v1 `-Follow` 的增量轮询是 `Get-WinEvent -MaxEvents 200`（每轮最多 200 条），'
            '而一轮两次查询本身要几秒。事件速率高时，轮询间隔内到达的事件超过上限就会被跳过。'
            '下表把 **v1 自己报的 `采集` 数**与同区间 Tier A 实际消费的事件数并列'
            '（窗口跨实例边界时按时间重叠比例摊分）：')
        add('')
        add('| 实例 | 存活区间 | v1 自报采集 | 同区间 Tier A 事件数 | 覆盖率 | v1 自报命中 |')
        add('| ---: | :--- | ---: | ---: | ---: | ---: |')
        for row in coverage:
            add('| %d | %s ~ %s | %s | %d | %s | %s |'
                % (row['index'], row['from'], row['to'],
                   _fmt(row['self_collected']), row['tier_a_events'],
                   _fmt(row['coverage_pct'], '%'),
                   _fmt(row['self_matched'])))
        add('')
        counts = [row['coverage_pct'] for row in measured]
        summary = _coverage_summary(coverage)
        add('> 覆盖率区间 **%s%% ~ %s%%**（合计约 **%s%%**：v1 自报采集 %d 条 / 同区间 Tier A %d 条）。'
            '结论：**v1 的 `-Follow` 在本机丢掉了大部分事件**，它的规则引擎根本没机会看到这些事件。'
            '这直接解释了 §8.1 的 B 类 —— 那些差异不是“判定不一致”，是“v1 没采集到”。'
            % (_fmt(min(counts)), _fmt(max(counts)), _fmt(summary['overall']),
               summary['self'], summary['span']))
        add('')

    # ---------------- 9 内存
    add('## 9. 内存曲线（工作集；设定采样间隔 %d 分钟，实际点位见下表）'
        % int(result['args']['mem_interval_minutes']))
    add('')
    add('| 时刻 | 已运行(min) | v1 WS (MB) | v2 WS (MB) | soak WS (MB) | 备注 |')
    add('| :--- | ---: | ---: | ---: | ---: | :--- |')
    for sample in samples:
        add('| %s | %.1f | %s | %s | %s | %s |'
            % (sample['t'], sample['elapsed_min'], _fmt(sample['v1_ws_mb']),
               _fmt(sample['v2_ws_mb']), _fmt(sample['soak_ws_mb']), sample.get('note', '')))
    add('')
    add('| 指标 | v1（PowerShell `-Follow`） | v2（Python worker） |')
    add('| :--- | ---: | ---: |')
    add('| 起始 | %s MB | %s MB |' % (_fmt(growth['v1_start_mb']), _fmt(growth['v2_start_mb'])))
    add('| 结束 | %s MB | %s MB |' % (_fmt(growth['v1_end_mb']), _fmt(growth['v2_end_mb'])))
    add('| 峰值 | %s MB | %s MB |' % (_fmt(growth['v1_peak_mb']), _fmt(growth['v2_peak_mb'])))
    add('| 起始→结束增长 | %s%% | %s%% |'
        % (_fmt(growth['v1_start_to_end_pct']), _fmt(growth['v2_start_to_end_pct'])))
    add('| 稳态段增长（自第 2 个采样点） | %s%% | %s%% |'
        % (_fmt(growth['v1_steady_pct']), _fmt(growth['v2_steady_pct'])))
    add('')
    add('> 判据取**起始→结束**增长率（保守口径）。启动阶段 .NET/Python 的 JIT 与缓存预热'
        '会让首个采样点偏高/偏低，因此另外给出“稳态段增长”作为参考。')
    add('>')
    add('> 本次存活采样点共 **%d 个**（`v1_samples=%s` / `v2_samples=%s`）：采样发生在'
        '**每个对比周期结束后**，而一个周期本身要跑 1~2 分钟，所以点位不会严格落在 10 分钟网格上。'
        '24h 跑（周期 10 分钟）会得到约 144 个点。'
        % (len([s for s in samples if s.get('note') != '停止后']),
           growth.get('v1_samples'), growth.get('v2_samples')))
    if tier_b.get('v1_restarts'):
        add('>')
        add('> ⚠️ v1 侧本次被自动重启 **%d 次**（见 §8.4）：上表中 v1 的“结束”值属于**最后一个'
            '实例**，起始值属于**首个实例**。因此 v1 的增长数字只反映“同一实例内”的走势，'
            '不能当作 24h 连续运行的泄漏结论；长跑泄漏以 **v2 worker**（重启 %d 次）为准。'
            % (tier_b['v1_restarts'], tier_b.get('v2_restarts', 0)))
    add('')

    # ---------------- 10 24h
    add('## 10. 24 小时全量运行命令（**尚未执行**）')
    add('')
    add('> 🔴 **24h 全量必须在 S10（耐受压制 + 速率限制接入 `service/engine.py`）合并之后重跑**，'
        '不是现在。S10 合并前跑 24h，Tier B 的差异只会在 24 小时尺度上重复放大，'
        '得不到“生产告警条数一致”的结论。')
    add('')
    add('```powershell')
    add(result['cmd_24h'])
    add('```')
    add('')
    add('说明：')
    add('')
    add('- 前置条件：S10 已合并；v2 的 `service/engine.py` 已接入耐受压制与速率限制；')
    add('- `--cycle-minutes 10`：每 10 分钟一个对比周期（批次约 5k 事件，PS 回放约 40s~2min/周期）；')
    add('- 24h 期间 v1 `-Follow` 与 v2 worker 各自长跑，内存每 10 分钟采样一次（144 个点）；')
    add('- 后台运行建议用任务计划/独立控制台，**不要**放在会休眠的会话里；')
    add('- 产物：`docs/v2/soak-24h.json`（机器可读）+ `docs/v2/soak-24h-report.md`（本文同格式）。')
    add('')

    # ---------------- 11 异常
    add('## 11. 异常与中断记录')
    add('')
    if not result['incidents']:
        add('**无**。两个长跑进程全程存活，%d 个周期全部完成对比。' % len(tier_a['cycles']))
    else:
        add('| 时间 | 类型 | 详情 |')
        add('| :--- | :--- | :--- |')
        for incident in result['incidents']:
            detail = _dedupe_lines(str(incident['detail']))
            detail = detail.replace('\n', '<br>').replace('|', '\\|')
            add('| %s | `%s` | %s |' % (incident['t'], incident['kind'], detail[:1200]))
    add('')

    # ---------------- 12 已知未完成
    add('## 12. 已知未完成项')
    add('')
    for gap in result['known_gaps']:
        add('- %s' % gap)
    add('')
    add('## 13. 需要 lead 决策的事项')
    add('')
    add('| # | 事项 | 现状 | 选项 |')
    add('| ---: | :--- | :--- | :--- |')
    add('| 1 | 24 小时全量双跑排期 | 未执行（本文只覆盖实际时长） | '
        '**必须在 S10 合并后重跑**（§10 命令）；S10 前跑不产生“生产一致”结论 |')
    add('| 2 | v2 免疫耐受压制 | 未实现（S10 承接）→ Tier B 的 A 类差异 | '
        'S10 合并后重跑本工具，Tier B 的 A 类应归零 |')
    add('| 3 | v2 速率抑制 | 未实现（S10 承接）→ Tier B 的 B 类差异 | '
        'S10 合并后重跑本工具，Tier B 的 B 类应显著下降 |')
    add('| 4 | v1 `-Follow` 的 `<unknown process>` 崩溃 | '
        'v1 既有缺陷，本卡**禁止**修改 `C:\\Ops` | '
        '(a) 另开维护卡修 v1（改生产脚本需人类批准）；(b) 记录为已知缺陷、v2 复现需保证不崩（已满足）；'
        '(c) 修好前 Tier B 只能用自动重启 + 空洞记录 |')
    add('| 5 | v1 `-Follow` 事件覆盖率偏低（§8.6 实测） | '
        'v1 既有缺陷（每轮 200 条上限 + 轮询耗时） | '
        '(a) 另开维护卡修 v1；(b) Tier B 只作观测、不据此判定 v2；(c) 以 Tier A 为唯一等价性依据 |')
    add('')
    add('---')
    add('')
    add('_本报告由 `tools/soak-v2.py` 生成；数字取自同目录同级 JSON，未做人工修饰。_')
    add('')
    return '\n'.join(lines)


def print_verdict(result: Dict[str, Any]) -> None:
    """把判定结果打到 stdout（后台任务日志里可直接读）。"""
    print('\n=== S7 双跑结果 ===')
    print('时长 %.1f 分钟（%s ~ %s）'
          % (result['timing']['duration_minutes'], result['timing']['start'],
             result['timing']['end']))
    tier_a = result['tier_a']
    print('Tier A（规则层）：v1=%d v2=%d diff=%d rate=%.4f%%'
          % (tier_a['v1_hits'], tier_a['v2_hits'], tier_a['diff_count'],
             tier_a['diff_rate_pct']))
    tier_b = result['tier_b']
    print('Tier B（生产流水线）：v1=%d v2=%d 差异率=%.4f%% 归因=%s'
          % (tier_b['v1_count'], tier_b['v2_count'], tier_b['diff_rate_pct'],
             tier_b['categories']))
    growth = result['memory']['growth']
    print('内存：v1 %s→%s MB (%s%%)  v2 %s→%s MB (%s%%)'
          % (growth['v1_start_mb'], growth['v1_end_mb'], growth['v1_start_to_end_pct'],
             growth['v2_start_mb'], growth['v2_end_mb'], growth['v2_start_to_end_pct']))
    for check in result['verdict']['checks']:
        print('  [%s] %s：%s（判据 %s）'
              % ('PASS' if check['passed'] else 'FAIL', check['name'],
                 check['measured'], check['limit']))
    print('总体：%s' % ('通过' if result['verdict']['passed'] else '未通过'))


# ======================================================================
# CLI
# ======================================================================

def build_parser() -> argparse.ArgumentParser:
    """构造命令行解析器。"""
    parser = argparse.ArgumentParser(
        description='S7 双跑长稳：v1 PowerShell vs v2 Python，同一批 Sysmon 事件逐条对齐',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='示例：\n'
               "  %(prog)s --minutes 35\n"
               "  %(prog)s --hours 24 --out docs/v2/soak-24h.json\n"
               "  %(prog)s report --result docs/v2/soak-24h.json --out-md docs/v2/soak-report.md\n",
    )
    sub = parser.add_subparsers(dest='command')

    run = sub.add_parser('run', help='执行双跑长稳（默认子命令）')
    group = run.add_mutually_exclusive_group()
    group.add_argument('--minutes', type=float, default=None, help='实测时长（分钟，默认 30）')
    group.add_argument('--hours', type=float, default=None, help='实测时长（小时，如 24）')
    run.add_argument('--cycle-minutes', type=float, default=5,
                     help='每个对比周期覆盖的分钟数（默认 5）')
    run.add_argument('--mem-interval-minutes', type=float, default=10,
                     help='工作集采样间隔分钟数（默认 10）')
    run.add_argument('--out', default=None, help='结果 JSON 路径（默认 <workdir>/result.json）')
    run.add_argument('--out-md', default=None, help='同时生成 Markdown 报告的路径')
    run.add_argument('--workdir', default=None, help='运行目录（默认 %%TEMP%%\\aegis-soak-<时间戳>）')
    run.add_argument('--include-image-load', action='store_true',
                     help='把 ImageLoad(7) 纳入订阅/采集（本机 Sysmon 未启用，默认关）')
    run.add_argument('--no-immune-pass', action='store_true',
                     help='跳过 v1 白名单压制统计（省一半 PS 时间，Tier B 的 A 类归因会失效）')
    run.add_argument('--max-events', type=int, default=DEFAULT_MAX_EVENTS,
                     help='单周期核心事件读取上限（默认 %d）' % DEFAULT_MAX_EVENTS)
    run.add_argument('--injection-max-events', type=int, default=DEFAULT_INJECTION_MAX_EVENTS,
                     help='单周期注入类事件读取上限（默认 %d）' % DEFAULT_INJECTION_MAX_EVENTS)
    run.add_argument('--max-diff-details', type=int, default=200,
                     help='差异明细最多保留条数（默认 200）')
    run.add_argument('--accept-diff-pct', type=float, default=1.0,
                     help='Tier A 差异率阈值（默认 1.0%%）')
    run.add_argument('--accept-mem-pct', type=float, default=10.0,
                     help='工作集增长率阈值（默认 10%%）')
    run.add_argument('--duration-minutes', type=float, default=None,
                     help=argparse.SUPPRESS)  # 内部字段，供 build_result 读取

    follow = sub.add_parser('v2follow', help='（内部）v2 长跑 worker')
    follow.add_argument('--out', required=True, help='告警 JSONL 输出路径')
    follow.add_argument('--stop-file', default='', help='该文件出现即优雅退出')
    follow.add_argument('--include-image-load', action='store_true', help='订阅 ImageLoad(7)')

    report = sub.add_parser('report', help='由已有结果 JSON 重新生成 Markdown')
    report.add_argument('--result', required=True, help='result.json 路径')
    report.add_argument('--out-md', required=True, help='输出 Markdown 路径')
    return parser


def cmd_report(args: argparse.Namespace) -> int:
    """由结果 JSON 重新渲染 Markdown（不重跑任何东西）。"""
    path = Path(args.result)
    if not path.is_file():
        print('结果文件不存在：%s' % path, file=sys.stderr)
        return 2
    result = json.loads(path.read_text(encoding='utf-8'))
    # “已知未完成项”是**静态文字**（不含实测数字），重新生成时用当前代码的版本，
    # 避免用旧版本工具跑出来的清单覆盖新口径（例如 S10 的范围声明）。
    result['known_gaps'] = _known_gaps()
    out = Path(args.out_md)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_markdown(result), encoding='utf-8')
    print('报告已写入 %s' % out)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    """执行双跑长跑（默认入口）。"""
    if args.duration_minutes is None:
        if args.hours is not None:
            args.duration_minutes = args.hours * 60.0
        elif args.minutes is not None:
            args.duration_minutes = args.minutes
        else:
            args.duration_minutes = 30.0
    if args.duration_minutes <= 0:
        print('时长必须为正（--minutes / --hours）', file=sys.stderr)
        return 2
    if not PS_COLLECTOR.is_file():
        print('找不到 v1 采集器：%s' % PS_COLLECTOR, file=sys.stderr)
        return 2
    if not OPS_ROOT.is_dir():
        print('找不到 %s（v1 侧必须从该目录执行，杀软按路径放行）' % OPS_ROOT, file=sys.stderr)
        return 2
    if args.out is None and args.workdir:
        args.out = str(Path(args.workdir) / 'result.json')
    return SoakRun(args).run()


def main(argv: Optional[Sequence[str]] = None) -> int:
    """入口：无子命令时默认 ``run``（支持 ``tools/soak-v2.py --hours 24`` 直接跑）。"""
    _ensure_utf8_stdout()
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw or (raw[0].startswith('-') and raw[0] not in ('-h', '--help')):
        raw = ['run'] + raw
    parser = build_parser()
    args = parser.parse_args(raw)
    if args.command == 'v2follow':
        return cmd_v2follow(args)
    if args.command == 'report':
        return cmd_report(args)
    return cmd_run(args)


if __name__ == '__main__':
    raise SystemExit(main())
