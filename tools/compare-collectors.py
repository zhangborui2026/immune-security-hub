# -*- coding: utf-8 -*-
"""Python 采集器（collector）与 PowerShell 采集器（Sysmon-Collector.ps1）逐条对比。

对比口径（与 ``tools/compare_adapters.py`` 的双跑思路一致，但比较到**字段级**）：

1. **同一时间窗**：两边使用同一个 ``since``（整秒对齐），PowerShell 侧通过在临时
   脚本里 dot-source ``computer/Sysmon-Collector.ps1 -LoadOnly`` 后调用
   ``Get-AegisEventBatch``（``-Once`` 的唯一采集入口），因此与生产 ``-Once`` 完全同源。
2. **同一事件集合**：以 ``EventRecordID`` 为身份键，报告两边各自多/缺哪些记录。
3. **逐字段**：``EventId`` + ``PS_FIELD_ORDER``（与 ``ConvertFrom-SysmonEventData``
   同序）逐字段比较；``TimeCreated`` 比较 ``yyyy-MM-ddTHH:mm:ss`` 本地时间文本，
   PS 的 ``$null`` 与 Python 的 ``''`` 等价（所有 PS 消费者都用 ``[string]`` 取值）。
4. 退出码：0 = 差异 0；1 = 有差异；2 = 运行失败。

用法::

    python tools/compare-collectors.py --duration 60
    python tools/compare-collectors.py --duration 60 --include-image-load
    python tools/compare-collectors.py --xml tests/fixtures/sysmon-evasion-cases.xml

``--xml`` 模式不依赖本机 Sysmon：把离线回放 XML 同时交给 PS 的
``ConvertFrom-SysmonEventData`` 与 Python 的 :func:`collector.normalize.normalize_event_data`，
逐条比较规范化结果（用于覆盖 7/8/25 等当前通道没在产生的事件类型）。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collector import NormalizedEvent, PS_FIELD_ORDER, TIMESTAMP_FORMAT, read_events  # noqa: E402
from collector.normalize import normalize_event_data, parse_event_xml  # noqa: E402

#: PS 5.1（本机没有 pwsh 7）；找不到时回退到 PATH 上的 powershell.exe。
POWERSHELL = shutil.which('powershell') or 'powershell.exe'
#: 被对比的 PowerShell 采集器（本 worktree 内的副本）。
PS_COLLECTOR = ROOT / 'computer' / 'Sysmon-Collector.ps1'
#: 本机 Defender 的 AMSI 只对 ``C:\Ops\computer`` 放行（该目录在排除列表中），
#: worktree 副本会被 “ScriptContainedMaliciousContent” 拦下。允许回退到该副本，
#: 但**必须先校验 SHA256 与 worktree 副本完全一致**，否则拒绝——不能拿不同版本
#: 的脚本冒充同源对比。
PS_COLLECTOR_FALLBACKS: Tuple[Path, ...] = (Path(r'C:\Ops\computer\Sysmon-Collector.ps1'),)

_AMSI_MARKERS = ('blocked by your antivirus', 'contained malicious content')

#: 实时对比窗口终点比“现在”早多少秒（保证两边读取时窗口已闭合）。
END_GUARD_SECONDS = 5

#: 实时模式：复用 PS 唯一采集入口，输出规范化事件 JSONL（纯 ASCII，避免 PS 5.1 编码歧义）。
_PS_LIVE_SCRIPT = r"""
param(
    [Parameter(Mandatory=$true)][string]$Collector,
    [Parameter(Mandatory=$true)][string]$Since,
    [Parameter(Mandatory=$true)][string]$Until,
    [Parameter(Mandatory=$true)][string]$Out,
    [int]$MaxEvents = 2000,
    [int]$InjectionMaxEvents = 500,
    [switch]$IncludeImageLoad
)
$ErrorActionPreference = 'Stop'
. $Collector -LoadOnly
$sinceDt = [datetime]::Parse($Since, [System.Globalization.CultureInfo]::InvariantCulture,
                             [System.Globalization.DateTimeStyles]::RoundtripKind)
$untilDt = [datetime]::Parse($Until, [System.Globalization.CultureInfo]::InvariantCulture,
                             [System.Globalization.DateTimeStyles]::RoundtripKind)
$recs = @(Get-AegisEventBatch -Since $sinceDt -MaxEvents $MaxEvents `
        -InjectionMaxEvents $InjectionMaxEvents -IncludeImageLoad:$IncludeImageLoad)
$lines = New-Object 'System.Collections.Generic.List[string]'
foreach ($rec in $recs) {
    if ($rec.TimeCreated -gt $untilDt) { continue }
    $norm = ConvertFrom-SysmonEvent -Record $rec
    $o = [ordered]@{ RecordId = [long]$rec.RecordId }
    foreach ($p in $norm.PSObject.Properties) {
        $v = $p.Value
        if ($p.Name -eq 'TimeCreated') { $v = ([datetime]$v).ToString('yyyy-MM-ddTHH:mm:ss') }
        if ($null -eq $v) { $v = '' }
        $o[$p.Name] = $v
    }
    $lines.Add(($o | ConvertTo-Json -Compress -Depth 4))
}
[System.IO.File]::WriteAllLines($Out, $lines, (New-Object System.Text.UTF8Encoding($false)))
"""

#: 回放模式：按 -ReplayXml 的解析口径（但输出规范化对象）逐条输出。
_PS_FIXTURE_SCRIPT = r"""
param(
    [Parameter(Mandatory=$true)][string]$Collector,
    [Parameter(Mandatory=$true)][string]$Xml,
    [Parameter(Mandatory=$true)][string]$Out
)
$ErrorActionPreference = 'Stop'
. $Collector -LoadOnly
$doc = New-Object System.Xml.XmlDocument
$doc.Load($Xml)
$lines = New-Object 'System.Collections.Generic.List[string]'
$index = 0
foreach ($evNode in @($doc.SelectNodes('//*[local-name()="Event"]'))) {
    $index++
    $data = @{}
    foreach ($d in $evNode.SelectNodes('.//*[local-name()="EventData"]/*[local-name()="Data"]')) {
        $name = [string]$d.GetAttribute('Name')
        if (-not $name) { $name = [string]$d.Name }
        $data[$name] = [string]$d.InnerText
    }
    $idNode = $evNode.SelectSingleNode('.//*[local-name()="System"]/*[local-name()="EventID"]')
    if (-not $idNode) { continue }
    $eventId = [int]$idNode.InnerText
    $tNode = $evNode.SelectSingleNode('.//*[local-name()="System"]/*[local-name()="TimeCreated"]')
    $timeText = if ($tNode) { $tNode.GetAttribute('SystemTime') } else { '' }
    $time = if ($timeText) {
        [datetime]::Parse($timeText, [System.Globalization.CultureInfo]::InvariantCulture,
                          [System.Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
    } else { Get-Date }
    $norm = ConvertFrom-SysmonEventData -Data $data -TimeCreated $time -EventId $eventId
    $o = [ordered]@{ Index = $index }
    foreach ($p in $norm.PSObject.Properties) {
        $v = $p.Value
        if ($p.Name -eq 'TimeCreated') { $v = ([datetime]$v).ToString('yyyy-MM-ddTHH:mm:ss') }
        if ($null -eq $v) { $v = '' }
        $o[$p.Name] = $v
    }
    $lines.Add(($o | ConvertTo-Json -Compress -Depth 4))
}
[System.IO.File]::WriteAllLines($Out, $lines, (New-Object System.Text.UTF8Encoding($false)))
"""


# ---------------------------------------------------------------- PS 侧调用
def _sha256(path: Path) -> str:
    """返回文件 SHA256（小写十六进制）。"""
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def ps_collector_candidates() -> List[Path]:
    """可执行的 PS 采集器候选列表（worktree 副本优先，回退副本须哈希一致）。

    :raises RuntimeError: worktree 副本不存在，或回退副本哈希不一致
    """
    if not PS_COLLECTOR.is_file():
        raise RuntimeError('找不到 PowerShell 采集器：%s' % PS_COLLECTOR)
    primary_hash = _sha256(PS_COLLECTOR)
    candidates: List[Path] = [PS_COLLECTOR]
    for fallback in PS_COLLECTOR_FALLBACKS:
        if not fallback.is_file():
            continue
        if _sha256(fallback) != primary_hash:
            raise RuntimeError(
                '回退采集器与 worktree 副本内容不一致，拒绝用于对比：%s' % fallback
            )
        candidates.append(fallback)
    return candidates


def _run_powershell(
    script_text: str,
    arguments: Sequence[str],
    *,
    collector_argument_index: int,
) -> Path:
    """执行临时 PS 脚本；遇到 AMSI 拦截时按哈希校验回退到 ``C:\\Ops`` 副本。

    :param arguments: 已构造好的参数列表（其中第 ``collector_argument_index`` 项是
        采集器脚本路径，回退时会被替换）
    :return: 实际使用的采集器路径
    :raises RuntimeError: 所有候选都失败（附 stdout/stderr）
    """
    temp_dir = Path(tempfile.mkdtemp(prefix='aegis-compare-'))
    script_path = temp_dir / 'dump.ps1'
    # PS 5.1 对无 BOM 的 UTF-8 按 ANSI 解析；脚本正文是全 ASCII，加 BOM 更稳妥。
    script_path.write_text(script_text, encoding='utf-8-sig')
    failures: List[str] = []
    for candidate in ps_collector_candidates():
        resolved = list(arguments)
        resolved[collector_argument_index] = str(candidate)
        command = [
            POWERSHELL, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
            '-File', str(script_path),
        ] + resolved
        completed = subprocess.run(command, capture_output=True, timeout=300)
        stdout = completed.stdout.decode('utf-8', 'replace')
        stderr = completed.stderr.decode('utf-8', 'replace')
        if completed.returncode == 0:
            return candidate
        combined = (stdout + stderr).lower()
        if not any(marker in combined for marker in _AMSI_MARKERS):
            raise RuntimeError(
                'PowerShell 采集失败（exit=%d，采集器=%s）\n--- stdout ---\n%s\n--- stderr ---\n%s'
                % (completed.returncode, candidate, stdout, stderr)
            )
        failures.append('%s（AMSI 拦截，SHA256=%s）' % (candidate, _sha256(candidate)))
    raise RuntimeError(
        'PowerShell 采集被 AMSI 拦截且无可用的哈希一致副本：\n  %s' % '\n  '.join(failures)
    )


def _read_jsonl(path: Path) -> List[Dict[str, Any]]:
    """读取 PS 输出的规范化事件 JSONL。"""
    records: List[Dict[str, Any]] = []
    with path.open('r', encoding='utf-8-sig') as handle:
        for line_number, line in enumerate(handle, start=1):
            text = line.strip()
            if not text:
                continue
            try:
                item = json.loads(text)
            except ValueError as exc:
                raise RuntimeError('PS 输出第 %d 行不是合法 JSON：%s' % (line_number, exc)) from exc
            if not isinstance(item, dict):
                raise RuntimeError('PS 输出第 %d 行不是对象：%r' % (line_number, item))
            records.append(item)
    return records


def dump_ps_live(
    since: datetime,
    until: datetime,
    *,
    include_image_load: bool = False,
    max_events: int = 2000,
    injection_max_events: int = 500,
) -> Tuple[List[Dict[str, Any]], Path]:
    """用 PS 采集入口读取闭区间 ``[since, until]``，返回（规范化字典列表, 实际脚本路径）。"""
    temp_dir = Path(tempfile.mkdtemp(prefix='aegis-compare-out-'))
    output_path = temp_dir / 'ps-events.jsonl'
    arguments = [
        '-Collector', str(PS_COLLECTOR),
        '-Since', since.astimezone().isoformat(),
        '-Until', until.astimezone().isoformat(),
        '-Out', str(output_path),
        '-MaxEvents', str(max_events),
        '-InjectionMaxEvents', str(injection_max_events),
    ]
    if include_image_load:
        arguments.append('-IncludeImageLoad')
    try:
        used = _run_powershell(_PS_LIVE_SCRIPT, arguments, collector_argument_index=1)
        return _read_jsonl(output_path), used
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def dump_ps_fixture(xml_path: Path) -> Tuple[List[Dict[str, Any]], Path]:
    """用 PS ``ConvertFrom-SysmonEventData`` 规范化回放 XML，返回（带 ``Index`` 的字典列表, 脚本路径）。"""
    temp_dir = Path(tempfile.mkdtemp(prefix='aegis-compare-out-'))
    output_path = temp_dir / 'ps-fixture.jsonl'
    arguments = [
        '-Collector', str(PS_COLLECTOR),
        '-Xml', str(xml_path),
        '-Out', str(output_path),
    ]
    try:
        used = _run_powershell(_PS_FIXTURE_SCRIPT, arguments, collector_argument_index=1)
        return _read_jsonl(output_path), used
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


# ---------------------------------------------------------------- Python 侧
def read_fixture_events(xml_path: Path) -> List[NormalizedEvent]:
    """解析回放 XML 的全部 ``<Event>``（文档顺序），返回规范化事件列表。"""
    root = ET.fromstring(xml_path.read_text(encoding='utf-8-sig'))
    events: List[NormalizedEvent] = []
    for node in root:
        if str(node.tag).rsplit('}', 1)[-1] != 'Event':
            continue
        xml_text = ET.tostring(node, encoding='unicode')
        raw = parse_event_xml(xml_text, require_record_id=False)
        events.append(normalize_event_data(raw.data, raw.time_created, raw.event_id))
    if not events:
        raise RuntimeError('回放 XML 中没有 <Event>：%s' % xml_path)
    return events


# ---------------------------------------------------------------- 比较
def _normalized_ps_value(value: Any) -> Any:
    """PS ``$null`` 与 Python ``''`` 等价（PS 消费者统一 ``[string]`` 取值）。"""
    return '' if value is None else value


def compare_records(
    python_records: Sequence[Dict[str, Any]],
    ps_records: Sequence[Dict[str, Any]],
    *,
    identity_key: str,
    label: str,
    max_details: int = 200,
) -> int:
    """逐条逐字段比较两份规范化事件，打印差异报告并返回差异条数。

    :param python_records: Python 侧记录（含 ``identity_key``）
    :param ps_records: PowerShell 侧记录（含 ``identity_key``）
    :param identity_key: 身份键：实时模式 ``RecordId``，回放模式 ``Index``
    :param label: 报告标题
    :param max_details: 明细最多打印多少条（超出部分汇总计数）
    """
    python_map = {int(record[identity_key]): record for record in python_records}
    ps_map = {int(record[identity_key]): record for record in ps_records}

    python_ids = [int(record[identity_key]) for record in python_records]
    ps_ids = [int(record[identity_key]) for record in ps_records]
    python_event_ids = Counter(int(record['EventId']) for record in python_records)
    ps_event_ids = Counter(int(record['EventId']) for record in ps_records)

    details: List[str] = []
    diff_count = 0

    if python_ids != ps_ids:
        diff_count += 1
        details.append(
            '[SEQ] 记录序列不一致：python=%d 条 / ps=%d 条（身份键顺序不同）'
            % (len(python_ids), len(ps_ids))
        )
    if python_event_ids != ps_event_ids:
        diff_count += 1
        details.append(
            '[DIST] EventID 分布不一致：python=%s / ps=%s'
            % (dict(sorted(python_event_ids.items())), dict(sorted(ps_event_ids.items())))
        )

    for record_id in sorted(set(python_map) | set(ps_map)):
        if record_id not in python_map:
            diff_count += 1
            details.append('[MISSING_IN_PYTHON] %s=%d（PS 有，Python 没有）' % (identity_key, record_id))
            continue
        if record_id not in ps_map:
            diff_count += 1
            details.append('[MISSING_IN_PS] %s=%d（Python 有，PS 没有）' % (identity_key, record_id))
            continue
        left = python_map[record_id]
        right = ps_map[record_id]
        for field in PS_FIELD_ORDER:
            if field not in left:
                diff_count += 1
                details.append(
                    '[FIELD_MISSING] %s=%d 字段 %s 在 Python 侧缺失' % (identity_key, record_id, field)
                )
                continue
            left_value = _normalized_ps_value(left[field])
            right_value = _normalized_ps_value(right.get(field))
            if left_value != right_value:
                diff_count += 1
                details.append(
                    '[FIELD_DIFF] %s=%d EventId=%s 字段 %s: python=%r ps=%r'
                    % (identity_key, record_id, left.get('EventId'), field, left_value, right_value)
                )

    print('== %s ==' % label)
    print('记录数：Python %d / PowerShell %d' % (len(python_records), len(ps_records)))
    print('EventID 分布：Python %s / PowerShell %s'
          % (dict(sorted(python_event_ids.items())), dict(sorted(ps_event_ids.items()))))
    if diff_count == 0:
        print('差异：0（数量一致、EventID 分布一致、%d 个字段逐条一致）' % len(PS_FIELD_ORDER))
    else:
        print('差异：%d 项（明细最多显示 %d 条）' % (diff_count, max_details))
        for line in details[:max_details]:
            print('  ' + line)
        if len(details) > max_details:
            print('  ... 其余 %d 条明细省略' % (len(details) - max_details))
    return diff_count


def _build_python_live_records(
    since: datetime,
    until: datetime,
    *,
    include_image_load: bool,
    max_events: int,
    injection_max_events: int,
) -> List[Dict[str, Any]]:
    """调用 Python 采集器，产出带 ``RecordId`` 的规范化字典列表。"""
    records: List[Dict[str, Any]] = []
    for collected in read_events(
        since=since,
        until=until,
        include_image_load=include_image_load,
        max_events=max_events,
        injection_max_events=injection_max_events,
    ):
        item = {'RecordId': collected.record_id}
        item.update(collected.event.to_ps_dict())
        records.append(item)
    return records


def run_live(args: argparse.Namespace) -> int:
    """实时通道对比：固定同一闭区间时间窗，两边各自读取后逐字段比较。

    ``until`` 刻意比当前时间早 ``END_GUARD_SECONDS`` 秒：PowerShell 的
    ``Get-AegisEventBatch`` 只有 ``StartTime``（没有 EndTime），先取事件后由对比脚本
    按 ``TimeCreated <= until`` 过滤；把终点放在几秒前，保证两边运行时窗口都已闭合，
    不受进程启动耗时影响。
    """
    until = datetime.now().replace(microsecond=0) - timedelta(seconds=END_GUARD_SECONDS)
    since = until - timedelta(seconds=args.duration)
    print('时间窗：%s .. %s（%d 秒闭区间，本机本地时间）'
          % (since.strftime(TIMESTAMP_FORMAT), until.strftime(TIMESTAMP_FORMAT), args.duration))

    python_records = _build_python_live_records(
        since,
        until,
        include_image_load=args.include_image_load,
        max_events=args.max_events,
        injection_max_events=args.injection_max_events,
    )
    ps_records, used_collector = dump_ps_live(
        since,
        until,
        include_image_load=args.include_image_load,
        max_events=args.max_events,
        injection_max_events=args.injection_max_events,
    )
    print('PS 采集器：%s' % used_collector)
    return compare_records(
        python_records,
        ps_records,
        identity_key='RecordId',
        label='实时通道逐字段对比（window=%ds）' % args.duration,
    )


def run_fixture(args: argparse.Namespace) -> int:
    """离线回放对比：不依赖本机 Sysmon，覆盖全部事件类型。"""
    xml_path = Path(args.xml).resolve()
    if not xml_path.is_file():
        raise RuntimeError('回放 XML 不存在：%s' % xml_path)
    python_events = read_fixture_events(xml_path)
    python_records = []
    for index, event in enumerate(python_events, start=1):
        item = {'Index': index}
        item.update(event.to_ps_dict())
        python_records.append(item)
    ps_records, used_collector = dump_ps_fixture(xml_path)
    print('PS 采集器：%s' % used_collector)
    return compare_records(
        python_records,
        ps_records,
        identity_key='Index',
        label='离线回放逐字段对比（%s）' % xml_path.name,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI 入口，返回退出码（0=无差异，1=有差异，2=运行失败）。"""
    parser = argparse.ArgumentParser(
        description='Python collector 与 PowerShell Sysmon-Collector 逐条逐字段对比',
    )
    parser.add_argument('--duration', type=int, default=60,
                        help='实时对比的时间窗秒数（默认 60）')
    parser.add_argument('--xml', default='',
                        help='离线回放 XML 路径（给出时进入回放对比模式）')
    parser.add_argument('--include-image-load', action='store_true',
                        help='把 ImageLoad(7) 纳入采集与对比')
    parser.add_argument('--max-events', type=int, default=2000, help='核心批次限额（默认 2000）')
    parser.add_argument('--injection-max-events', type=int, default=500,
                        help='注入批次限额（默认 500）')
    args = parser.parse_args(argv)

    if args.duration <= 0 and not args.xml:
        parser.error('--duration 必须为正整数')

    try:
        if args.xml:
            return 0 if run_fixture(args) == 0 else 1
        return 0 if run_live(args) == 0 else 1
    except (RuntimeError, OSError) as exc:
        print('对比失败：%s' % exc, file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
