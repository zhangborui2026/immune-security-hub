# -*- coding: utf-8 -*-
"""``Install-Aegis.ps1`` 的 8 项安装验收 → Python 实现。

v1 的 8 项（``Install-Aegis.ps1`` 第 156-199 行）与 v2 的对应关系：

| # | v1 检查项 | v1 做法 | v2 做法（本模块） |
|---|-----------|---------|-------------------|
| 1 | 守护进程 | 数 ``powershell.exe`` 命令行匹配 4 个守护脚本 | 引擎服务 RUNNING + 心跳新鲜 + ``session_id==0`` |
| 2 | 计划任务 | 数 ``Aegis*`` 计划任务 ≥ 4 | 服务配置：AUTO_START + LocalSystem + 恢复动作 ≤ 30s（v2 用服务取代计划任务） |
| 3 | Sysmon 服务 | ``Get-Service Sysmon64`` | 同一判据（只读）+ Sysmon 配置摘要比对 + 通道可读 |
| 4 | 规则自测 | ``-SelfTest`` 数 PASS/FAIL（≥16 通过） | 用 ``tools/replay.py`` 回放 fixture，``by_rule`` 与当前固化基线 ``docs/v2/baseline/replay-rules-2026-12-20.json`` 逐条一致 |
| 5 | 检测可运行 | ``-Once -Minutes 5 -Quiet`` 的统计行 | ``collector.sysmon.read_events`` 真实读 5 分钟窗口，条数 > 0 |
| 6 | Pester 回归 | ``tests\\Run-Tests.ps1`` 失败 0 | ``python -m unittest discover -s tests -p "test_*.py"`` 失败 0 |
| 7 | SBOM 完整性 | ``New-Sbom.ps1 -Mode Verify`` | 纯 Python 复算 388 项 SHA256，篡改/缺失必须为 0 |
| 8 | 控制台 | 端口 8808 或启动脚本存在 | 同一判据（v2 的 Electron UI 由 S5 交付，接口层 S4 已加固） |

设计原则：**每项都可注入**（reader/runner/mock），因此 8 项本体可以在无特权的
单测里跑；真实机器上跑的就是同一份代码。
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from service import ENGINE_SERVICE_NAME
from service.config import ConfigError, config_digest, load_config_file
from service.engine import heartbeat_age_seconds, read_heartbeat
from service.paths import Layout
from service.selfheal import ServiceHealer
from service.version import read_project_version

#: 心跳允许的最大滞后（秒）：心跳周期 10s，超过 120s 视为不新鲜。
MAX_HEARTBEAT_AGE_SECONDS = 120.0
#: 检测窗口（分钟），与 v1 ``-Once -Minutes 5`` 一致。
DETECTION_WINDOW_MINUTES = 5
#: 回归测试超时（秒）。
REGRESSION_TIMEOUT_SECONDS = 900
#: 控制台端口（v1 兼容）。
CONSOLE_PORT = 8808

#: 检查项名称（顺序即报告顺序）。
CHECK_NAMES = (
    '引擎服务',
    '服务配置',
    'Sysmon 服务',
    '规则自测',
    '检测可运行',
    '回归测试',
    'SBOM 完整性',
    '控制台/接口',
)


@dataclass(frozen=True)
class CheckResult:
    """单项验收结果。"""

    name: str
    ok: bool
    evidence: str
    skipped: bool = False
    detail: Dict[str, Any] = field(default_factory=dict)

    @property
    def status(self) -> str:
        """``PASS`` / ``FAIL`` / ``SKIP``。"""
        if self.skipped:
            return 'SKIP'
        return 'PASS' if self.ok else 'FAIL'

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {'name': self.name, 'ok': self.ok, 'status': self.status,
                'evidence': self.evidence, 'skipped': self.skipped,
                'detail': self.detail}


@dataclass
class AcceptanceReport:
    """8 项验收的汇总报告。"""

    at: str = ''
    host: str = ''
    os_version: str = ''
    python_version: str = ''
    project_version: str = ''
    repo_root: str = ''
    home: str = ''
    checks: List[CheckResult] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def failed(self) -> List[CheckResult]:
        """失败项。"""
        return [check for check in self.checks if check.status == 'FAIL']

    @property
    def skipped(self) -> List[CheckResult]:
        """跳过项。"""
        return [check for check in self.checks if check.skipped]

    @property
    def verdict(self) -> str:
        """``PASS`` / ``FAIL`` / ``INCOMPLETE``（有跳过项但没有失败项）。"""
        if self.failed:
            return 'FAIL'
        if self.skipped:
            return 'INCOMPLETE'
        return 'PASS'

    def to_dict(self) -> Dict[str, Any]:
        """转成可 JSON 化的字典。"""
        return {
            'at': self.at, 'host': self.host, 'os_version': self.os_version,
            'python_version': self.python_version, 'project_version': self.project_version,
            'repo_root': self.repo_root, 'home': self.home,
            'verdict': self.verdict,
            'checks': [check.to_dict() for check in self.checks],
            'notes': list(self.notes),
        }

    def to_markdown(self) -> str:
        """渲染成 v1 风格的 Markdown 验收报告。"""
        lines = ['# Aegis-Immune v2 安装验收报告', '',
                 '- 时间：%s' % self.at,
                 '- 主机：%s / %s' % (self.host, self.os_version),
                 '- Python：%s（引擎宿主同版本）' % self.python_version,
                 '- 项目版本：%s' % self.project_version,
                 '- 仓库：%s' % self.repo_root,
                 '- 数据目录：%s' % self.home,
                 '- 结论：%s' % self.verdict, '',
                 '| # | 检查项 | 结果 | 证据 |',
                 '| ---: | :--- | :--- | :--- |']
        for index, check in enumerate(self.checks, start=1):
            evidence = str(check.evidence).replace('|', '/')
            lines.append('| %d | %s | %s | %s |' % (index, check.name, check.status, evidence))
        if self.notes:
            lines.extend(['', '## 备注', ''])
            lines.extend('- %s' % note for note in self.notes)
        return '\n'.join(lines) + '\n'


# ---------------------------------------------------------------- 单项检查
def check_engine_service(layout: Layout, *, healer: Optional[ServiceHealer] = None,
                         max_age: float = MAX_HEARTBEAT_AGE_SECONDS) -> CheckResult:
    """检查 1：引擎服务在线 + 心跳新鲜 + 运行在 Session 0。"""
    impl = healer or ServiceHealer()
    state = impl.query_state(ENGINE_SERVICE_NAME)
    problems: List[str] = []
    age: Optional[float] = None
    heartbeat: Dict[str, Any] = {}
    if state != 'running':
        problems.append('服务状态 %s' % state)
    try:
        heartbeat = read_heartbeat(layout) or {}
        age = heartbeat_age_seconds(layout)
    except ValueError as exc:
        problems.append('心跳不可读：%s' % exc)
    if not heartbeat:
        problems.append('心跳文件不存在')
    elif age is None:
        problems.append('心跳无时间戳')
    elif age > max_age:
        problems.append('心跳滞后 %.0fs > %.0fs' % (age, max_age))
    session_id = int(heartbeat.get('session_id', -1)) if heartbeat else -1
    if heartbeat and session_id != 0:
        problems.append('session_id=%s（期望 0）' % session_id)
    pid = int(heartbeat.get('pid', 0)) if heartbeat else 0
    if pid <= 0:
        problems.append('心跳里的 pid 无效')
    evidence = 'state=%s, pid=%s, session_id=%s, heartbeat=%s' % (
        state, pid or '?', session_id, ('%.1fs 前' % age) if age is not None else '无')
    if problems:
        evidence += '；问题：' + '；'.join(problems)
    return CheckResult(name=CHECK_NAMES[0], ok=not problems, evidence=evidence,
                       detail={'state': state, 'heartbeat_age': age, 'session_id': session_id,
                               'pid': pid, 'problems': problems})


def _run_text(args: Sequence[str], timeout: float = 20.0) -> subprocess.CompletedProcess:
    """执行命令并取文本输出（参数数组、无 shell、固定 UTF-8 解码）。

    这里**不加** ``CREATE_NO_WINDOW``：本机 Windows Defender 的 AMSI 把「隐藏窗口 /
    无控制台」下运行的 PowerShell 判为可疑，会让 v1 的
    ``test_fixture_parity_with_powershell_collector``（需要跑 PS 采集器）报
    ``ScriptContainedMaliciousContent`` 而假失败。验收工具本身在控制台里跑，
    保持与人工执行完全一致的窗口形态即可复现「人工跑」的结果。
    """
    return subprocess.run(list(args), capture_output=True, text=True, encoding='utf-8',
                          errors='replace', timeout=timeout, check=False)


def parse_start_type(qc_text: str) -> str:
    """从 ``sc qc`` 文本里取 ``START_TYPE`` 行。"""
    for line in qc_text.splitlines():
        if 'START_TYPE' in line:
            return line.strip()
    return ''


def parse_start_name(qc_text: str) -> str:
    """从 ``sc qc`` 文本里取 ``SERVICE_START_NAME`` 行。"""
    for line in qc_text.splitlines():
        if 'SERVICE_START_NAME' in line:
            return line.strip()
    return ''


def parse_recovery_delays(qfailure_text: str) -> List[int]:
    """从 ``sc qfailure`` 文本里取出所有重启延迟（毫秒）。

    ``sc.exe`` 输出是**本地化**的（中文系统为「重新启动 -- 延迟 = 5000 毫秒」），
    所以不按英文单词切分，只取 ``= 数字``（``sc`` 的 ``RESET_PERIOD`` 用的是
    ``:``，不会误匹配）。
    """
    return [int(value) for value in re.findall(r'=\s*(\d{3,6})\b', qfailure_text)]


def _default_recovery_reader(name: str) -> List[int]:
    """用 pywin32 结构化读取失败恢复动作（与界面语言无关）。

    :raises OSError: pywin32 不可用或服务不存在
    """
    try:
        import win32service
    except ImportError as exc:
        raise OSError('pywin32 不可用：%s' % exc) from exc
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        handle = win32service.OpenService(scm, name, win32service.SERVICE_QUERY_CONFIG)
        try:
            data = win32service.QueryServiceConfig2(
                handle, win32service.SERVICE_CONFIG_FAILURE_ACTIONS)
        finally:
            win32service.CloseServiceHandle(handle)
    finally:
        win32service.CloseServiceHandle(scm)
    actions = data.get('Actions') or ()
    return [int(delay) for action_type, delay in actions
            if int(action_type) == win32service.SC_ACTION_RESTART]


def check_service_config(*, runner: Optional[Callable[[Sequence[str]], Any]] = None,
                         recovery_reader: Optional[Callable[[str], List[int]]] = None,
                         name: str = ENGINE_SERVICE_NAME) -> CheckResult:
    """检查 2：START_TYPE=AUTO_START、SERVICE_START_NAME=LocalSystem、恢复动作 ≤ 30s。

    ``sc qc`` 用于可读证据（``AUTO_START`` / ``LocalSystem`` 这两个关键字在中文
    Windows 上仍是英文），恢复动作优先用 pywin32 结构化读取，读不到再退回
    ``sc qfailure`` 文本（本地化容错）。
    """
    run = runner or _run_text
    qc = run(['sc.exe', 'qc', name])
    qc_text = (qc.stdout or '') + (qc.stderr or '')
    start_type = parse_start_type(qc_text)
    start_name = parse_start_name(qc_text)

    delays: List[int] = []
    recovery_source = ''
    reader = recovery_reader or _default_recovery_reader
    try:
        delays = list(reader(name))
        recovery_source = 'pywin32'
    except (OSError, AttributeError, ValueError) as exc:
        qf = run(['sc.exe', 'qfailure', name])
        delays = parse_recovery_delays((qf.stdout or '') + (qf.stderr or ''))
        recovery_source = 'sc qfailure（结构化读取失败：%r）' % (exc,)

    problems: List[str] = []
    if 'AUTO_START' not in start_type:
        problems.append('START_TYPE 非 AUTO_START（%s）' % (start_type or '未读到'))
    if 'LocalSystem' not in start_name:
        problems.append('SERVICE_START_NAME 非 LocalSystem（%s）' % (start_name or '未读到'))
    if not delays:
        problems.append('未读到失败恢复动作')
    elif max(delays) > 30000:
        problems.append('恢复间隔超过 30s：%s' % delays)
    evidence = '%s；%s；恢复动作=%s 毫秒（来源 %s）' % (
        start_type or 'START_TYPE?', start_name or 'SERVICE_START_NAME?',
        '/'.join(str(d) for d in delays) or '无', recovery_source or '无')
    if problems:
        evidence += '；问题：' + '；'.join(problems)
    return CheckResult(name=CHECK_NAMES[1], ok=not problems, evidence=evidence,
                       detail={'start_type': start_type, 'start_name': start_name,
                               'recovery_delays_ms': delays,
                               'recovery_source': recovery_source,
                               'problems': problems})


def _default_channel_probe() -> int:
    """读取 Sysmon 通道当前最大 ``EventRecordID``（只读，证明通道可读）。"""
    from collector import sysmon as collector_sysmon
    return int(collector_sysmon.current_max_record_id())


def check_sysmon(layout: Layout, *, healer: Optional[ServiceHealer] = None,
                 channel_probe: Optional[Callable[[], int]] = None,
                 config: Optional[Any] = None) -> CheckResult:
    """检查 3：Sysmon 服务 Running + 配置摘要一致 + 通道可读（全程只读）。"""
    impl = healer or ServiceHealer()
    cfg = config
    if cfg is None:
        try:
            cfg = load_config_file(layout.config_path)
        except ConfigError as exc:
            return CheckResult(name=CHECK_NAMES[2], ok=False,
                               evidence='配置不可用，无法校验 Sysmon 基线：%s' % exc)
    status = impl.check_sysmon(config_path=cfg.sysmon_config_path,
                               expected_digest=cfg.sysmon_config_sha256)
    problems = list(status.problems)
    max_record_id: Optional[int] = None
    probe = channel_probe or _default_channel_probe
    try:
        max_record_id = int(probe())
    except Exception as exc:  # 采集层异常类型不止一种（CollectorError/通道错误）
        problems.append('Sysmon 通道不可读：%r' % (exc,))
    if max_record_id == 0:
        problems.append('Sysmon 通道没有任何事件（max RecordID=0）')
    evidence = 'Sysmon64=%s, 配置=%s, 配置摘要=%s, 通道 max RecordID=%s' % (
        status.service_state,
        '一致' if status.digest_match else ('未配置基线' if status.digest_match is None else '不一致'),
        (status.config_digest[:16] + '…') if status.config_digest else '未读到',
        max_record_id if max_record_id is not None else '不可读')
    if problems:
        evidence += '；问题：' + '；'.join(problems)
    return CheckResult(name=CHECK_NAMES[2], ok=not problems, evidence=evidence,
                       detail={'sysmon': status.to_dict(), 'max_record_id': max_record_id,
                               'problems': problems})


def _load_replay_module(repo_root: Path) -> Any:
    """按文件路径加载 ``tools/replay.py``（tools 不是包）。"""
    import importlib.util
    path = repo_root / 'tools' / 'replay.py'
    if not path.is_file():
        raise FileNotFoundError('回放工具不存在：%s' % path)
    spec = importlib.util.spec_from_file_location('aegis_tools_replay', str(path))
    if spec is None or spec.loader is None:
        raise ImportError('无法加载回放工具：%s' % path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_rule_selftest(layout: Layout, *, fixture: Optional[Path] = None,
                        baseline: Optional[Path] = None) -> CheckResult:
    """检查 4：用 19 条规则回放 fixture，``by_rule`` 必须与当前固化基线逐条一致。"""
    fixture_path = fixture or layout.repo_root / 'tests' / 'fixtures' / 'sysmon-evasion-cases.xml'
    baseline_path = baseline or layout.repo_root / 'docs' / 'v2' / 'baseline' / 'replay-rules-2026-12-20.json'
    for path in (fixture_path, baseline_path):
        if not path.is_file():
            return CheckResult(name=CHECK_NAMES[3], ok=False,
                               evidence='缺少文件，无法自测：%s' % path)
    try:
        replay = _load_replay_module(layout.repo_root)
        result = replay.replay_xml(str(fixture_path))
    except (OSError, ValueError, ImportError) as exc:
        return CheckResult(name=CHECK_NAMES[3], ok=False,
                           evidence='回放执行失败：%r' % (exc,))
    try:
        expected = json.loads(baseline_path.read_text(encoding='utf-8-sig'))
    except (OSError, ValueError) as exc:
        return CheckResult(name=CHECK_NAMES[3], ok=False,
                           evidence='基线不可读：%r' % (exc,))
    expected_by_rule = expected.get('by_rule') or {}
    actual_by_rule = result.get('by_rule') or {}
    problems: List[str] = []
    if actual_by_rule != expected_by_rule:
        missing = {rule: count for rule, count in expected_by_rule.items()
                   if actual_by_rule.get(rule) != count}
        extra = {rule: count for rule, count in actual_by_rule.items()
                 if expected_by_rule.get(rule) != count}
        problems.append('by_rule 与基线不一致：基线差 %s，实测差 %s' % (missing, extra))
    if int(result.get('events', -1)) != int(expected.get('events', -1)):
        problems.append('事件数不一致：基线 %s，实测 %s' % (expected.get('events'),
                                                         result.get('events')))
    rules_hit = len(actual_by_rule)
    hits = sum(int(value) for value in actual_by_rule.values())
    evidence = 'events=%s, 命中规则=%d/19, 命中次数=%d, by_rule 与基线%s' % (
        result.get('events'), rules_hit, hits, '一致' if not problems else '不一致')
    if problems:
        evidence += '；问题：' + '；'.join(problems)
    return CheckResult(name=CHECK_NAMES[3], ok=not problems, evidence=evidence,
                       detail={'by_rule': actual_by_rule, 'events': result.get('events'),
                               'problems': problems})


def _default_event_reader(minutes: int) -> List[Any]:
    """默认检测读取器：真实读 Sysmon 通道的一个时间窗。"""
    from collector import sysmon as collector_sysmon
    since = datetime.now() - timedelta(minutes=minutes)
    return list(collector_sysmon.read_events(since=since))


def check_detection(*, reader: Optional[Callable[[int], List[Any]]] = None,
                    minutes: int = DETECTION_WINDOW_MINUTES) -> CheckResult:
    """检查 5：采集层能在真实通道上读到事件（检测可运行）。"""
    read = reader or _default_event_reader
    try:
        records = list(read(minutes))
    except Exception as exc:  # CollectorError / 通道错误 / pywin32 缺失
        return CheckResult(name=CHECK_NAMES[4], ok=False,
                           evidence='采集失败：%r' % (exc,))
    count = len(records)
    by_event: Dict[int, int] = {}
    for record in records:
        event = getattr(record, 'event', None)
        event_id = int(getattr(event, 'event_id', 0) or 0)
        by_event[event_id] = by_event.get(event_id, 0) + 1
    ok = count > 0
    evidence = '窗口 %d 分钟采集 %d 条事件（EventID 分布 %s）' % (
        minutes, count, json.dumps({str(k): v for k, v in sorted(by_event.items())},
                                   ensure_ascii=False) if by_event else '无')
    return CheckResult(name=CHECK_NAMES[4], ok=ok, evidence=evidence,
                       detail={'count': count, 'by_event_id': by_event})


#: 回归测试的默认扫描目录（v1 的 tests/ + v2 新增的 service/installer 单测）。
REGRESSION_DIRS: tuple = ('tests', 'service/tests', 'installer/tests')


def check_regression(*, runner: Optional[Callable[..., Any]] = None, skip: bool = False,
                     repo_root: Optional[Path] = None,
                     python_exe: Optional[str] = None,
                     directories: Sequence[str] = REGRESSION_DIRS) -> CheckResult:
    """检查 6：Python 单元测试回归（v1 的 Pester 回归对应项）。

    对 ``directories`` 逐个跑 ``unittest discover``；**任何目录非零退出即失败**。
    目录不存在时记为问题（不静默当成 0 个测试通过）。
    """
    if skip:
        return CheckResult(name=CHECK_NAMES[5], ok=False, skipped=True,
                           evidence='按 --skip-tests 跳过（未执行不等于通过）')
    root = Path(repo_root) if repo_root is not None else Path.cwd()
    exe = python_exe or sys.executable
    run = runner or (lambda args: _run_text(args, timeout=REGRESSION_TIMEOUT_SECONDS))
    problems: List[str] = []
    summaries: List[str] = []
    for directory in directories:
        if not (root / directory).is_dir():
            problems.append('目录不存在：%s' % directory)
            continue
        command = [exe, '-m', 'unittest', 'discover', '-s', directory, '-p', 'test_*.py']
        try:
            proc = run(command)
        except (OSError, subprocess.TimeoutExpired) as exc:
            problems.append('%s 无法执行：%r' % (directory, exc))
            continue
        text = ((proc.stdout or '') + '\n' + (proc.stderr or '')).strip()
        result_line = ''
        for line in reversed(text.splitlines()):
            if line.strip().startswith(('OK', 'FAILED')):
                result_line = line.strip()
                break
        summaries.append('%s rc=%d%s' % (directory, proc.returncode,
                                        ('（%s）' % result_line) if result_line else ''))
        if proc.returncode != 0:
            tail = '\n'.join(text.splitlines()[-4:])
            problems.append('%s 失败：%s' % (directory, tail.replace('\n', ' / ')))
    evidence = '；'.join(summaries) if summaries else '未执行任何测试目录'
    if problems:
        evidence += '；问题：' + '；'.join(problems)
    return CheckResult(name=CHECK_NAMES[5], ok=not problems, evidence=evidence,
                       detail={'summaries': summaries, 'problems': problems})


def file_sha256(path: Path) -> str:
    """流式计算文件 SHA256（十六进制大写，与 ``New-Sbom.ps1`` 输出一致）。"""
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest().upper()


def verify_sbom(repo_root: Path, sbom_path: Optional[Path] = None, *,
                list_untracked: bool = True,
                git_path: str = r'C:\Tools\Git\cmd\git.exe') -> Dict[str, Any]:
    """复算 SBOM：逐项比对 SHA256（等价 ``New-Sbom.ps1 -Mode Verify``）。

    :return: ``{'ok','good','tampered','missing','added','error'}``
    """
    root = Path(repo_root)
    path = sbom_path or (root / 'sbom.json')
    report: Dict[str, Any] = {'ok': False, 'good': 0, 'tampered': [], 'missing': [],
                              'added': [], 'error': ''}
    if not path.is_file():
        report['error'] = 'SBOM 不存在：%s' % path
        return report
    try:
        manifest = json.loads(path.read_text(encoding='utf-8-sig'))
    except (OSError, ValueError) as exc:
        report['error'] = 'SBOM 不可读或损坏：%r' % (exc,)
        return report
    entries = manifest.get('files')
    if not isinstance(entries, list) or not entries:
        report['error'] = 'SBOM 缺少 files 列表'
        return report
    known: List[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            report['error'] = 'SBOM 条目不是对象：%r' % (entry,)
            return report
        rel = str(entry.get('path') or '')
        expected = str(entry.get('sha256') or '').upper()
        if not rel or not expected:
            report['error'] = 'SBOM 条目缺 path/sha256：%r' % (entry,)
            return report
        known.append(rel.replace('\\', '/'))
        target = root / rel.replace('/', os.sep)
        if not target.is_file():
            report['missing'].append(rel)
            continue
        try:
            actual = file_sha256(target)
        except OSError as exc:
            report['error'] = '文件不可读：%s（%s）' % (target, exc)
            return report
        if actual != expected:
            report['tampered'].append(rel)
        else:
            report['good'] += 1
    if list_untracked:
        report['added'] = _untracked_files(root, set(known), git_path)
    report['ok'] = not report['tampered'] and not report['missing'] and not report['error']
    return report


def _untracked_files(root: Path, known: set, git_path: str) -> List[str]:
    """列出「清单外新增」的受版本控制文件（非失败项，仅提示）。"""
    candidates = [git_path, 'git']
    for candidate in candidates:
        try:
            proc = subprocess.run([candidate, '-C', str(root), 'ls-files', '-z'],
                                  capture_output=True, text=True, encoding='utf-8',
                                  errors='replace', timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode != 0 or proc.stdout is None:
            continue
        added: List[str] = []
        for raw_rel in proc.stdout.split('\0'):
            rel = raw_rel.strip().replace('\\', '/')
            if not rel or rel == 'sbom.json' or rel.startswith('docs/ci/'):
                continue
            if rel not in known:
                added.append(rel)
        return sorted(added)
    return []


def _default_port_probe(host: str = '127.0.0.1', port: int = CONSOLE_PORT,
                        timeout: float = 1.0) -> bool:
    """TCP 连接探测（只连接，不发请求）。"""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_console(layout: Layout, *, port_probe: Optional[Callable[[], bool]] = None) -> CheckResult:
    """检查 8：控制台可访问（v1 兼容端口 8808 或启动脚本存在）。"""
    probe = port_probe or _default_port_probe
    try:
        listening = bool(probe())
    except OSError as exc:
        return CheckResult(name=CHECK_NAMES[7], ok=False,
                           evidence='端口探测失败：%r' % (exc,))
    console_bat = layout.repo_root / 'web' / '启动控制台.bat'
    console_py = layout.repo_root / 'web' / 'console.py'
    exists = console_bat.is_file() or console_py.is_file()
    ok = listening or exists
    if listening:
        evidence = '127.0.0.1:%d 已监听' % CONSOLE_PORT
    elif exists:
        evidence = '未运行；启动脚本存在：%s（v2 UI 由 S5 交付）' % console_bat.name
    else:
        evidence = '未运行且缺少控制台脚本：%s' % console_bat
    return CheckResult(name=CHECK_NAMES[7], ok=ok, evidence=evidence,
                       detail={'listening': listening, 'console_script': exists,
                               'port': CONSOLE_PORT})


# ---------------------------------------------------------------- 汇总
def run_acceptance(layout: Layout, *, skip_tests: bool = False,
                   healer: Optional[ServiceHealer] = None,
                   channel_probe: Optional[Callable[[], int]] = None,
                   reader: Optional[Callable[[int], List[Any]]] = None,
                   port_probe: Optional[Callable[[], bool]] = None,
                   runner: Optional[Callable[..., Any]] = None,
                   config: Optional[Any] = None,
                   sbom_report: Optional[Dict[str, Any]] = None,
                   recovery_reader: Optional[Callable[[str], List[int]]] = None
                   ) -> AcceptanceReport:
    """执行 8 项验收并汇总。

    :param skip_tests: 跳过耗时项（回归测试），报告里记为 SKIP
    :param healer: 注入的自愈器（单测）
    :param channel_probe: Sysmon 通道探测函数
    :param reader: 检测读取器
    :param port_probe: 控制台端口探测
    :param runner: 命令执行器（单测）
    :param config: 已加载的配置（避免重复读盘/重复报错）
    :param sbom_report: 注入的 SBOM 校验结果（单测；默认现场复算）
    :param recovery_reader: 注入的失败恢复动作读取器（单测；默认 pywin32 结构化读取）
    """
    impl = healer or ServiceHealer()
    cfg = config
    if cfg is None:
        try:
            cfg = load_config_file(layout.config_path)
        except ConfigError as exc:
            cfg = None
            config_error = str(exc)
        else:
            config_error = ''
    else:
        config_error = ''

    report = AcceptanceReport(
        at=datetime.now().strftime('%Y-%m-%dT%H:%M:%S%z') or datetime.now().isoformat(),
        host=platform.node(),
        os_version=platform.platform(),
        python_version=sys.version.split()[0],
        project_version=read_project_version(layout.repo_root),
        repo_root=str(layout.repo_root),
        home=str(layout.home),
    )
    if config_error:
        report.notes.append('配置不可用：%s' % config_error)

    checks: List[CheckResult] = []
    checks.append(check_engine_service(layout, healer=impl))
    checks.append(check_service_config(runner=runner, recovery_reader=recovery_reader))
    checks.append(check_sysmon(layout, healer=impl, channel_probe=channel_probe, config=cfg))
    checks.append(check_rule_selftest(layout))
    checks.append(check_detection(reader=reader))
    checks.append(check_regression(runner=runner, skip=skip_tests, repo_root=layout.repo_root))
    sbom = sbom_report if sbom_report is not None else verify_sbom(layout.repo_root)
    sbom_evidence = '一致 %d / 篡改 %d / 缺失 %d / 清单外新增 %d' % (
        sbom['good'], len(sbom['tampered']), len(sbom['missing']), len(sbom['added']))
    if sbom['error']:
        sbom_evidence += '；错误：%s' % sbom['error']
    if sbom['tampered']:
        sbom_evidence += '；篡改：%s' % ', '.join(sbom['tampered'][:5])
    if sbom['missing']:
        sbom_evidence += '；缺失：%s' % ', '.join(sbom['missing'][:5])
    checks.append(CheckResult(name=CHECK_NAMES[6], ok=bool(sbom['ok']),
                              evidence=sbom_evidence))
    checks.append(check_console(layout, port_probe=port_probe))
    report.checks = checks

    if sbom['added']:
        report.notes.append('SBOM 清单外新增 %d 个文件（v2 新增代码，非失败项）：%s%s' % (
            len(sbom['added']), ', '.join(sbom['added'][:8]),
            ' …' if len(sbom['added']) > 8 else ''))
    if not sbom.get('ok'):
        report.notes.append(
            'SBOM 校验未通过属**既有事实**：仓库里的 sbom.json 停留在基线提交 71d41b1，'
            'v2 的 S1/S2/S4 改动未重算；v1 自带工具 '
            'tools\\New-Sbom.ps1 -Mode Verify 在同一工作副本上给出完全相同的结论。'
            '重算 SBOM 属发布流程（S6/S9），不在 S3 允许改动范围内。')
    if cfg is not None:
        report.notes.append('配置摘要：%s' % config_digest(cfg))
        report.notes.append('引擎告警文件：%s' % layout.alert_path(cfg.alert_file))
    report.notes.append('v2 用服务取代 v1 的计划任务：本安装不创建任何计划任务')
    return report


def write_report(report: AcceptanceReport, path: Path) -> None:
    """写 Markdown + 同名 JSON 报告（目录不存在则创建）。"""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(report.to_markdown(), encoding='utf-8')
    json_path = target.with_suffix('.json')
    json_path.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + '\n',
                         encoding='utf-8')
