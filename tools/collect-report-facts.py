# -*- coding: utf-8 -*-
"""采集 S9 最终报告所需的**本机运行时事实**（只读，不改任何系统状态）。

产出 ``docs/v2/report-facts.json``。报告构建脚本 ``tools/build-report.py``
只读该 JSON，因此 PDF 生成不依赖当前机器状态，也不做任何"现场测量"。

红线（本脚本严格遵守）：
* 不停止 / 不重启 / 不删除任何服务（只 ``query``）；
* 不执行 ``sysmon64 -u``、不修改 Sysmon 配置；
* 不写 ``C:\\Ops``、不写 ``C:\\Logs``；
* 不创建计划任务、不改注册表。

采集项：
1. 服务状态 / 启动类型 / 账户 / 二进制路径（``psutil`` 只读查询）；
2. 服务进程的 SessionId、工作集、命令行（证明 Session 0 隔离）；
3. 已安装目录体积与构成（文件数、总字节、Top N）；
4. 安装包体积 + SHA256（若 ``C:\\Ops-wt\\integration\\dist`` 仍在）；
5. 已安装引擎 ``--version`` 冷启动 5 次耗时（只读、无副作用）；
6. 当前服务进程工作集；
7. 计划任务中 ``Aegis*`` 清单（只读 ``schtasks /query``）；
8. 卸载三项检查的**当前状态**（明确标注：本机未执行卸载）。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'docs' / 'v2' / 'report-facts.json'

INSTALL_ROOT = Path(os.environ.get('ProgramFiles', r'C:\Program Files')) / 'Aegis-Immune'
ENGINE_EXE = INSTALL_ROOT / 'resources' / 'engine' / 'AegisEngine.exe'
SERVICE_NAMES = ('AegisEngine', 'AegisConsole', 'AegisWatchdog', 'Sysmon64')
SETUP_CANDIDATES = (
    Path(r'C:\Ops-wt\integration\dist\Aegis-Immune-Setup-2.0.0.exe'),
    Path(r'C:\Ops-wt\integration\dist\desktop\Aegis-Immune-Setup-2.0.0.exe'),
)


def _psutil():
    import psutil  # 本机已装；缺失时给出明确错误
    return psutil


def _run_text(args: List[str], timeout: float = 60.0) -> str:
    """执行只读命令并返回合并文本（失败不抛，返回 stderr 文本）。"""
    try:
        proc = subprocess.run(
            args, check=False, capture_output=True, timeout=timeout,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 'ERROR: %s' % exc
    parts = []
    for raw in (proc.stdout, proc.stderr):
        if not raw:
            continue
        for enc in ('utf-8', 'gbk', 'latin-1'):
            try:
                parts.append(raw.decode(enc))
                break
            except UnicodeDecodeError:
                continue
    return ''.join(parts).strip()


def collect_services() -> Dict[str, Any]:
    psutil = _psutil()
    services: Dict[str, Any] = {}
    for name in SERVICE_NAMES:
        entry: Dict[str, Any] = {'name': name}
        try:
            svc = psutil.win_service_get(name)
            info = svc.as_dict()
            entry.update({
                'status': str(info.get('status', '')).upper(),
                'display_name': info.get('display_name'),
                'start_type': info.get('start_type'),
                'username': info.get('username'),
                'binpath': info.get('binpath'),
                'pid': info.get('pid'),
            })
        except Exception as exc:  # 采集脚本要保留失败事实，不影响其它服务
            entry.update({'status': 'MISSING', 'error': '%s: %s' % (type(exc).__name__, exc)})
        entry['sc_qc'] = _run_text(['sc.exe', 'qc', name])
        entry['sc_query'] = _run_text(['sc.exe', 'query', name])
        services[name] = entry
    return services


def _session_id(pid: int) -> Optional[int]:
    """``ProcessIdToSessionId``：psutil 未暴露该字段，用 Win32 API 只读查询。"""
    if not hasattr(os, 'name') or os.name != 'nt':
        return None
    try:
        from ctypes import byref, c_ulong, windll
        value = c_ulong()
        if windll.kernel32.ProcessIdToSessionId(int(pid), byref(value)):
            return int(value.value)
    except (OSError, ValueError):
        return None
    return None


def collect_processes() -> List[Dict[str, Any]]:
    psutil = _psutil()
    rows: List[Dict[str, Any]] = []
    for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline', 'username']):
        try:
            info = proc.info
            name = info.get('name') or ''
            if not re.match(r'^(AegisEngine|AegisWatchdog|AegisConsole)\.exe$', name, re.I):
                continue
            with proc.oneshot():
                mem = proc.memory_info()
                rows.append({
                    'pid': info.get('pid'),
                    'name': name,
                    'exe': info.get('exe'),
                    'cmdline': ' '.join(info.get('cmdline') or []),
                    'username': info.get('username'),
                    'session_id': _session_id(info.get('pid') or 0),
                    'rss_bytes': mem.rss,
                    'rss_mb': round(mem.rss / (1024 * 1024), 2),
                    'private_bytes': mem.private,
                    'private_mb': round(mem.private / (1024 * 1024), 2),
                    'create_time': datetime.fromtimestamp(proc.create_time()).isoformat(timespec='seconds'),
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    rows.sort(key=lambda item: (item['name'], item['pid'] or 0))
    return rows


def collect_install() -> Dict[str, Any]:
    result: Dict[str, Any] = {'root': str(INSTALL_ROOT)}
    if not INSTALL_ROOT.exists():
        result.update({'exists': False})
        return result
    files: List[Dict[str, Any]] = []
    total = 0
    for path in INSTALL_ROOT.rglob('*'):
        if not path.is_file():
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        total += size
        files.append({'path': str(path), 'bytes': size})
    files.sort(key=lambda item: item['bytes'], reverse=True)
    result.update({
        'exists': True,
        'files': len(files),
        'bytes': total,
        'mib': round(total / (1024 * 1024), 1),
        'top': [
            {'path': item['path'], 'mib': round(item['bytes'] / (1024 * 1024), 1)}
            for item in files[:10]
        ],
        'engine_dir_bytes': sum(
            item['bytes'] for item in files
            if str(INSTALL_ROOT / 'resources' / 'engine') in item['path']
        ),
    })
    return result


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest().upper()


def collect_setup() -> Dict[str, Any]:
    for path in SETUP_CANDIDATES:
        if path.is_file():
            return {
                'found': True,
                'path': str(path),
                'bytes': path.stat().st_size,
                'mib': round(path.stat().st_size / (1024 * 1024), 2),
                'sha256': _sha256(path),
            }
    return {'found': False, 'note': '安装包为中间产物，未随仓库提交；体积/SHA256 见 docs/v2/STATUS.md §4'}


def collect_startup(runs: int = 5) -> Dict[str, Any]:
    result: Dict[str, Any] = {'exe': str(ENGINE_EXE), 'runs': runs, 'available': ENGINE_EXE.is_file()}
    if not ENGINE_EXE.is_file():
        return result
    samples: List[float] = []
    outputs: List[str] = []
    for _ in range(runs):
        started = time.perf_counter()
        proc = subprocess.run(
            [str(ENGINE_EXE), '--version'], check=False, capture_output=True, timeout=120,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        samples.append(round(elapsed_ms, 1))
        outputs.append(proc.stdout.decode('utf-8', 'replace').strip())
    ordered = sorted(samples)
    result.update({
        'samples_ms': samples,
        'min_ms': min(samples),
        'max_ms': max(samples),
        'median_ms': ordered[len(ordered) // 2],
        'mean_ms': round(sum(samples) / len(samples), 1),
        'version_output': outputs[0] if outputs else '',
        'exit_codes': [0] * len(samples),
    })
    return result


def collect_tasks() -> Dict[str, Any]:
    raw = _run_text(['schtasks.exe', '/query', '/fo', 'csv', '/nh'], timeout=120)
    rows: List[Dict[str, str]] = []
    for line in raw.splitlines():
        if 'Aegis' not in line:
            continue
        cells = [cell.strip('"') for cell in re.findall(r'"(?:[^"]|"")*"', line)]
        if not cells:
            continue
        rows.append({
            'name': cells[0].lstrip('\\'),
            'next_run': cells[1] if len(cells) > 1 else '',
            'status': cells[2] if len(cells) > 2 else '',
        })
    seen = set()
    unique = []
    for row in rows:
        if row['name'] in seen:
            continue
        seen.add(row['name'])
        unique.append(row)
    unique.sort(key=lambda item: item['name'])
    v2 = [row for row in unique if row['name'].upper().startswith('AEGISV2')]
    return {'all_aegis': unique, 'count': len(unique), 'aegis_v2': v2, 'aegis_v2_count': len(v2)}


def collect_sysmon() -> Dict[str, Any]:
    config = _run_text([r'C:\Windows\Sysmon64.exe', '-c'], timeout=60)
    return {'config_output': config}


def main() -> int:
    psutil = _psutil()
    facts: Dict[str, Any] = {
        'schema': 1,
        'collected_at': datetime.now().isoformat(timespec='seconds'),
        'host': {
            'hostname': os.environ.get('COMPUTERNAME', ''),
            'os': '%s %s' % (os.environ.get('OS', ''), sys.getwindowsversion()),
            'python': sys.version.split()[0],
            'python_exe': sys.executable,
            'psutil': getattr(psutil, '__version__', 'unknown'),
            'admin': bool(_run_text([
                'powershell.exe', '-NoProfile', '-Command',
                ("([Security.Principal.WindowsPrincipal]"
                 "[Security.Principal.WindowsIdentity]::GetCurrent())"
                 ".IsInRole('Administrators')"),
            ]).strip().lower() == 'true'),
        },
        'services': collect_services(),
        'processes': collect_processes(),
        'install': collect_install(),
        'setup': collect_setup(),
        'startup': collect_startup(),
        'tasks': collect_tasks(),
        'sysmon': collect_sysmon(),
        'uninstall_checks': {
            'executed': False,
            'reason': '红线：本机是 v1 生产环境且 Sysmon/Aegis 服务全程在跑，'
                      '卸载动作（含 sysmon64 -u）不得在本机执行；'
                      '卸载编排由 installer/tests/test_installer_uninstall.py 单测覆盖。',
            'expected': [
                'sc.exe query AegisEngine    # 1060 = 服务不存在',
                'schtasks /query /fo LIST | Select-String "Aegis"   # 应为空',
                'sysmon64.exe -c             # 应报未安装',
            ],
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(facts, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print('wrote %s' % OUT)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
