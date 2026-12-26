#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Aegis-Immune Web Control Center v2
- 纯 Python 标准库（换机器无需 pip），仅监听 127.0.0.1（可用 --host + --token 开放到局域网）
- 可移植：代码可放 G 盘，--ops-root 自动探测 C:\\Ops；不在时显示"未连接"而非报错
- 实用功能：实时 CPU/内存/磁盘、进程搜索与查杀、事件流、日志过滤、状态报告导出
"""
from __future__ import annotations

import argparse
import csv
import hmac
import json
import os
import re
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

# ---------------- paths / config ----------------
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)  # 让 web/console.py 能 import core.*（CIV 只读诊断用；控制台仍可独立运行）
DEFAULT_OPS = r'C:\Ops'
LOG_DIR = r'C:\Logs'
PS = 'powershell.exe'
TOKEN = None
READ_TOKEN = None

TASKS = ['Guardian', 'PopupBlocker', 'Monitor', 'Cleaner',
         'RotateCanaries', 'MonthlyDeepClean', 'HoneypotSync', 'HoneypotAudit']
DAEMON_TASK = {'Guardian': 'Guardian', 'PopupBlocker': 'PopupBlocker', 'Monitor': 'Monitor'}
HARD_PROTECT = {'system', 'idle', 'csrss', 'wininit', 'winlogon', 'lsass', 'services',
                'smss', 'svchost', 'registry', 'memory compression'}
LOG_ALLOW = {
    'Guardian.log': os.path.join(LOG_DIR, 'Guardian.log'),
    'Watchdog.log': os.path.join(LOG_DIR, 'Watchdog.log'),
    'DeepCleaner.log': os.path.join(LOG_DIR, 'DeepCleaner.log'),
    'ImmuneToleranceFIM.log': os.path.join(LOG_DIR, 'ImmuneToleranceFIM.log'),
    'Aegis-Guerrilla.log': os.path.join(LOG_DIR, 'Aegis-Guerrilla.log'),
    'console.log': os.path.join(HERE, 'console.log'),
}

OPS = DEFAULT_OPS
DATA_DIR = os.path.join(HERE, 'data')
_lock = threading.Lock()
_console_log = os.path.join(HERE, 'console.log')


def log(msg):
    try:
        with open(_console_log, 'a', encoding='utf-8') as f:
            f.write('[%s] %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), msg))
    except Exception:
        pass


def init_paths(ops_root, data_dir=None):
    global OPS, DATA_DIR  # noqa: PLW0603 - 模块级单例，由 init_paths 在启动时注入
    OPS = ops_root or DEFAULT_OPS
    DATA_DIR = data_dir or (os.path.join(OPS, 'web', 'data') if os.path.isdir(OPS) else os.path.join(HERE, 'data'))
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        os.makedirs(os.path.join(DATA_DIR, 'reports'), exist_ok=True)
    except Exception:
        pass


def computer(*parts):
    return os.path.join(OPS, 'computer', *parts)


def _decode(raw, prefer):
    """PS 5.1：-Command 已强制 UTF-8；-File 走控制台代码页（中文系统为 GBK）。"""
    for enc in (prefer, 'utf-8', 'gbk'):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode('utf-8', 'replace')


def run_ps(args, timeout=240):
    # -Command 调用需先强制 UTF-8 输出，否则中文进程名/日志会乱码
    if args and args[0] == '-Command' and len(args) > 1:
        args = ['-Command', "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;" + str(args[1]), *list(args[2:])]
    prefer = 'gbk' if (args and args[0] == '-File') else 'utf-8'
    cmd = [PS, '-NoProfile', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', *args]
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return p.returncode, _decode((p.stdout or b'') + (p.stderr or b''), prefer).strip()
    except subprocess.TimeoutExpired:
        return 124, 'TIMEOUT after %ss' % timeout
    except Exception as e:
        return 1, 'ERROR: %s' % e


# ---------------- 攻击日报/月报 PDF（手动导出） ----------------
REPORT_PYTHON = r'C:\Tools\Miniconda3\python.exe'
REPORT_OUT = r'C:\Logs\reports\export'


def export_attack_pdf(kind: str, value: str):
    """调用现有报告生成器导出 PDF；返回 (filename, bytes, error)。"""
    import re
    if kind == 'daily':
        if not re.match(r'^\d{4}-\d{2}-\d{2}$', value):
            return None, b'', 'date 必须是 YYYY-MM-DD'
        script = os.path.join(OPS, 'tools', 'DailyReport.py')
        args = [REPORT_PYTHON, script, '--date', value, '--pdf', '--out-dir', REPORT_OUT]
        target = os.path.join(REPORT_OUT, 'daily-%s.pdf' % value.replace('-', ''))
    else:
        if not re.match(r'^\d{4}-\d{2}$', value):
            return None, b'', 'month 必须是 YYYY-MM'
        script = os.path.join(OPS, 'tools', 'Report-Export-Monthly.py')
        args = [REPORT_PYTHON, script, '--month', value, '--out-dir', REPORT_OUT]
        target = os.path.join(REPORT_OUT, '服务器攻击月报-%s.pdf' % value)
    if not os.path.isfile(script):
        return None, b'', '报告脚本不存在：%s' % script
    if not os.path.isfile(REPORT_PYTHON):
        return None, b'', '未找到报告生成 Python：%s' % REPORT_PYTHON
    os.makedirs(REPORT_OUT, exist_ok=True)
    try:
        proc = subprocess.run(args, capture_output=True, text=True, encoding='utf-8',
                              errors='replace', timeout=300, check=False,
                              creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception as e:
        return None, b'', '报告生成失败：%s' % e
    if not os.path.isfile(target):
        return None, b'', 'PDF 未生成（exit=%s）：%s' % (proc.returncode, (proc.stdout or proc.stderr or '')[-1000:])
    try:
        with open(target, 'rb') as fh:
            return os.path.basename(target), fh.read(), ''
    except OSError as e:
        return None, b'', 'PDF 读取失败：%s' % e


# ---------------- data ----------------
#: /api/status 的短 TTL 缓存：Get-Status.ps1 单次约 4 秒（已从 26 秒优化），
#: 前端轮询/多标签页不应每次都重启 PowerShell（2026-11-07 性能优化）。
STATUS_CACHE: Dict[str, Any] = {'ts': 0.0, 'data': None}
STATUS_TTL = 8.0


def get_status(force: bool = False):
    now = time.time()
    if (not force) and STATUS_CACHE['data'] is not None and (now - STATUS_CACHE['ts']) < STATUS_TTL:
        return STATUS_CACHE['data']
    out_file = os.path.join(DATA_DIR, '_status.json')
    script = os.path.join(HERE, 'Get-Status.ps1')
    if not os.path.isfile(script):
        return {'error': 'Get-Status.ps1 缺失', 'opsRoot': OPS, 'opsFound': os.path.isdir(OPS)}
    code, out = run_ps(['-File', script, '-OpsRoot', OPS, '-OutFile', out_file], timeout=90)
    if code != 0 or not os.path.isfile(out_file):
        return {'error': 'status failed', 'detail': out[-2000:], 'opsRoot': OPS, 'opsFound': os.path.isdir(OPS)}
    try:
        with open(out_file, encoding='utf-8') as f:
            data = json.load(f)
        STATUS_CACHE['ts'] = time.time()
        STATUS_CACHE['data'] = data
        return data
    except Exception as e:
        return {'error': 'status parse failed', 'detail': str(e)}


def get_metrics():
    """轻量采样：CPU / 内存 / C 盘 / 进程数（约 0.3-0.6s）"""
    ps = (
        "$c=(Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter \"Name='_Total'\").PercentProcessorTime;"
        "$o=Get-CimInstance Win32_OperatingSystem;"
        "$d=Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='C:'\";"
        "$t=[int]($o.TotalVisibleMemorySize/1024);$f=[int]($o.FreePhysicalMemory/1024);"
        "[pscustomobject]@{cpu=[int]$c;memTotal=$t;memUsed=($t-$f);memPct=[int](($t-$f)*100/$t);"
        "diskTotal=[math]::Round($d.Size/1GB,1);diskFree=[math]::Round($d.FreeSpace/1GB,1);"
        "diskPct=[int](($d.Size-$d.FreeSpace)*100/$d.Size);procs=@(Get-Process).Count} | ConvertTo-Json -Compress"
    )
    code, out = run_ps(['-Command', ps], timeout=30)
    if code != 0:
        return {'error': out[-500:]}
    try:
        return json.loads(out.strip().splitlines()[-1])
    except Exception:
        return {'error': 'parse failed', 'raw': out[-300:]}


def read_log(name, lines=200, keyword=''):
    path = LOG_ALLOW.get(name)
    if not path or not os.path.isfile(path):
        return '（日志不存在：%s）' % name
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            data = f.readlines()
        if keyword:
            data = [x for x in data if keyword.lower() in x.lower()]
        return ''.join(data[-lines:]) or '（无匹配行）'
    except Exception as e:
        return '读取失败: %s' % e


ALERT_LOG = os.path.join(LOG_DIR, 'Sysmon-Alerts.jsonl')


def read_alerts(limit=50):
    """读取 Sysmon 规则引擎输出的 JSONL 告警（倒序）。"""
    if not os.path.isfile(ALERT_LOG):
        return {'items': [], 'hint': '告警日志不存在：尚未运行检测，或本机未安装 Sysmon'}
    items = []
    try:
        with open(ALERT_LOG, encoding='utf-8', errors='replace') as f:
            lines = f.readlines()[-limit * 2:]
        for raw_ln in lines:
            ln = raw_ln.strip()
            if not ln:
                continue
            try:
                items.append(json.loads(ln))
            except Exception:
                continue
    except Exception as e:
        return {'items': [], 'hint': '读取失败: %s' % e}
    items = items[-limit:]
    items.reverse()
    return {'items': items, 'hint': ''}


def response_center():
    """返回 v2 处置队列的只读/确认入口（与 AegisEngine 共用同一运行目录）。"""
    from service.paths import resolve_layout
    from service.response_center import ResponseCenter
    return ResponseCenter(resolve_layout())


def read_pending_responses():
    """读取 v2 引擎生成、等待用户确认的处置项。"""
    try:
        center = response_center()
        items = center.pending()
        return {'items': items, 'count': len(items), 'error': ''}
    except Exception as e:
        return {'items': [], 'count': 0, 'error': str(e)}


def read_tolerance():
    p = computer('immune-tolerance.json')
    if not os.path.isfile(p):
        return {'error': '免疫耐受清单不存在（未连接或未部署）', 'path': p}
    with open(p, encoding='utf-8-sig') as f:
        return json.load(f)


# ---------------- CIV 免疫诊断（只读）+ 手动「抚」 ----------------
#: 只读 GET 的短 TTL 缓存：免疫姿态探测要跑 8 个只读探针，前端刷新不应每次都触发。
CIV_CACHE = {'ts': 0.0, 'data': None}
CIV_TTL = 90.0
#: 与 computer/Invoke-CIVResponse.ps1 的 -StatePath 默认值保持一致（只读共享轮次）
CIV_STATE_PATH = os.path.join(LOG_DIR, 'CIV-state.json')
#: 控制台动作的 AI-CAP 回执（独立文件，不覆盖既有回执链）
CIV_RECEIPT_LOG = os.path.join(LOG_DIR, 'civ', 'CIV-console-receipts.jsonl')
#: POST /api/civ/pacify 的二次确认字（严格小写）
CIV_PACIFY_CONFIRM = 'pacify'
#: 任何命中这些字样的命令一律拒绝：控制台只允许「抚」，不碰「剿」/CIV PS 脚本
_CIV_FORBIDDEN_COMMAND_MARKERS = (
    '-Stage Eradicate', 'Eradicate', 'Invoke-CIVResponse', 'strike:', 'pursue:',
)


def is_loopback(addr):
    """判断客户端地址是否为本机回环（「抚」只允许 127.0.0.1）。"""
    text = str(addr or '').strip().lower()
    if text.startswith('::ffff:'):
        text = text[7:]
    return text in ('127.0.0.1', '::1', 'localhost')


def _civ_import():
    from core import civ
    return civ


def collect_civ_posture():
    """只读采集免疫姿态：复用 adapters/windows/civ.py 的短命令探针，不执行任何修复。"""
    from adapters.windows import civ as win_civ
    return win_civ.collect_posture()


def civ_to_commands(action):
    """把 core.civ.Action 翻译成命令字符串（只翻译、不执行）。"""
    from adapters.windows import civ as win_civ
    return win_civ.to_commands(action, ops_root=OPS)


def _civ_alert_objects(limit=200):
    """把告警日志（camelCase：ruleName 等）归一化成 core.models.Alert。

    控制台的告警 JSONL 字段与 core.Alert 不完全同名；core.civ.diagnose 接受
    Alert 实例或 dict，这里显式映射，坏条目直接跳过（诊断不因一条坏告警而失败）。
    """
    from core.models import Alert
    out = []
    for item in (read_alerts(limit=limit).get('items') or []):
        if isinstance(item, Alert):
            out.append(item)
            continue
        if not isinstance(item, dict):
            continue
        data = dict(item)
        rule = data.get('rule') or data.get('rule_id') or '?'
        data['rule'] = rule
        data['rule_name'] = (data.get('rule_name') or data.get('ruleName')
                             or data.get('name') or rule)
        try:
            out.append(Alert.from_dict(data))
        except Exception:
            continue
    return out


def _civ_read_rounds():
    try:
        with open(CIV_STATE_PATH, encoding='utf-8-sig') as f:
            return int(json.load(f).get('rounds') or 0)
    except Exception:
        return 0


def _civ_save_state(rounds, event, detail):
    """与 Invoke-CIVResponse.ps1 同结构记录「抚」轮次（只写运行日志目录，不写仓库）。"""
    try:
        os.makedirs(os.path.dirname(CIV_STATE_PATH), exist_ok=True)
        prev = {}
        try:
            with open(CIV_STATE_PATH, encoding='utf-8-sig') as f:
                prev = json.load(f)
        except Exception:
            prev = {}
        history = list(prev.get('history') or [])[-19:]
        history.append({'ts': time.strftime('%Y-%m-%dT%H:%M:%S'),
                        'event': event, 'detail': detail})
        data = {
            'rounds': int(rounds),
            'lastPacify': time.strftime('%Y-%m-%dT%H:%M:%S') if event == 'pacify'
                          else prev.get('lastPacify', ''),
            'history': history,
        }
        tmp = CIV_STATE_PATH + '.tmp'
        with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, CIV_STATE_PATH)
        return True
    except Exception as e:
        log('[civ] 状态写入失败：%s' % e)
        return False


def _civ_write_receipt(client_ip, diag, executed, failed, rounds_before, rounds_after):
    """把一次「抚」写入 AI-CAP 回执链（core.receipts），返回 (receipt, error)。"""
    try:
        from core import receipts
        os.makedirs(os.path.dirname(CIV_RECEIPT_LOG), exist_ok=True)
        lines = []
        if os.path.isfile(CIV_RECEIPT_LOG):
            with open(CIV_RECEIPT_LOG, encoding='utf-8') as f:
                lines = [ln.rstrip('\n') for ln in f if ln.strip()]
        receipt = {
            'receipt_id': 'civ-pacify-%d' % int(time.time()),
            'ts': time.strftime('%Y-%m-%dT%H:%M:%S'),
            'action': 'civ_pacify',
            'operator': 'web-console',
            'client': client_ip,
            'decision': 'Allow',
            'stage': diag.stage,
            'index': diag.index,
            'rounds_before': rounds_before,
            'rounds_after': rounds_after,
            'executed': [item.get('key') for item in executed],
            'commands': [item.get('command') for item in executed],
            'failed': [item.get('key') for item in failed],
            'protocol': '只执行抚；未调用 Eradicate',
        }
        new_line = receipts.append_receipt(lines, receipt)
        with open(CIV_RECEIPT_LOG, 'a', encoding='utf-8', newline='\n') as f:
            f.write(new_line + '\n')
        lines.append(new_line)
        # P0-3：每日把链头摘要写入独立锚点文件（HMAC 签名）。
        anchor = receipts.write_daily_anchor(
            lines, anchor_path=receipts.anchor_path_for(CIV_RECEIPT_LOG))
        if not anchor.get('ok'):
            log('[civ] 回执锚点写入失败：%s' % anchor.get('reason', 'unknown'))
        return {'path': CIV_RECEIPT_LOG,
                'hash': json.loads(new_line).get('hash')}, ''
    except Exception as e:
        return None, 'AI-CAP 回执写入失败：%s' % e


def _civ_diagnose_and_plan():
    """只读诊断 + 计划：posture（只读探针）+ 近期告警 + 轮次 → core.civ。"""
    civ = _civ_import()
    from core.policy import load_tolerance
    posture = collect_civ_posture()
    alerts = _civ_alert_objects(limit=200)
    diag = civ.diagnose(posture=posture, alerts=alerts)
    tolerance = load_tolerance(computer('immune-tolerance.json'))
    rounds = _civ_read_rounds()
    aplan = civ.plan(diag, tolerance=tolerance, rounds=rounds)
    return civ, diag, aplan, rounds


def _civ_actions_payload(aplan):
    return {
        'pacify': [a.to_dict() for a in aplan.pacify],
        'eradicate': [a.to_dict() for a in aplan.eradicate],
        'blocked': list(aplan.blocked),
        'notes': list(aplan.notes),
    }


def get_civ(force=False):
    """GET /api/civ：只读诊断，返回 stage/index/assets/actions(计划)；不执行任何动作。"""
    now = time.time()
    if (not force) and CIV_CACHE['data'] is not None and (now - CIV_CACHE['ts']) < CIV_TTL:
        data = dict(CIV_CACHE['data'])
        data['cached'] = True
        return data
    try:
        civ, diag, aplan, rounds = _civ_diagnose_and_plan()
    except Exception as e:
        return {'ok': False, 'readonly': True, 'error': 'CIV 诊断失败：%s' % e,
                'hint': '需要 Windows 本机 + core.civ + adapters.windows.civ 只读探针'}
    payload = {
        'ok': True,
        'readonly': True,
        'schema': 'aegis-civ-console/v1',
        'as_of': diag.as_of,
        'stage': diag.stage,
        'stage_label': diag.stage_label,
        'index': diag.index,
        'cd4': diag.cd4,
        'cd4_percent': diag.cd4_percent,
        'broken': list(diag.broken),
        'unknown': list(diag.unknown),
        'strains': list(diag.strains),
        'silent_strains': list(diag.silent_strains),
        'viral_load': diag.viral_load,
        'window_hours': diag.window_hours,
        'notes': list(diag.notes),
        'assets': [a.to_dict() for a in diag.assets],
        'actions': _civ_actions_payload(aplan),
        'rounds': rounds,
        'can_pacify': bool(_select_pacify_actions(aplan, civ)),
        'source': 'adapters.windows.civ.collect_posture（只读探针）+ core.civ.diagnose',
        'cached': False,
    }
    CIV_CACHE['ts'] = now
    CIV_CACHE['data'] = payload
    return payload


def _select_pacify_actions(aplan, civ):
    """只挑「抚」类、非破坏性、且属于修复/扰动/冻结的动作；剿与未知动作一律排除。"""
    selected = []
    for action in list(getattr(aplan, 'pacify', None) or []):
        if getattr(action, 'kind', '') != civ.KIND_PACIFY:
            continue
        if getattr(action, 'destructive', False):
            continue
        head = str(getattr(action, 'key', '') or '').split(':', 1)[0]
        if head not in ('repair', 'contain', 'freeze'):
            continue
        selected.append(action)
    return selected


def _civ_command_forbidden(cmd):
    text = str(cmd or '')
    return any(marker in text for marker in _CIV_FORBIDDEN_COMMAND_MARKERS)


def _run_civ_command(cmd, timeout=180):
    """执行一条「抚」命令（与 Invoke-CIVActions 一样经 powershell -Command，不直接拉起 CIV PS 脚本）。"""
    return run_ps(['-Command', str(cmd)], timeout=timeout)


def pacify_civ(client_ip, payload, runner=None):
    """POST /api/civ/pacify：手动执行「抚」（等价 -Stage Pacify -Apply），绝不执行剿。

    返回 ``(http_code, dict)``。安全边界：
      1. 仅 127.0.0.1；
      2. 请求体必须 ``{"confirm": "pacify"}``；
      3. 只执行 core.civ 计划里的 pacify 动作，且命令里出现剿/PS 脚本入口一律拒绝；
      4. 动作写 AI-CAP 回执链 + console.log；失败返回错误 JSON 与非 200。
    """
    if not is_loopback(client_ip):
        return 403, {'ok': False,
                     'error': '仅允许本机 127.0.0.1 执行「抚」，已拒绝 %s' % client_ip}
    if not isinstance(payload, dict) or payload.get('confirm') != CIV_PACIFY_CONFIRM:
        return 400, {'ok': False,
                     'error': '缺少二次确认：请求体必须包含 {"confirm": "pacify"}'}
    try:
        civ, diag, aplan, rounds = _civ_diagnose_and_plan()
    except Exception as e:
        return 500, {'ok': False, 'error': 'CIV 诊断失败：%s' % e}

    actions = _select_pacify_actions(aplan, civ)
    if not actions:
        return 200, {'ok': True, 'mode': 'pacify', 'executed': [], 'failed': [],
                     'rounds': rounds, 'stage': diag.stage, 'index': diag.index,
                     'message': '本轮没有需要执行的「抚」动作（免疫完整，或只剩剿/不剿项）'}

    runner = runner or _run_civ_command
    executed, failed = [], []
    for action in actions:
        try:
            commands = civ_to_commands(action)
        except Exception as e:
            failed.append({'key': action.key, 'command': '',
                           'error': '命令翻译失败：%s' % e})
            continue
        for raw_cmd in commands:
            cmd = str(raw_cmd or '')
            if not cmd.strip() or cmd.lstrip().startswith('#'):
                continue
            if _civ_command_forbidden(cmd):
                failed.append({'key': action.key, 'command': cmd,
                               'error': '拒绝执行：命令包含剿/危险入口（控制台只允许抚）'})
                continue
            try:
                rc, out = runner(cmd)
            except Exception as e:
                failed.append({'key': action.key, 'command': cmd,
                               'error': '执行异常：%s' % e})
                continue
            item = {'key': action.key, 'kind': action.kind, 'command': cmd,
                    'returncode': int(rc), 'output': str(out or '')[-800:]}
            (executed if int(rc) == 0 else failed).append(item)

    next_rounds = rounds + 1 if executed else rounds
    if executed:
        _civ_save_state(next_rounds, 'pacify',
                        'Web 控制台手动执行抚：成功 %d 条' % len(executed))
    receipt, receipt_error = _civ_write_receipt(
        client_ip, diag, executed, failed, rounds, next_rounds)
    CIV_CACHE['data'] = None  # 动作执行后让下次 GET 重新诊断
    log('[civ] pacify client=%s executed=%d failed=%d rounds=%d receipt=%s'
        % (client_ip, len(executed), len(failed), next_rounds,
           (receipt or {}).get('path', '-')))
    result = {
        'ok': not failed,
        'mode': 'pacify',
        'stage': diag.stage,
        'index': diag.index,
        'rounds': rounds,
        'next_rounds': next_rounds,
        'executed': executed,
        'failed': failed,
        'receipt': receipt or {},
        'receipt_error': receipt_error,
        'message': '已执行「抚」%d 条命令%s'
                   % (len(executed),
                      ('，%d 条失败' % len(failed)) if failed
                      else '；本轮不涉及「剿」'),
    }
    return (200 if not failed else 500), result


def list_processes(q=''):
    if q:
        safe = q.replace("'", "''")
        sel = ("Get-Process | Where-Object { $_.ProcessName -like '*%s*' } | "
               "Sort-Object WorkingSet64 -Descending | Select-Object -First 80") % safe
    else:
        sel = "Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 60"
    ps = (
        "$r=@(%s | ForEach-Object { $p=$_; $path=''; try{$path=$p.Path}catch{}; "
        "[pscustomobject]@{name=$p.ProcessName;pid=$p.Id;wsMB=[math]::Round($p.WorkingSet64/1MB,1);path=$path} });"
        "$r | ConvertTo-Json -Depth 4"
    ) % sel
    code, out = run_ps(['-Command', ps], timeout=45)
    if code != 0:
        return []
    try:
        data = json.loads(out)
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    if q:
        ql = q.lower()
        data = [x for x in data if ql in str(x.get('name', '')).lower() or ql in str(x.get('path', '')).lower()]
    return data


# ---------------- actions ----------------
def act_task(name, start=True):
    if name not in TASKS:
        return 400, '任务不在白名单: %s' % name
    flag = 'Run' if start else 'End'
    code, out = run_ps(['-Command', 'schtasks /%s /TN "%s" 2>&1 | Out-String' % (flag, name)], timeout=60)
    log('task %s %s -> %s' % (flag, name, code))
    return 200, out or ('执行完成 (exit=%s)' % code)


def act_daemon_restart(name):
    if name not in DAEMON_TASK:
        return 400, '不支持的守护进程: %s' % name
    ps = (
        "$pat='-File.*%s\\.ps1';"
        "$ps=@(Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | "
        "Where-Object { $_.CommandLine -and $_.CommandLine -match $pat });"
        "foreach($p in $ps){ & taskkill.exe /F /PID $p.ProcessId 2>&1 | Out-Null };"
        "Start-Sleep -Milliseconds 800;"
        "schtasks /Run /TN '%s' | Out-Null;"
        "Start-Sleep -Seconds 2;"
        "$n=@(Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | "
        "Where-Object { $_.CommandLine -and $_.CommandLine -match $pat });"
        "'killed=' + $ps.Count + ' now=' + $n.Count"
    ) % (name, DAEMON_TASK[name])
    code, out = run_ps(['-Command', ps], timeout=90)
    log('daemon restart %s -> %s' % (name, code))
    return 200, out


def act_service(mode):
    cmd = {'start': 'Start-Service -Name WatchdogSvc',
           'stop': 'Stop-Service -Name WatchdogSvc -Force',
           'restart': 'Restart-Service -Name WatchdogSvc -Force'}.get(mode)
    if not cmd:
        return 400, '未知服务动作'
    code, out = run_ps(['-Command', cmd + '; Start-Sleep -Seconds 1; "status=" + (Get-Service -Name WatchdogSvc).Status'], timeout=90)
    log('service %s -> %s' % (mode, code))
    return 200, out


def act_immune(payload):
    script = computer('Add-ImmuneTolerance.ps1')
    if not os.path.isfile(script):
        return 400, '未连接：找不到 %s' % script
    name = (payload.get('name') or '').strip()
    if not name:
        return 400, '请填写进程名'
    if not name.replace('_', '').replace('-', '').replace('.', '').isalnum():
        return 400, '进程名含非法字符'
    args = ['-File', script, name]
    category = str(payload.get('category') or '').strip()
    if category:
        allowed = {'systemBaseline', 'edrSelf', 'dshHost', 'networkComponents',
                   'devTools', 'inputMethodBrowser'}
        if category not in allowed:
            return 400, '未知的免疫耐受分类'
        args += ['-Category', category]
    if payload.get('undo'):
        args += ['-Undo']
    if payload.get('preview'):
        args += ['-Preview']
    code, out = run_ps(args, timeout=180)
    log('immune %s -> %s' % (name, code))
    return 200, out


def act_script(key):
    script = {'fim': computer('Verify-ImmuneTolerance.ps1'),
              'deepclean_preview': computer('Deep-Cleaner.ps1')}.get(key)
    if not script or not os.path.isfile(script):
        return 400, '未连接：脚本缺失'
    code, out = run_ps(['-File', script], timeout=300)
    log('%s -> %s' % (key, code))
    return 200, out


def act_guerrilla(payload):
    script = computer('Guerrilla-Response.ps1')
    if not os.path.isfile(script):
        return 400, '未连接：Guerrilla-Response.ps1 缺失'
    phase = (payload.get('phase') or 'Harass')
    if phase not in ('Harass', 'Retreat'):
        return 400, '仅支持 Harass / Retreat'
    args = ['-File', script, '-Phase', phase]
    target = (payload.get('target') or '').strip()
    if target:
        args += ['-Target', target]
    code, out = run_ps(args, timeout=180)
    log('guerrilla %s -> %s' % (phase, code))
    return 200, out


#: P0（S4）：进程名只允许字母/数字/点/下划线/连字符，长度上限 64。
PROC_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
_PROC_NAME_MAX = 64


def _taskkill(args: List[str]) -> Tuple[int, str]:
    """直接调用 taskkill（参数数组，shell=False），不经过任何 shell 拼接。"""
    p = subprocess.run(['taskkill.exe', *args], capture_output=True, timeout=60, check=False,  # noqa: S607 - 系统自带工具，按 PATH 短名调用
                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    raw = (p.stdout or b'') + (p.stderr or b'')
    return p.returncode, _decode(raw, 'gbk')


def _norm_image_name(value: str) -> str:
    """把进程名/镜像文件名归一化为不带 .exe 的小写 basename。"""
    base = os.path.basename(str(value or '').replace('\\', '/')).strip().lower()
    if base.endswith('.exe'):
        base = base[:-4]
    return base


def _proc_image_name(pid: int) -> str:
    """查询 PID 对应的镜像文件名（用于 PID + 镜像双重校验）。

    参数由整数构造、以数组形式传给 tasklist，不经过 shell；查询失败返回空串，
    调用方按"校验不通过"处理（fail closed）。
    """
    try:
        p = subprocess.run(
            ['tasklist.exe', '/FI', 'PID eq %d' % int(pid), '/FO', 'CSV', '/NH'],  # noqa: S607 - 系统自带工具，按 PATH 短名调用
            capture_output=True, timeout=20, check=False,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception:
        return ''
    raw = _decode((p.stdout or b'') + (p.stderr or b''), 'gbk')
    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line.startswith('"'):
            continue
        try:
            row = next(csv.reader([line]))
        except Exception:
            continue
        if row and str(row[0]).strip():
            return str(row[0]).strip()
    return ''


def act_proc_kill(payload: Dict[str, Any]) -> Tuple[int, str]:
    """结束进程。

    安全约束（P0-1，S4 加固）：
      · 绝不把外部字符串拼进 PowerShell / shell 命令，taskkill 一律数组参数；
      · name 只允许 [A-Za-z0-9_.-]，长度上限 64；含空格/路径/通配符/引号一律 400；
      · pid 必须是正整数；按 PID 结束必须同时提供 name，并用 tasklist 查到的
        真实镜像名做二次校验，不匹配/查不到则拒绝（fail closed）；
      · 系统关键进程仍按 HARD_PROTECT 拒绝。
    """
    raw_pid = payload.get('pid')
    has_pid = raw_pid is not None and str(raw_pid).strip() != ''
    # 不 strip：name 的每个字符都必须在允许集合内（含首尾空白一律拒绝）。
    raw_name = payload.get('name')
    name = raw_name if isinstance(raw_name, str) else ''
    if not has_pid and not name:
        return 400, '需要 pid 或 name'

    pid_int: Optional[int] = None
    if has_pid:
        try:
            pid_int = int(str(raw_pid).strip())
            if pid_int <= 0 or pid_int > 0xFFFFFFFF:
                raise ValueError
        except Exception:
            return 400, 'pid 必须是正整数'

    if name:
        if len(name) > _PROC_NAME_MAX:
            return 400, '非法进程名（长度不得超过 %d）' % _PROC_NAME_MAX
        if name.lower().endswith('.exe'):
            name = name[:-4]
        if not name or len(name) > _PROC_NAME_MAX or not PROC_NAME_RE.match(name):
            return 400, '非法进程名（只允许字母/数字/点/下划线/连字符）'
        if name.lower() in HARD_PROTECT:
            return 403, '拒绝：%s 属于系统关键进程' % name

    if pid_int is not None:
        if not name:
            return 400, '按 PID 结束必须同时提供 name 做镜像校验'
        actual = _proc_image_name(pid_int)
        if not actual:
            return 400, '无法校验 PID %d 的镜像，已拒绝结束进程' % pid_int
        if _norm_image_name(actual) != _norm_image_name(name):
            return 400, 'PID %d 的镜像(%s)与 name(%s)不匹配，已拒绝' % (
                pid_int, actual, name)
        try:
            code, out = _taskkill(['/F', '/PID', str(pid_int)])
        except Exception as e:
            return 400, '参数错误: %s' % e
        log('proc_kill pid=%s name=%s -> %s' % (pid_int, name, code))
        return 200, out

    try:
        code, out = _taskkill(['/F', '/IM', name + '.exe'])
    except Exception as e:
        return 400, '参数错误: %s' % e
    log('proc_kill name=%s -> %s' % (name, code))
    return 200, out


def act_sysmon_once(payload):
    """阶段二：事件驱动检测（Sysmon 规则引擎单次运行）。"""
    script = computer('Sysmon-Collector.ps1')
    if not os.path.isfile(script):
        return 400, '未连接：Sysmon-Collector.ps1 缺失'
    try:
        minutes = int(payload.get('minutes') or 30)
    except (TypeError, ValueError):
        return 400, 'minutes 必须是整数'
    minutes = max(1, min(minutes, 1440))
    args = ['-File', script, '-Once', '-Minutes', str(minutes), '-Quiet']
    code, out = run_ps(args, timeout=300)
    log('sysmon_once minutes=%s -> %s' % (minutes, code))
    if not out:
        out = '检测完成（无输出）。告警若产生，将写入 %s' % ALERT_LOG
    return 200, out


def act_report():
    st = get_status()
    if st.get('error'):
        return 500, '状态获取失败: %s' % st.get('error')
    ts = time.strftime('%Y%m%d_%H%M%S')
    path = os.path.join(DATA_DIR, 'reports', 'status_%s.md' % ts)
    m = st.get('metrics', {}) or {}
    lines = []
    lines.append('# Aegis-Immune 状态报告\n')
    lines.append('- 生成时间：%s' % st.get('time', ''))
    lines.append('- 主机：%s' % st.get('host', ''))
    lines.append('- 防御系统根目录：%s（%s）\n' % (st.get('opsRoot', ''), '已连接' if st.get('opsFound') else '未连接'))
    lines.append('## 资源\n')
    lines.append('- CPU：%s%%' % m.get('cpuPct'))
    lines.append('- 内存：%s / %s MB（%s%%）' % (m.get('memUsedMB'), m.get('memTotalMB'), m.get('memPct')))
    lines.append('- C 盘：剩余 %s / %s GB（已用 %s%%）' % (m.get('diskFreeGB'), m.get('diskTotalGB'), m.get('diskPct')))
    lines.append('- 进程数：%s\n' % m.get('procs'))
    im = st.get('immune', {}) or {}
    lines.append('## 免疫耐受\n')
    lines.append('- 分类：%s' % ', '.join(im.get('categories') or []))
    lines.append('- 进程名 %s / 硬路径 %s / 前缀 %s / 命令行 %s / 禁区 %s\n' % (
        im.get('processNames'), im.get('hardPaths'), im.get('pathPrefixes'),
        im.get('cmdlinePatterns'), im.get('forbidden')))
    lines.append('## 守护进程与服务\n')
    for d in st.get('daemons') or []:
        lines.append('- %s：%s（PID %s）' % (d.get('name'), '在线' if d.get('alive') else '离线', ','.join(map(str, d.get('pids') or []))))
    for s in st.get('services') or []:
        lines.append('- %s（服务）：%s' % (s.get('name'), s.get('status')))
    lines.append('\n## 计划任务\n')
    for t in st.get('tasks') or []:
        lines.append('- %s：%s；上次 %s；下次 %s；结果 %s' % (
            t.get('name'), t.get('state'), t.get('last') or '-', t.get('next') or '-', t.get('lastResult')))
    lines.append('\n## 最近事件\n')
    for e in st.get('events') or []:
        lines.append('- [%s] %s' % (e.get('source'), e.get('text')))
    with open(path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    log('report -> %s' % path)
    return 200, '报告已生成：%s\n\n' % path + '\n'.join(lines)


def dispatch(action, payload):
    if not os.path.isdir(OPS):
        if action not in ('report',):
            return 400, '未连接：%s 不存在（本机未部署 Aegis-Immune）' % OPS
    with _lock:
        if action == 'task_run':
            return act_task(payload.get('name'), True)
        if action == 'task_end':
            return act_task(payload.get('name'), False)
        if action == 'daemon_restart':
            return act_daemon_restart(payload.get('name'))
        if action in ('svc_start', 'svc_stop', 'svc_restart'):
            return act_service(action.split('_')[1])
        if action == 'immune':
            return act_immune(payload)
        if action in ('fim', 'deepclean_preview'):
            return act_script(action)
        if action == 'guerrilla':
            return act_guerrilla(payload)
        if action == 'proc_kill':
            return act_proc_kill(payload)
        if action == 'sysmon_once':
            return act_sysmon_once(payload)
        if action == 'report':
            return act_report()
        return 400, '未知动作: %s' % action


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Aegis-Immune · 控制与调度中心</title>
<link rel="icon" href="/favicon.ico">
<style>
:root{--bone:#F3EDE4;--ink:#1F2933;--copper:#C17A45;--muted:#6B7785;--card:#FFFDF9;--line:#D8CBB8;--ok:#2F7068;--bad:#B03A2E}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bone);color:var(--ink);font-family:"Microsoft YaHei","Segoe UI",sans-serif;font-size:14px;line-height:1.6}
a{color:var(--copper);text-decoration:none}
.wrap{max-width:1320px;margin:0 auto;padding:20px 26px 60px}
header{display:flex;align-items:center;gap:16px;padding:14px 0 18px;border-bottom:2px solid var(--line)}
header img{width:52px;height:52px}
header h1{font-size:22px;letter-spacing:1px}
header .sub{color:var(--muted);font-size:11px;letter-spacing:2px}
header .right{margin-left:auto;text-align:right;font-size:12px;color:var(--muted)}
header .right b{color:var(--ink)}
.banner{display:none;margin-top:14px;padding:10px 14px;border-radius:10px;background:#F8E3E0;border:1px solid #E7BDB6;color:#8C2F22;font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(168px,1fr));gap:12px;margin:18px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:13px 15px}
.card .k{font-size:11px;color:var(--muted);letter-spacing:1px}
.card .v{font-size:24px;font-weight:700;margin-top:4px}
.card .v small{font-size:12px;font-weight:400;color:var(--muted)}
.bar{height:5px;border-radius:3px;background:#E7DED0;margin-top:8px;overflow:hidden}
.bar i{display:block;height:100%;background:var(--copper)}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;border:1px solid transparent}
.pill.ok{background:#E4F1EE;color:var(--ok);border-color:#B9DCD6}
.pill.warn{background:#FBEFE6;color:var(--copper);border-color:#EBCBAE}
.pill.bad{background:#F8E3E0;color:var(--bad);border-color:#E7BDB6}
h2{font-size:15px;margin:24px 0 10px;padding-left:10px;border-left:4px solid var(--copper);letter-spacing:1px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:8px 11px;text-align:left;border-bottom:1px solid var(--line);font-size:13px}
th{background:#EFE7DB;font-weight:600;color:#3A4652}
tr:last-child td{border-bottom:none}
.mono{font-family:Consolas,monospace;font-size:12px}
button{font:inherit;font-size:12px;padding:4px 10px;border-radius:7px;border:1px solid var(--line);background:#fff;color:var(--ink);cursor:pointer}
button:hover{border-color:var(--copper);color:var(--copper)}
button.primary{background:var(--copper);border-color:var(--copper);color:#fff}
button.danger{color:var(--bad);border-color:#E7BDB6}
button.danger:hover{background:#F8E3E0}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
input,select{font:inherit;font-size:13px;padding:5px 9px;border:1px solid var(--line);border-radius:7px;background:#fff;color:var(--ink)}
pre{background:var(--ink);color:#F3EDE4;border-radius:10px;padding:13px 15px;font-family:Consolas,monospace;font-size:12px;line-height:1.7;max-height:280px;overflow:auto;white-space:pre-wrap;word-break:break-all}
.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:900px){.two{grid-template-columns:1fr}}
.note{color:var(--muted);font-size:12px;margin-top:6px}
canvas{display:block;width:100%;height:60px}
footer{margin-top:32px;padding-top:12px;border-top:1px solid var(--line);color:var(--muted);font-size:12px;text-align:center}
</style></head><body>
<div class="wrap">
<header>
  <img src="/assets/aegis-icon.svg" alt="logo">
  <div><h1>Aegis-Immune · 控制与调度中心</h1><div class="sub">IMMUNE SECURITY HUB · LOCAL CONSOLE v2</div></div>
  <div class="right">
    <div>主机 <b id="h-host">-</b></div><div>时间 <b id="h-time">-</b></div>
    <div style="margin-top:5px"><button onclick="refresh()">刷新</button></div>
  </div>
</header>
<div class="banner" id="banner"></div>

<div class="grid">
  <div class="card"><div class="k">CPU</div><div class="v"><span id="m-cpu">-</span><small>%</small></div><div class="bar"><i id="m-cpu-bar" style="width:0"></i></div></div>
  <div class="card"><div class="k">内存</div><div class="v"><span id="m-mem">-</span><small>%</small></div><div class="bar"><i id="m-mem-bar" style="width:0"></i></div><div class="note" id="m-mem-note">-</div></div>
  <div class="card"><div class="k">C 盘</div><div class="v"><span id="m-disk">-</span><small>%</small></div><div class="bar"><i id="m-disk-bar" style="width:0"></i></div><div class="note" id="m-disk-note">-</div></div>
  <div class="card"><div class="k">进程数</div><div class="v" id="m-procs">-</div></div>
  <div class="card"><div class="k">守护进程</div><div class="v" id="m-daemon">-</div><div class="note" id="m-daemon-note">-</div></div>
  <div class="card"><div class="k">计划任务</div><div class="v" id="m-task">-</div><div class="note">8 项核心任务</div></div>
  <div class="card"><div class="k">WatchdogSvc</div><div class="v" id="m-svc">-</div><div class="note">服务级自愈</div></div>
  <div class="card"><div class="k">免疫耐受</div><div class="v" id="m-immune">-</div><div class="note" id="m-immune-note">-</div></div>
</div>

<div class="two">
  <div>
    <h2>趋势（近 40 次采样）</h2>
    <div class="card"><canvas id="spark" width="600" height="60"></canvas><div class="note">铜色 = CPU，墨色 = 内存</div></div>
  </div>
  <div>
    <h2>最近事件</h2>
    <table><tbody id="t-events"></tbody></table>
  </div>
</div>

<h2>进程（按内存排序，可搜索）</h2>
<div class="row" style="margin-bottom:8px">
  <input id="pq" placeholder="搜索进程名或路径" style="width:240px">
  <button onclick="loadProcs()">搜索</button>
  <button onclick="document.getElementById('pq').value='';loadProcs()">清空</button>
  <span class="note">查杀受保护进程会被拒绝</span>
</div>
<div style="max-height:420px;overflow:auto"><table><thead><tr><th>进程</th><th>PID</th><th>内存 MB</th><th>路径</th><th>操作</th></tr></thead><tbody id="t-procs"></tbody></table></div>

<h2>守护进程与服务</h2>
<table><thead><tr><th>名称</th><th>状态</th><th>PID</th><th>操作</th></tr></thead><tbody id="t-daemon"></tbody></table>

<h2>计划任务</h2>
<table><thead><tr><th>任务</th><th>状态</th><th>上次</th><th>下次</th><th>结果</th><th>操作</th></tr></thead><tbody id="t-task"></tbody></table>

<div class="two">
  <div>
    <h2>免疫耐受（白名单）</h2>
    <table><tbody id="t-immune"></tbody></table>
    <div class="row" style="margin-top:10px">
      <input id="im-name" placeholder="进程名（不带 .exe）" style="width:180px">
      <select id="im-cat">
        <option>systemBaseline</option><option>edrSelf</option><option>dshHost</option>
        <option>networkComponents</option><option>devTools</option><option>inputMethodBrowser</option>
      </select>
      <button class="primary" onclick="immune(false,false)">加白</button>
      <button onclick="immune(false,true)">预览</button>
      <button class="danger" onclick="immune(true,false)">回滚</button>
    </div>
    <div class="note">加白 = 写 JSON + git commit + 重启 Guardian/PopupBlocker。</div>
  </div>
  <div>
    <h2>实用动作</h2>
    <div class="row">
      <button onclick="act('fim')">完整性校验</button>
      <button onclick="act('deepclean_preview')">清理预览</button>
      <button onclick="act('report')">导出状态报告</button>
    </div>
    <div class="row" style="margin-top:8px">
      <input id="g-target" placeholder="诱饵基名（可空）" style="width:150px">
      <button onclick="guerrilla('Harass')">认知欺骗</button>
      <button onclick="guerrilla('Retreat')">现场快照</button>
    </div>
    <div class="note">报告写入 data\reports\，可作为巡检留痕。</div>
  </div>
</div>

<h2>执行输出</h2>
<pre id="out">（等待操作…）</pre>

<h2>事件驱动告警（Sysmon）</h2>
<div class="row" style="margin-bottom:8px">
  <button onclick="sysmonOnce()">运行检测（近 30 分钟）</button>
  <button onclick="loadAlerts()">刷新</button>
  <span class="note" id="alert-note">-</span>
</div>
<table><thead><tr><th style="width:130px">时间</th><th style="width:70px">等级</th><th style="width:200px">规则</th><th style="width:130px">ATT&amp;CK</th><th>详情</th></tr></thead><tbody id="t-alerts"></tbody></table>

<h2>待确认处置（检测 → 智能体分析 → 用户确认）</h2>
<div class="row" style="margin-bottom:8px">
  <button onclick="loadPendingResponses()">刷新</button>
  <span class="note" id="response-note">-</span>
</div>
<table><thead><tr><th style="width:140px">时间</th><th style="width:120px">规则 / 等级</th><th>目标</th><th style="width:120px">分析</th><th style="width:140px">将执行</th><th style="width:170px">确认</th></tr></thead><tbody id="t-responses"><tr><td colspan="6" class="note">暂无待确认项。只有 AegisEngine 生成的处置候选会出现在这里。</td></tr></tbody></table>

<h2>CIV 免疫诊断（只读）</h2>
<div class="row" style="margin-bottom:8px">
  <button onclick="loadCiv(true)">重新诊断</button>
  <button class="primary" id="civ-pacify-btn" onclick="pacifyCiv()" disabled>执行抚（无损修复）</button>
  <span class="note" id="civ-note">只读诊断 · 仅「抚」；「剿」只能人工在 PowerShell 执行</span>
</div>
<table><thead><tr><th style="width:230px">分期</th><th style="width:130px">免疫指数</th><th style="width:180px">缺口</th><th style="width:140px">活动毒株</th><th>证据数 / 备注</th></tr></thead>
<tbody id="civ-summary"><tr><td colspan="5" class="note">点击「重新诊断」读取免疫姿态…</td></tr></tbody></table>
<div class="two" style="margin-top:12px">
  <div>
    <table><thead><tr><th>免疫资产</th><th>层</th><th>状态</th><th>证据</th></tr></thead><tbody id="civ-assets"></tbody></table>
  </div>
  <div>
    <table><thead><tr><th>计划动作（抚）</th><th>理由</th></tr></thead><tbody id="civ-actions"></tbody></table>
    <div class="note" id="civ-blocked">-</div>
  </div>
</div>
<pre id="civ-out">（尚未诊断）</pre>

<h2>内置智能体 · 杀毒（先抚后剿）</h2>
<div class="row" style="margin-bottom:8px">
  <select id="ai-provider">
    <option value="deepseek">DeepSeek</option><option value="openai">OpenAI</option>
    <option value="anthropic">Claude</option><option value="gemini">Gemini</option>
    <option value="qwen">Qwen</option><option value="zhipu">GLM</option>
  </select>
  <input id="ai-summary" placeholder="粘贴脱敏事件摘要（不上传原始日志）" style="width:360px">
  <button onclick="aiAnalyze()">内置智能体分析（仅建议）</button>
</div>
<pre id="ai-out">（未分析）</pre>
<div class="row" style="margin-bottom:8px">
  <input id="av-path" placeholder="要扫描的文件/目录绝对路径" style="width:420px">
  <button onclick="avScan(false)">扫描（抚，不删）</button>
  <button class="danger" onclick="avScan(true)">批准剿</button>
</div>
<pre id="av-out">（未扫描；默认只检测，不自动删除）</pre>

<h2>日志</h2>
<div class="row" style="margin-bottom:8px">
  <select id="log-name">
    <option>Guardian.log</option><option>Watchdog.log</option><option>ImmuneToleranceFIM.log</option>
    <option>Aegis-Guerrilla.log</option><option>DeepCleaner.log</option><option>console.log</option>
  </select>
  <input id="log-kw" placeholder="关键字过滤（可空）" style="width:180px">
  <button onclick="loadLog()">读取</button>
</div>
<pre id="log">（选择日志后读取）</pre>

<footer>Aegis-Immune v1.3.1 · 双沙箱免疫安全中枢 · 无外网依赖，可离线运行</footer>
</div>
<script>
// P0-2：token 从 URL fragment 读取（fragment 不发送到服务端、不写日志），
// 放进 sessionStorage，并在所有 fetch 上自动附加 X-Aegis-Token 请求头。
(function(){
  let token = '';
  try{
    const m = (location.hash || '').match(/(?:^#|&)token=([^&]+)/);
    if(m){ token = decodeURIComponent(m[1]); sessionStorage.setItem('aegisToken', token); history.replaceState(null, '', location.pathname + location.search); }
    else { token = sessionStorage.getItem('aegisToken') || ''; }
  }catch(e){ token = ''; }
  if(!token) return;
  const origFetch = window.fetch.bind(window);
  window.fetch = function(url, opts){
    opts = opts || {};
    const headers = new Headers(opts.headers || {});
    if(!headers.has('X-Aegis-Token')) headers.set('X-Aegis-Token', token);
    opts.headers = headers;
    return origFetch(url, opts);
  };
})();
const $ = s => document.querySelector(s);
const esc = s => String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const pill = (ok,t,d) => '<span class="pill '+(d?'bad':(ok?'ok':'warn'))+'">'+esc(t)+'</span>';
const hist = {cpu:[], mem:[]};
let opsFound = true;

function drawSpark(){
  const c = document.getElementById('spark'); const g = c.getContext('2d');
  const W = c.width, H = c.height; g.clearRect(0,0,W,H);
  const draw=(arr,color)=>{ if(arr.length<2) return; g.beginPath(); g.strokeStyle=color; g.lineWidth=2;
    for(let i=0;i<arr.length;i++){ const x=i*(W-4)/(arr.length-1)+2, y=H-2-(arr[i]/100)*(H-4);
      i?g.lineTo(x,y):g.moveTo(x,y);} g.stroke(); };
  draw(hist.mem,'#1F2933'); draw(hist.cpu,'#C17A45');
}
function pushHist(cpu,mem){
  hist.cpu.push(Math.max(0,Math.min(100,cpu||0))); hist.mem.push(Math.max(0,Math.min(100,mem||0)));
  if(hist.cpu.length>40){hist.cpu.shift();hist.mem.shift();}
  drawSpark();
}

async function quick(){
  try{
    const r = await fetch('/api/metrics'); const m = await r.json();
    if(m.error) return;
    $('#m-cpu').textContent = m.cpu; $('#m-cpu-bar').style.width = m.cpu+'%';
    $('#m-mem').textContent = m.memPct; $('#m-mem-bar').style.width = m.memPct+'%';
    $('#m-mem-note').textContent = m.memUsed + ' / ' + m.memTotal + ' MB';
    $('#m-disk').textContent = m.diskPct; $('#m-disk-bar').style.width = m.diskPct+'%';
    $('#m-disk-note').textContent = '剩余 ' + m.diskFree + ' / ' + m.diskTotal + ' GB';
    $('#m-procs').textContent = m.procs;
    pushHist(m.cpu, m.memPct);
  }catch(e){}
}

async function refresh(){
  try{
    const r = await fetch('/api/status'); const d = await r.json();
    if(d.error){ $('#banner').style.display='block'; $('#banner').textContent='状态获取失败：'+(d.detail||d.error); return; }
    opsFound = !!d.opsFound;
    $('#banner').style.display = opsFound ? 'none' : 'block';
    if(!opsFound){ $('#banner').textContent = '未连接：本机未检测到 Aegis-Immune（'+(d.opsRoot||'')+'）。控制台仍可运行，但控制动作不可用。'; }
    $('#h-host').textContent = d.host || '-'; $('#h-time').textContent = d.time || '-';

    const ds = d.daemons||[]; const alive = ds.filter(x=>x.alive).length;
    $('#m-daemon').textContent = alive+' / '+ds.length;
    $('#m-daemon-note').textContent = ds.map(x=>x.name+(x.alive?'●':'○')).join(' ');
    const ts = d.tasks||[]; $('#m-task').textContent = ts.filter(t=>t.exists).length+' / '+ts.length;
    const svc=(d.services||[])[0]||{}; $('#m-svc').innerHTML = svc.status==='Running'?pill(true,'Running'):pill(false,svc.status||'missing');
    const im = d.immune||{};
    const total=(im.processNames||0)+(im.hardPaths||0)+(im.pathPrefixes||0)+(im.cmdlinePatterns||0);
    $('#m-immune').textContent = total;
    $('#m-immune-note').textContent = '进程 '+(im.processNames||0)+' · 路径 '+(im.hardPaths||0)+' · 前缀 '+(im.pathPrefixes||0)+' · 命令行 '+(im.cmdlinePatterns||0);

    $('#t-events').innerHTML = ((d.events||[]).slice(0,8).map(e=>'<tr><td class="mono">'+esc(e.source)+'</td><td>'+esc(e.text)+'</td></tr>').join('')) || '<tr><td class="note">暂无事件</td></tr>';

    $('#t-daemon').innerHTML = ds.map(x=>'<tr><td>'+esc(x.name)+'</td><td>'+pill(x.alive,x.alive?'在线':'离线')+'</td><td class="mono">'+esc((x.pids||[]).join(','))+'</td><td><button onclick="daemonRestart(\''+x.name+'\')">重启</button></td></tr>').join('')
      + (d.services||[]).map(s=>'<tr><td>'+esc(s.name)+'（服务）</td><td>'+pill(s.status==='Running',s.status)+'</td><td class="mono">-</td><td><button onclick="svc(\'start\')">启动</button> <button onclick="svc(\'restart\')">重启</button> <button class="danger" onclick="svc(\'stop\')">停止</button></td></tr>').join('');

    $('#t-task').innerHTML = ts.map(t=>'<tr><td>'+esc(t.name)+'</td><td>'+(t.exists?pill(t.state==='Ready',t.state):pill(false,'missing'))+'</td><td class="mono">'+esc(t.last)+'</td><td class="mono">'+esc(t.next)+'</td><td class="mono">'+esc(t.lastResult==null?'':t.lastResult)+'</td><td><button onclick="task(\''+t.name+'\',true)">运行</button> <button class="danger" onclick="task(\''+t.name+'\',false)">停止</button></td></tr>').join('');

    $('#t-immune').innerHTML =
      '<tr><td>分类</td><td class="mono">'+esc((im.categories||[]).join(', '))+'</td></tr>'+
      '<tr><td>进程名</td><td class="mono">'+(im.processNames||0)+'</td></tr>'+
      '<tr><td>完整路径</td><td class="mono">'+(im.hardPaths||0)+'</td></tr>'+
      '<tr><td>路径前缀</td><td class="mono">'+(im.pathPrefixes||0)+'</td></tr>'+
      '<tr><td>命令行模式</td><td class="mono">'+(im.cmdlinePatterns||0)+'</td></tr>'+
      '<tr><td>绝对禁区</td><td class="mono">'+(im.forbidden||0)+'</td></tr>';

    quick();
    loadAlerts();
    loadPendingResponses();
  }catch(e){ $('#banner').style.display='block'; $('#banner').textContent='请求失败：'+e; }
}

async function loadProcs(){
  const q = encodeURIComponent($('#pq').value.trim());
  const r = await fetch('/api/processes?q='+q); const d = await r.json();
  $('#t-procs').innerHTML = (d.items||[]).map(p=>'<tr><td>'+esc(p.name)+'</td><td class="mono">'+esc(p.pid)+'</td><td class="mono">'+esc(p.wsMB)+'</td><td class="mono" style="max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="'+esc(p.path)+'">'+esc(p.path||'-')+'</td><td><button class="danger kill-proc" data-pid="'+esc(p.pid)+'" data-name="'+esc(p.name)+'">结束</button></td></tr>').join('') || '<tr><td colspan="5" class="note">无匹配</td></tr>';
  document.querySelectorAll('#t-procs .kill-proc').forEach(function(b){
    b.addEventListener('click', function(){ killProc(Number(b.dataset.pid), b.dataset.name || ''); });
  });
}

async function post(action, payload){
  $('#out').textContent = '执行中：'+action+' …';
  try{
    const r = await fetch('/api/action',{method:'POST',headers:{'Content-Type':'application/json'},
      body: JSON.stringify(Object.assign({action:action}, payload||{}))});
    const d = await r.json();
    $('#out').textContent = (d.ok?'✓ ':'✗ ')+action+'\n\n'+(d.output||d.error||'');
    refresh(); loadProcs();
  }catch(e){ $('#out').textContent='请求失败：'+e; }
}
function task(n,run){ if(!confirm('确认'+(run?'运行':'停止')+'任务 '+n+' ？')) return; post(run?'task_run':'task_end',{name:n}); }
function daemonRestart(n){ if(!confirm('确认重启 '+n+' ？')) return; post('daemon_restart',{name:n}); }
function svc(m){ if(!confirm('确认对 WatchdogSvc 执行 '+m+' ？')) return; post('svc_'+m,{}); }
function immune(undo,preview){
  const name=$('#im-name').value.trim(); if(!name){alert('请填写进程名');return;}
  if(!undo&&!preview&&!confirm('确认把 '+name+' 加入免疫耐受？')) return;
  post('immune',{name:name,category:$('#im-cat').value,undo:undo,preview:preview});
}
function act(k){ if(!confirm('确认执行 '+k+' ？')) return; post(k,{}); }
function guerrilla(p){ post('guerrilla',{phase:p,target:$('#g-target').value.trim()}); }
function killProc(pid,name){ if(!confirm('确认结束进程 '+name+'（PID '+pid+'）？')) return; post('proc_kill',{pid:pid,name:name}); }
async function aiAnalyze(){
  const s=$('#ai-summary').value.trim(); if(!s){ alert('请先粘贴脱敏事件摘要'); return; }
  $('#ai-out').textContent='分析中…';
  try{
    const r=await fetch('/api/ai/analyze',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({provider:$('#ai-provider').value,summary:s})});
    const d=await r.json();
    $('#ai-out').textContent=(d.ok?'✓ ':'✗ ')+JSON.stringify(d,null,2);
  }catch(e){ $('#ai-out').textContent='请求失败：'+e; }
}
async function avScan(approved){
  const p=$('#av-path').value.trim(); if(!p){ alert('请填写要扫描的绝对路径'); return; }
  if(approved && !confirm('批准剿：将让 Defender 实际修正该路径，确认继续？')) return;
  $('#av-out').textContent='扫描中（'+(approved?'剿':'抚')+'）…';
  try{
    const r=await fetch('/api/av/scan',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({path:p,approved:!!approved})});
    const d=await r.json();
    $('#av-out').textContent=JSON.stringify(d,null,2);
  }catch(e){ $('#av-out').textContent='请求失败：'+e; }
}
async function loadAlerts(){
  try{
    const r = await fetch('/api/alerts?limit=50'); const d = await r.json();
    const items = d.items || [];
    $('#alert-note').textContent = items.length ? (items.length + ' 条告警（最近）') : (d.hint || '暂无告警');
    $('#t-alerts').innerHTML = items.length ? items.map(a=>{
      const t = String(a.ts||'').replace('T',' ').substring(0,19);
      const danger = a.level === 'high';
      return '<tr><td class="mono">'+esc(t)+'</td><td>'+pill(danger, a.level||'-', danger)+'</td><td>'+esc((a.rule||'')+' '+(a.ruleName||''))+'</td><td class="mono">'+esc(a.technique||'')+'</td><td>'+esc(a.detail||'')+'</td></tr>';
    }).join('') : '<tr><td colspan="5" class="note">'+esc(d.hint||'暂无告警')+'</td></tr>';
  }catch(e){ $('#alert-note').textContent = '读取失败: '+e; }
}
function sysmonOnce(){ post('sysmon_once', {minutes:30}); setTimeout(loadAlerts, 4000); }

async function loadPendingResponses(){
  try{
    const r = await fetch('/api/response/pending');
    const d = await r.json();
    const items = d.items || [];
    $('#response-note').textContent = d.error ? ('读取失败：' + d.error) : (items.length ? ('待确认 ' + items.length + ' 项，确认前不会执行任何动作') : '无待确认项');
    if(!items.length){
      $('#t-responses').innerHTML = '<tr><td colspan="6" class="note">暂无待确认项。</td></tr>';
      return;
    }
    $('#t-responses').innerHTML = items.map(function(x){
      const time = String(x.created_at || '').replace('T', ' ');
      const target = String(x.target_path || '') || (String(x.target_image || '') + (x.target_pid ? ' (PID ' + x.target_pid + ')' : ''));
      const why = (x.analysis || {}).rationale || '';
      const verdict = ((x.analysis || {}).verdict || '') + ((x.analysis_source === 'rule_fallback') ? '（规则降级）' : '');
      const actions = (x.actions || []).map(function(a){ return a === 'kill' ? '终止进程' : (a === 'quarantine' ? '隔离文件' : a); }).join(' + ');
      const id = String(x.id || '');
      return '<tr><td class="mono">' + esc(time) + '</td><td>' + esc((x.alert || {}).rule || '') + ' / ' + esc((x.alert || {}).level || '') + '</td><td class="mono" title="' + esc(why) + '">' + esc(target) + '</td><td>' + esc(verdict) + '</td><td>' + esc(actions) + '</td><td><button class="danger" onclick="responseApprove(\'' + id + '\')">确认执行</button> <button onclick="responseDeny(\'' + id + '\')">拒绝</button></td></tr>';
    }).join('');
  }catch(e){ $('#response-note').textContent = '待确认处置读取失败: ' + e; }
}
async function responseApprove(id){
  if(!confirm('确认对这条告警执行处置？' + '\n' + '这一步会实际终止进程或隔离文件，且可能无法撤销。')) return;
  try{
    const r = await fetch('/api/response/approve',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:id,confirm:true})});
    const d = await r.json();
    if(!d.ok) alert('执行失败：' + (d.error || '未知错误'));
    await loadPendingResponses();
    await loadAlerts();
  }catch(e){ alert('执行失败：' + e); }
}
async function responseDeny(id){
  try{
    const r = await fetch('/api/response/deny',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:id})});
    const d = await r.json();
    if(!d.ok) alert('拒绝操作失败：' + (d.error || '未知错误'));
    await loadPendingResponses();
  }catch(e){ alert('拒绝操作失败：' + e); }
}
setInterval(loadPendingResponses, 5000);

async function loadLog(){
  const n=$('#log-name').value, kw=$('#log-kw').value.trim();
  const r = await fetch('/api/logs?name='+encodeURIComponent(n)+'&lines=300&kw='+encodeURIComponent(kw));
  $('#log').textContent = (await r.text()) || '（空）';
}
// ---------------- CIV 免疫诊断（只读 GET）+ 手动「抚」（无「剿」按钮） ----------------
let civState = null;
async function loadCiv(force){
  $('#civ-out').textContent = force ? '重新诊断中（只读探针，可能需要数秒）…' : '读取 CIV 诊断…';
  try{
    const r = await fetch('/api/civ' + (force ? '?refresh=1' : ''));
    const d = await r.json();
    if(!d.ok){ $('#civ-out').textContent = 'CIV 诊断失败：' + (d.error||'未知错误') + '\n' + (d.hint||''); $('#civ-pacify-btn').disabled = true; return; }
    civState = d;
    const danger = d.stage === 'aids' || d.stage === 'immunodeficiency';
    $('#civ-summary').innerHTML = '<tr><td>'+pill(d.stage==='negative', d.stage_label||d.stage, danger)+'</td>'
      + '<td class="mono">'+esc(d.index)+'/100（CD4 等效 '+esc(d.cd4_percent)+'%）</td>'
      + '<td class="mono">'+esc((d.broken||[]).join('、')||'无')+'</td>'
      + '<td class="mono">'+esc((d.strains||[]).join('、')||'无')+'</td>'
      + '<td class="mono">'+esc(d.viral_load)+' 条证据 / '+esc((d.notes||[]).join('；')||'无备注')+'</td></tr>';
    $('#civ-assets').innerHTML = (d.assets||[]).map(function(a){
      return '<tr><td>'+esc(a.name||a.id)+'</td><td>'+esc(a.layer_label||a.layer||'')+'</td>'
        + '<td>'+pill(a.healthy===true, a.status||'未探测', a.healthy===false)+'</td>'
        + '<td class="mono" style="max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="'+esc(a.evidence||'')+'">'+esc(a.evidence||'-')+'</td></tr>';
    }).join('') || '<tr><td colspan="4" class="note">无资产</td></tr>';
    const pac = (d.actions && d.actions.pacify) || [];
    $('#civ-actions').innerHTML = pac.map(function(a){
      return '<tr><td class="mono">'+esc(a.key)+'</td><td>'+esc(a.reason||'')+'</td></tr>';
    }).join('') || '<tr><td colspan="2" class="note">本轮无「抚」动作</td></tr>';
    const blocked = (d.actions && d.actions.blocked) || [];
    const erad = (d.actions && d.actions.eradicate) || [];
    $('#civ-blocked').textContent = '不剿/待人工：'+blocked.length+' 项；剿动作：'+erad.length+' 项（仅允许人工在 PowerShell 执行，控制台不提供按钮）';
    $('#civ-pacify-btn').disabled = !(d.can_pacify && pac.length);
    $('#civ-out').textContent = '诊断时间 '+(d.as_of||'')+'；本轮「抚」'+pac.length+' 项'
      + (d.cached ? '（缓存结果，可点「重新诊断」刷新）' : '') + '\n' + ((d.notes||[]).join('\n')||'无备注');
  }catch(e){ $('#civ-out').textContent = '请求失败：'+e; }
}
async function pacifyCiv(){
  if(!civState) return;
  const n = ((civState.actions && civState.actions.pacify) || []).length;
  if(!n){ alert('本轮没有可执行的「抚」动作'); return; }
  if(!confirm('将执行 '+n+' 项「抚」（修复自身免疫，不包含「剿」）。确认继续？')) return;
  if(prompt('二次确认：请输入 pacify（小写）') !== 'pacify'){ alert('二次确认失败，未执行'); return; }
  $('#civ-out').textContent = '执行「抚」中…';
  try{
    const r = await fetch('/api/civ/pacify', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({confirm:'pacify'})});
    const d = await r.json();
    $('#civ-out').textContent = (d.ok?'✓ ':'✗ ') + '抚执行结果：成功 '+((d.executed||[]).length)+' 条，失败 '+((d.failed||[]).length)+' 条\n'
      + (d.message||'') + '\n' + (d.receipt && d.receipt.path ? ('AI-CAP 回执：'+d.receipt.path) : ('回执错误：'+(d.receipt_error||'无')));
    loadCiv(true);
  }catch(e){ $('#civ-out').textContent = '执行失败：'+e; }
}

refresh(); loadProcs(); setInterval(quick, 3000); setInterval(refresh, 15000);
setTimeout(function(){ loadCiv(false); }, 2500);
// 深链接：?preview=进程名 自动填入并执行"预览"，便于演示与截图
(function(){
  const name = new URLSearchParams(location.search).get('preview');
  if(name){
    const el = document.getElementById('im-name');
    if(el){ el.value = name; setTimeout(()=>immune(false, true), 900); }
  }
})();
</script></body></html>
"""


THREAT_EVENTS_MAX_BYTES = 32 * 1024 * 1024
THREAT_REFS_MAX_BYTES = 4 * 1024 * 1024
THREAT_TEXT_MAX_CHARS = 512 * 1024


def _check_readable_file(path, max_bytes, label):
    """只读校验用户指定的本地文件；不跟随网络路径、不写任何文件。"""
    raw_path = str(path or '').strip()
    if not raw_path:
        raise ValueError('%s 路径为空' % label)
    # 新接口只读取本机磁盘文件：拒绝 UNC（\\server\share）与设备路径（\\?\ / \\.\），
    # 避免以 LocalSystem 服务身份对攻击者 SMB 发起认证或访问设备命名空间。
    if os.name == 'nt' and raw_path[:1] in ('\\', '/'):
        raise ValueError('%s 仅允许本机磁盘文件，不接受 UNC/设备路径：%s' % (label, raw_path))
    p = os.path.abspath(os.path.expanduser(raw_path))
    if not os.path.isfile(p):
        raise ValueError('%s 不存在：%s' % (label, p))
    size = os.path.getsize(p)
    if size > max_bytes:
        raise ValueError('%s 超过大小上限（%d MB）：%s' % (label, max_bytes // (1024 * 1024), p))
    return p


def threat_cluster_report(payload):
    """蜜罐同源聚类（只读本地事件/参照字典，只输出簇与建议，不联网、不下发封禁、不发信）。"""
    from core import threat_hunting
    from service import threat_demo
    demo = bool(payload.get('demo'))
    if demo:
        events = threat_demo.honeypot_events()
        references = [threat_hunting.ReferenceDictionary.from_dict(item)
                      for item in threat_demo.honeypot_references()]
    else:
        events_path = _check_readable_file(payload.get('events_path'), THREAT_EVENTS_MAX_BYTES, '蜜罐事件文件')
        events = threat_hunting.load_honeypot_events(events_path)
        refs_path = str(payload.get('refs_path') or '').strip()
        if refs_path:
            refs_path = _check_readable_file(refs_path, THREAT_REFS_MAX_BYTES, '参照字典')
            references = threat_hunting.load_references(refs_path)
        else:
            references = []
    if not events:
        raise ValueError('未读取到蜜罐事件：文件为空或不是 OpenCanary JSONL')
    date = str(payload.get('date') or '').strip() or None
    result = threat_hunting.analyze_events(events, references, date=date)
    report = threat_hunting.render_cluster_markdown(result) + '\n' + threat_hunting.render_actions_markdown(result)
    return {'ok': True, 'demo': demo, 'event_count': len(events), 'result': result, 'report': report}


def posture_audit_report(payload):
    """SSH / authorized_keys / 监听面只读加固审计；接受粘贴文本或内置合成示例。"""
    from core import asset_posture
    from service import threat_demo
    demo = bool(payload.get('demo'))
    if demo:
        texts = threat_demo.posture_texts()
        sshd_text = texts['sshd']
        keys_text = texts['authorized_keys']
        listeners_text = texts['listeners']
    else:
        sshd_text = payload.get('sshd_text')
        keys_text = payload.get('authorized_keys_text')
        listeners_text = payload.get('listeners_text')
        for label, value in (('sshd -T', sshd_text), ('authorized_keys', keys_text), ('ss -lntp', listeners_text)):
            if value is not None and not isinstance(value, str):
                raise ValueError('%s 必须是文本' % label)
            if isinstance(value, str) and len(value) > THREAT_TEXT_MAX_CHARS:
                raise ValueError('%s 文本超过大小上限（%d KB）' % (label, THREAT_TEXT_MAX_CHARS // 1024))
        if not any(((sshd_text or '').strip(), (keys_text or '').strip(), (listeners_text or '').strip())):
            raise ValueError('至少粘贴 sshd -T / authorized_keys / ss -lntp 之一')
    result = asset_posture.run_posture_audit(
        sshd_text=sshd_text if (sshd_text or '').strip() else None,
        authorized_keys_text=keys_text if (keys_text or '').strip() else None,
        listeners_text=listeners_text if (listeners_text or '').strip() else None,
    )
    lines = ['资产加固审计：%d 项发现，最高级别 %s' % (
        result['summary']['total'], result['summary']['highest'].upper())]
    for finding in result['findings']:
        lines.append('[%s] %s — %s' % (
            str(finding.get('severity', '')).upper(), finding.get('check', ''), finding.get('title', '')))
        for key, label in (('evidence', '证据'), ('remediation', '修复')):
            if finding.get(key):
                lines.append('    %s：%s' % (label, finding[key]))
    return {'ok': True, 'demo': demo, 'result': result, 'report': '\n'.join(lines)}


def asset_path(name):
    """优先用防御系统目录的资源；未连接时回退到控制台自带 assets（保证离线可展示）。

    防御：只接受纯文件名（剥离目录分隔符），避免 ../ 穿越到 assets 之外。
    """
    name = os.path.basename(str(name or '').replace('\\', '/'))
    if not name:
        return ''
    for base in (os.path.join(OPS, 'assets'), os.path.join(HERE, 'assets')):
        p = os.path.join(base, name)
        if os.path.isfile(p):
            return p
    return os.path.join(OPS, 'assets', name)


class Handler(BaseHTTPRequestHandler):
    server_version = 'AegisConsole/2.0'

    def log_message(self, fmt, *args):
        # 不把 token 写进 console.log（P0：令牌经日志回读）；查询串、fragment 都脱敏
        raw = fmt % args
        raw = re.sub(r'([?&#]token=)[^&\s]+', r'\1<redacted>', raw)
        log('%s - %s' % (self.client_address[0], raw))

    def _is_loopback(self) -> bool:
        host = (self.client_address[0] or '').strip()
        return host in ('127.0.0.1', '::1') or host.startswith('127.')

    def _auth_ok(self, require: bool = False, allow_query: bool = False,
                 public_static: bool = False) -> bool:
        """鉴权规则（P0-2，S4 加固）：

        · 配置了 token：请求必须带 X-Aegis-Token；
        · 写操作永不接受 URL 查询参数里的 token（避免经日志/Referer 回读）；
        · 仅 GET/HEAD 且显式开启 allow_query 时，兼容旧版 ?token=；
        · 未配置 token：只允许本机 GET/HEAD；写操作与非本机访问一律拒绝；
        · 首页与静态资源不含敏感数据，配置 token 时仍可匿名加载，再由前端
          从 URL fragment 取出 token 放进请求头。
        """
        if public_static and self.command in ('GET', 'HEAD'):
            return True
        if TOKEN:
            given = self.headers.get('X-Aegis-Token', '')
            if allow_query and not given:
                qs = parse_qs(urlparse(self.path).query)
                given = (qs.get('token') or [''])[0]
            supplied = str(given or '').encode('utf-8')
            if hmac.compare_digest(supplied, str(TOKEN).encode('utf-8')):
                return True
            # 只读令牌只放行 GET/HEAD；任何写操作必须使用管理令牌。
            if not require and READ_TOKEN and hmac.compare_digest(
                    supplied, str(READ_TOKEN).encode('utf-8')):
                return self.command in ('GET', 'HEAD')
            return False
        if require:
            return False
        return self._is_loopback() and self.command in ('GET', 'HEAD')

    def _request_port(self) -> int:
        host = (self.headers.get('Host') or '').strip()
        if host:
            try:
                port = urlparse('//' + host).port
            except ValueError:
                port = None
            if port:
                return int(port)
        return int(getattr(self.server, 'server_port', 0) or 0)

    def _host_ok(self) -> bool:
        """校验 Host 头，阻断 DNS rebinding（F-03）。"""
        raw = (self.headers.get('Host') or '').strip()
        if not raw:
            return False
        try:
            parsed = urlparse('//' + raw)
            host = (parsed.hostname or '').lower()
            port = parsed.port
        except ValueError:
            return False
        if host not in ('127.0.0.1', 'localhost', '::1'):
            return False
        expected = int(getattr(self.server, 'server_port', 0) or 0)
        if port is not None and expected and port != expected:
            return False
        return True

    def _same_origin_ok(self, origin: str) -> bool:
        if origin == 'null':
            return False
        try:
            parsed = urlparse(origin)
        except Exception:
            return False
        if parsed.scheme not in ('http', 'https'):
            return False
        host = (parsed.hostname or '').lower()
        if host != 'localhost' and host != '::1' and not (
                host == '127.0.0.1' or host.startswith('127.')):
            return False
        try:
            port = parsed.port
        except ValueError:
            return False
        if port is None:
            port = 443 if parsed.scheme == 'https' else 80
        if port != self._request_port():
            return False
        # 控制台自身只用 http 提供服务；https Origin 一律视为跨源。
        return parsed.scheme == 'http'

    def _origin_ok(self) -> bool:
        """写操作的同源校验（P0-2）。

        · Sec-Fetch-Site 若存在，只允许 same-origin / none；
          cross-site、same-site（子域）一律拒绝；
        · Origin 若存在，必须与 Host 同主机、同端口；
        · 无 Origin / 无 Sec-Fetch-Site 的命令行客户端允许（token 仍是硬门槛）。
        """
        site = (self.headers.get('Sec-Fetch-Site') or '').strip().lower()
        if site and site not in ('same-origin', 'none'):
            return False
        origin = (self.headers.get('Origin') or '').strip()
        if not origin:
            return True
        return self._same_origin_ok(origin)

    def _json_content_type(self):
        ctype = (self.headers.get('Content-Type') or '').split(';')[0].strip().lower()
        return ctype == 'application/json'

    def _send(self, code, body, ctype='application/json; charset=utf-8'):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _file(self, path, ctype):
        if not os.path.isfile(path):
            return self._send(404, 'not found', 'text/plain; charset=utf-8')
        with open(path, 'rb') as f:
            data = f.read()
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, json.dumps({'error': 'host not allowed'}, ensure_ascii=False))
        path0 = urlparse(self.path).path
        public_static = (path0 in ('/', '/index.html', '/favicon.ico')
                         or path0.startswith('/assets/'))
        # 仅 GET 兼容旧版 ?token=；静态页匿名可读，API 仍必须带 token。
        if not self._auth_ok(allow_query=True, public_static=public_static):
            return self._send(401, json.dumps({'error': 'token required'}, ensure_ascii=False))
        u = urlparse(self.path)
        path, qs = u.path, parse_qs(u.query)
        if path in ('/', '/index.html'):
            return self._send(200, HTML_PAGE, 'text/html; charset=utf-8')
        if path == '/favicon.ico':
            return self._file(asset_path('favicon.ico'), 'image/x-icon')
        if path.startswith('/assets/'):
            name = os.path.basename(path)
            ctype = 'image/svg+xml' if name.endswith('.svg') else 'application/octet-stream'
            return self._file(asset_path(name), ctype)
        if path == '/api/status':
            force = (qs.get('refresh') or [''])[0] == '1'
            return self._send(200, json.dumps(get_status(force=force), ensure_ascii=False))
        if path == '/api/metrics':
            return self._send(200, json.dumps(get_metrics(), ensure_ascii=False))
        if path == '/api/processes':
            q = (qs.get('q') or [''])[0]
            return self._send(200, json.dumps({'items': list_processes(q)}, ensure_ascii=False))
        if path == '/api/alerts':
            try:
                limit = int((qs.get('limit') or ['50'])[0])
            except (TypeError, ValueError):
                return self._send(400, json.dumps({'error': 'limit must be an integer'}, ensure_ascii=False))
            limit = max(1, min(limit, 1000))
            return self._send(200, json.dumps(read_alerts(limit), ensure_ascii=False))
        if path == '/api/tolerance':
            try:
                return self._send(200, json.dumps(read_tolerance(), ensure_ascii=False))
            except Exception as e:
                return self._send(500, json.dumps({'error': str(e)}, ensure_ascii=False))
        if path == '/api/civ':
            force = (qs.get('refresh') or [''])[0] in ('1', 'true')
            return self._send(200, json.dumps(get_civ(force=force), ensure_ascii=False))
        if path == '/api/logs':
            name = (qs.get('name') or ['Guardian.log'])[0]
            try:
                lines = int((qs.get('lines') or ['200'])[0])
            except (TypeError, ValueError):
                return self._send(400, json.dumps({'error': 'lines must be an integer'}, ensure_ascii=False))
            lines = max(1, min(lines, 5000))
            kw = (qs.get('kw') or [''])[0]
            return self._send(200, read_log(name, lines, kw), 'text/plain; charset=utf-8')
        if path == '/api/response/pending':
            return self._send(200, json.dumps(read_pending_responses(), ensure_ascii=False))
        if path == '/api/ai/permission':
            try:
                from service import ai_permissions
                return self._send(200, json.dumps(ai_permissions.snapshot(), ensure_ascii=False))
            except Exception as e:
                return self._send(500, json.dumps({'error': str(e)}, ensure_ascii=False))
        if path == '/api/ai/providers':
            try:
                from service import ai_providers
                return self._send(200, json.dumps({'providers': list(ai_providers.PROVIDERS.keys()),
                                                   'default': ai_providers.DEFAULT_PROVIDER,
                                                   'configured': ai_providers.configured()}, ensure_ascii=False))
            except Exception as e:
                return self._send(500, json.dumps({'error': str(e)}, ensure_ascii=False))
        if path == '/api/av/status':
            try:
                from service import av_defender
                return self._send(200, json.dumps(av_defender.version(), ensure_ascii=False))
            except Exception as e:
                return self._send(500, json.dumps({'error': str(e)}, ensure_ascii=False))
        return self._send(404, json.dumps({'error': 'not found'}, ensure_ascii=False))

    def do_POST(self):
        if not self._host_ok():
            return self._send(403, json.dumps({'error': 'host not allowed'}, ensure_ascii=False))
        # P0：写操作必须同时满足 token + 同源/本机 Origin + JSON Content-Type
        if not self._auth_ok(require=True):
            return self._send(401, json.dumps({'error': 'token required for mutations'}, ensure_ascii=False))
        if not self._origin_ok():
            return self._send(403, json.dumps({'error': 'origin not allowed'}, ensure_ascii=False))
        if not self._json_content_type():
            return self._send(415, json.dumps({'error': 'Content-Type must be application/json'}, ensure_ascii=False))
        u = urlparse(self.path)
        if u.path == '/api/civ/pacify':
            try:
                n = int(self.headers.get('Content-Length') or 0)
                payload = json.loads(self.rfile.read(n).decode('utf-8') or '{}')
            except Exception as e:
                return self._send(400, json.dumps(
                    {'ok': False, 'error': 'bad json: %s' % e}, ensure_ascii=False))
            if not isinstance(payload, dict):
                return self._send(400, json.dumps(
                    {'ok': False, 'error': 'bad json: body must be a JSON object'}, ensure_ascii=False))
            code, result = pacify_civ(self.client_address[0], payload)
            return self._send(code, json.dumps(result, ensure_ascii=False))
        if u.path in ('/api/response/approve', '/api/response/deny'):
            try:
                n = int(self.headers.get('Content-Length') or 0)
                payload = json.loads(self.rfile.read(n).decode('utf-8') or '{}')
            except Exception as e:
                return self._send(400, json.dumps({'ok': False, 'error': 'bad json: %s' % e}, ensure_ascii=False))
            if not isinstance(payload, dict):
                return self._send(400, json.dumps({'ok': False, 'error': 'body must be a JSON object'}, ensure_ascii=False))
            item_id = str(payload.get('id') or '').strip()
            if not item_id:
                return self._send(400, json.dumps({'ok': False, 'error': 'id required'}, ensure_ascii=False))
            if u.path.endswith('/approve') and payload.get('confirm') is not True:
                return self._send(400, json.dumps(
                    {'ok': False, 'error': '确认处置需要 confirm=true'}, ensure_ascii=False))
            try:
                center = response_center()
                if u.path.endswith('/approve'):
                    result = center.approve(item_id)
                else:
                    result = center.deny(item_id)
            except Exception as e:
                from service.response_center import ResponseCenterError
                status = 404 if isinstance(e, ResponseCenterError) else 500
                return self._send(status, json.dumps({'ok': False, 'error': str(e)}, ensure_ascii=False))
            return self._send(200, json.dumps(result, ensure_ascii=False))
        if u.path in ('/api/ai/permission', '/api/ai/manage'):
            try:
                n = int(self.headers.get('Content-Length') or 0)
                payload = json.loads(self.rfile.read(n).decode('utf-8') or '{}')
            except Exception as e:
                return self._send(400, json.dumps({'ok': False, 'error': 'bad json: %s' % e}, ensure_ascii=False))
            if not isinstance(payload, dict):
                return self._send(400, json.dumps(
                    {'ok': False, 'error': 'bad json: body must be a JSON object'}, ensure_ascii=False))
            try:
                from service import ai_permissions
                if u.path == '/api/ai/permission':
                    mode = str(payload.get('mode') or '')
                    try:
                        result = ai_permissions.set_mode(mode, actor=self.client_address[0])
                    except ValueError as e:
                        return self._send(400, json.dumps({'ok': False, 'error': str(e)}, ensure_ascii=False))
                    return self._send(200, json.dumps({'ok': True, **result}, ensure_ascii=False))
                action = str(payload.get('action') or '')
                params = payload.get('params') or {}
                approved = bool(payload.get('approved'))
                if not action or not ai_permissions.can(action, approved=approved):
                    return self._send(403, json.dumps({'ok': False, 'error': '当前智能体权限不允许该动作', 'action': action}, ensure_ascii=False))
                if action == 'status':
                    result = get_status()
                elif action == 'metrics':
                    result = get_metrics()
                elif action == 'alerts':
                    result = read_alerts(int(params.get('limit') or 50))
                elif action == 'civ':
                    result = get_civ(force=bool(params.get('refresh')))
                elif action == 'processes':
                    result = {'items': list_processes(str(params.get('q') or ''))}
                elif action == 'scan':
                    from service import response_policy
                    result = response_policy.respond(str(params.get('path') or ''), approved=approved, emergency=bool(params.get('emergency')))
                elif action == 'report':
                    filename, data, error = export_attack_pdf(str(params.get('kind') or 'daily'), str(params.get('value') or ''))
                    if not data:
                        return self._send(500, json.dumps({'ok': False, 'error': filename}, ensure_ascii=False))
                    return self._send(200, data, 'application/pdf')
                else:
                    code, out = dispatch(action, params)
                    result = {'ok': code == 200, 'code': code, 'output': out}
                return self._send(200, json.dumps({'ok': True, 'action': action, 'result': result}, ensure_ascii=False))
            except Exception as e:
                return self._send(500, json.dumps({'ok': False, 'error': str(e)}, ensure_ascii=False))
        if u.path in ('/api/threat/cluster', '/api/posture/audit'):
            try:
                n = int(self.headers.get('Content-Length') or 0)
                payload = json.loads(self.rfile.read(n).decode('utf-8') or '{}')
            except Exception as e:
                return self._send(400, json.dumps({'ok': False, 'error': 'bad json: %s' % e}, ensure_ascii=False))
            if not isinstance(payload, dict):
                return self._send(400, json.dumps(
                    {'ok': False, 'error': 'bad json: body must be a JSON object'}, ensure_ascii=False))
            try:
                if u.path == '/api/threat/cluster':
                    result = threat_cluster_report(payload)
                else:
                    result = posture_audit_report(payload)
            except (ValueError, OSError) as e:
                return self._send(400, json.dumps({'ok': False, 'error': str(e)}, ensure_ascii=False))
            except Exception as e:
                return self._send(500, json.dumps({'ok': False, 'error': str(e)}, ensure_ascii=False))
            return self._send(200, json.dumps(result, ensure_ascii=False))
        if u.path == '/api/report/pdf':
            try:
                n = int(self.headers.get('Content-Length') or 0)
                payload = json.loads(self.rfile.read(n).decode('utf-8') or '{}')
            except Exception as e:
                return self._send(400, json.dumps({'ok': False, 'error': 'bad json: %s' % e}, ensure_ascii=False))
            if not isinstance(payload, dict):
                return self._send(400, json.dumps(
                    {'ok': False, 'error': 'bad json: body must be a JSON object'}, ensure_ascii=False))
            kind = str(payload.get('kind') or 'daily')
            value = str(payload.get('value') or '')
            filename, data, error = export_attack_pdf(kind, value)
            if not data:
                return self._send(500, json.dumps({'ok': False, 'error': error or filename or 'report failed'}, ensure_ascii=False))
            return self._send(200, data, 'application/pdf')
        if u.path in ('/api/ai/analyze', '/api/ai/key', '/api/av/scan'):
            try:
                n = int(self.headers.get('Content-Length') or 0)
                payload = json.loads(self.rfile.read(n).decode('utf-8') or '{}')
            except Exception as e:
                return self._send(400, json.dumps({'ok': False, 'error': 'bad json: %s' % e}, ensure_ascii=False))
            if not isinstance(payload, dict):
                return self._send(400, json.dumps(
                    {'ok': False, 'error': 'bad json: body must be a JSON object'}, ensure_ascii=False))
            try:
                if u.path == '/api/ai/key':
                    from service import ai_providers
                    provider = str(payload.get('provider') or 'deepseek')
                    key = str(payload.get('key') or '')
                    if not key:
                        return self._send(400, json.dumps({'ok': False, 'error': 'key required'}, ensure_ascii=False))
                    ok = ai_providers.set_key(provider, key)
                    result = {'ok': ok, 'provider': provider, 'configured': ai_providers.configured()}
                elif u.path == '/api/ai/analyze':
                    from service import ai_analyst
                    result = ai_analyst.analyze(
                        str(payload.get('summary') or '')[:12000],
                        provider=str(payload.get('provider') or 'deepseek'),
                        model=str(payload.get('model') or ''),
                    )
                else:
                    from service import response_policy
                    target = str(payload.get('path') or '').strip()
                    if not target:
                        return self._send(400, json.dumps({'ok': False, 'error': 'path required'}, ensure_ascii=False))
                    result = response_policy.respond(
                        target,
                        approved=bool(payload.get('approved')),
                        emergency=bool(payload.get('emergency')),
                    )
            except Exception as e:
                result = {'ok': False, 'error': str(e)}
            return self._send(200, json.dumps(result, ensure_ascii=False))
        if u.path != '/api/action':
            return self._send(404, json.dumps({'error': 'not found'}, ensure_ascii=False))
        try:
            n = int(self.headers.get('Content-Length') or 0)
            payload = json.loads(self.rfile.read(n).decode('utf-8') or '{}')
        except Exception as e:
            return self._send(400, json.dumps({'ok': False, 'error': 'bad json: %s' % e}, ensure_ascii=False))
        if not isinstance(payload, dict):
            return self._send(400, json.dumps(
                {'ok': False, 'error': 'bad json: body must be a JSON object'}, ensure_ascii=False))
        action = payload.get('action') or ''
        try:
            code, out = dispatch(action, payload)
        except Exception as e:
            code, out = 500, 'ERROR: %s' % e
        return self._send(200, json.dumps({'ok': code == 200, 'code': code, 'output': out}, ensure_ascii=False))


def main():
    global TOKEN, READ_TOKEN  # noqa: PLW0603 - 模块级单例，由 main() 在启动时注入
    ap = argparse.ArgumentParser()
    ap.add_argument('--port', type=int, default=8808)
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--ops-root', default=os.environ.get('AEGIS_OPS_ROOT', DEFAULT_OPS))
    ap.add_argument('--data-dir', default='')
    ap.add_argument('--token', default=os.environ.get('AEGIS_CONSOLE_TOKEN', ''))
    ap.add_argument('--read-token', default=os.environ.get('AEGIS_CONSOLE_READ_TOKEN', ''))
    ap.add_argument('--no-open', action='store_true')
    a = ap.parse_args()

    TOKEN = a.token or None
    READ_TOKEN = a.read_token or None
    # P0：绑定到非回环地址必须显式提供 token，杜绝 `--host 0.0.0.0` 忘配 token = 零认证
    if a.host not in ('127.0.0.1', 'localhost', '::1'):
        if not TOKEN:
            print('ERROR: --host %s 需要同时提供 --token（或环境变量 AEGIS_CONSOLE_TOKEN）' % a.host)
            return 2
    if not TOKEN:
        print('注意：未配置 --token，仅允许本机只读 GET；所有写操作将被 401 拒绝。')
    init_paths(a.ops_root, a.data_dir or None)
    os.makedirs(HERE, exist_ok=True)

    url = 'http://%s:%d/' % (a.host, a.port)
    if TOKEN:
        # P0-2：token 只放在 URL fragment（#），浏览器不会把它发给服务端/写入日志；
        # 前端脚本读取后改用 X-Aegis-Token 请求头。
        url += '#token=' + TOKEN
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    # 日志里只写 host:port，绝不写 token（即使 token 在 fragment 里也不落盘）。
    log('console v2 started at %s ops=%s data=%s'
        % ('http://%s:%d/' % (a.host, a.port), OPS, DATA_DIR))
    print('Aegis-Immune 控制台 v2: %s' % url)
    print('防御系统根目录: %s (%s)' % (OPS, '已连接' if os.path.isdir(OPS) else '未连接'))
    print('数据目录: %s' % DATA_DIR)
    if TOKEN:
        print('已启用访问令牌')
    print('按 Ctrl+C 停止。')
    if not a.no_open:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print('\n已停止。')
    finally:
        srv.server_close()


if __name__ == '__main__':
    main()
