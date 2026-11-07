#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Aegis-Immune Web Control Center v2
- 纯 Python 标准库（换机器无需 pip），仅监听 127.0.0.1（可用 --host + --token 开放到局域网）
- 可移植：代码可放 G 盘，--ops-root 自动探测 C:\\Ops；不在时显示"未连接"而非报错
- 实用功能：实时 CPU/内存/磁盘、进程搜索与查杀、事件流、日志过滤、状态报告导出
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# ---------------- paths / config ----------------
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OPS = r'C:\Ops'
LOG_DIR = r'C:\Logs'
PS = 'powershell.exe'
TOKEN = None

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
    global OPS, DATA_DIR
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
        args = ['-Command', "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;" + str(args[1])] + list(args[2:])
    prefer = 'gbk' if (args and args[0] == '-File') else 'utf-8'
    cmd = [PS, '-NoProfile', '-ExecutionPolicy', 'Bypass'] + args
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return p.returncode, _decode((p.stdout or b'') + (p.stderr or b''), prefer).strip()
    except subprocess.TimeoutExpired:
        return 124, 'TIMEOUT after %ss' % timeout
    except Exception as e:
        return 1, 'ERROR: %s' % e


# ---------------- data ----------------
#: /api/status 的短 TTL 缓存：Get-Status.ps1 单次约 4 秒（已从 26 秒优化），
#: 前端轮询/多标签页不应每次都重启 PowerShell（2026-11-07 性能优化）。
STATUS_CACHE = {'ts': 0.0, 'data': None}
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
        with open(out_file, 'r', encoding='utf-8') as f:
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
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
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
        with open(ALERT_LOG, 'r', encoding='utf-8', errors='replace') as f:
            lines = f.readlines()[-limit * 2:]
        for ln in lines:
            ln = ln.strip()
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


def read_tolerance():
    p = computer('immune-tolerance.json')
    if not os.path.isfile(p):
        return {'error': '免疫耐受清单不存在（未连接或未部署）', 'path': p}
    with open(p, 'r', encoding='utf-8-sig') as f:
        return json.load(f)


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
    if payload.get('category'):
        args += ['-Category', payload['category']]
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


def act_proc_kill(payload):
    pid = payload.get('pid')
    name = (payload.get('name') or '').strip()
    if not pid and not name:
        return 400, '需要 pid 或 name'
    if name and name.lower() in HARD_PROTECT:
        return 403, '拒绝：%s 属于系统关键进程' % name
    try:
        if pid:
            code, out = run_ps(['-Command', 'taskkill /F /PID %d 2>&1 | Out-String' % int(pid)], timeout=60)
        else:
            if name.lower() in HARD_PROTECT:
                return 403, '拒绝：系统关键进程'
            code, out = run_ps(['-Command', 'taskkill /F /IM "%s.exe" 2>&1 | Out-String' % name], timeout=60)
    except Exception as e:
        return 400, '参数错误: %s' % e
    log('proc_kill pid=%s name=%s -> %s' % (pid, name, code))
    return 200, out


def act_sysmon_once(payload):
    """阶段二：事件驱动检测（Sysmon 规则引擎单次运行）。"""
    script = computer('Sysmon-Collector.ps1')
    if not os.path.isfile(script):
        return 400, '未连接：Sysmon-Collector.ps1 缺失'
    minutes = int(payload.get('minutes') or 30)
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
const $ = s => document.querySelector(s);
const esc = s => String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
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
  }catch(e){ $('#banner').style.display='block'; $('#banner').textContent='请求失败：'+e; }
}

async function loadProcs(){
  const q = encodeURIComponent($('#pq').value.trim());
  const r = await fetch('/api/processes?q='+q); const d = await r.json();
  $('#t-procs').innerHTML = (d.items||[]).map(p=>'<tr><td>'+esc(p.name)+'</td><td class="mono">'+esc(p.pid)+'</td><td class="mono">'+esc(p.wsMB)+'</td><td class="mono" style="max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="'+esc(p.path)+'">'+esc(p.path||'-')+'</td><td><button class="danger" onclick="killProc('+p.pid+',\''+esc(p.name)+'\')">结束</button></td></tr>').join('') || '<tr><td colspan="5" class="note">无匹配</td></tr>';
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

async function loadLog(){
  const n=$('#log-name').value, kw=$('#log-kw').value.trim();
  const r = await fetch('/api/logs?name='+encodeURIComponent(n)+'&lines=300&kw='+encodeURIComponent(kw));
  $('#log').textContent = (await r.text()) || '（空）';
}
refresh(); loadProcs(); setInterval(quick, 3000); setInterval(refresh, 15000);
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
        log('%s - %s' % (self.client_address[0], fmt % args))

    def _auth_ok(self):
        if not TOKEN:
            return True
        qs = parse_qs(urlparse(self.path).query)
        given = (qs.get('token') or [self.headers.get('X-Aegis-Token', '')])[0]
        return given == TOKEN

    def _send(self, code, body, ctype='application/json; charset=utf-8'):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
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
        if not self._auth_ok():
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
            limit = int((qs.get('limit') or ['50'])[0])
            return self._send(200, json.dumps(read_alerts(limit), ensure_ascii=False))
        if path == '/api/tolerance':
            try:
                return self._send(200, json.dumps(read_tolerance(), ensure_ascii=False))
            except Exception as e:
                return self._send(500, json.dumps({'error': str(e)}, ensure_ascii=False))
        if path == '/api/logs':
            name = (qs.get('name') or ['Guardian.log'])[0]
            lines = int((qs.get('lines') or ['200'])[0])
            kw = (qs.get('kw') or [''])[0]
            return self._send(200, read_log(name, lines, kw), 'text/plain; charset=utf-8')
        return self._send(404, json.dumps({'error': 'not found'}, ensure_ascii=False))

    def do_POST(self):
        if not self._auth_ok():
            return self._send(401, json.dumps({'error': 'token required'}, ensure_ascii=False))
        u = urlparse(self.path)
        if u.path != '/api/action':
            return self._send(404, json.dumps({'error': 'not found'}, ensure_ascii=False))
        try:
            n = int(self.headers.get('Content-Length') or 0)
            payload = json.loads(self.rfile.read(n).decode('utf-8') or '{}')
        except Exception as e:
            return self._send(400, json.dumps({'ok': False, 'error': 'bad json: %s' % e}, ensure_ascii=False))
        action = payload.get('action') or ''
        try:
            code, out = dispatch(action, payload)
        except Exception as e:
            code, out = 500, 'ERROR: %s' % e
        return self._send(200, json.dumps({'ok': code == 200, 'code': code, 'output': out}, ensure_ascii=False))


def main():
    global TOKEN
    ap = argparse.ArgumentParser()
    ap.add_argument('--port', type=int, default=8808)
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--ops-root', default=os.environ.get('AEGIS_OPS_ROOT', DEFAULT_OPS))
    ap.add_argument('--data-dir', default='')
    ap.add_argument('--token', default=os.environ.get('AEGIS_CONSOLE_TOKEN', ''))
    ap.add_argument('--no-open', action='store_true')
    a = ap.parse_args()

    TOKEN = a.token or None
    init_paths(a.ops_root, a.data_dir or None)
    os.makedirs(HERE, exist_ok=True)

    url = 'http://%s:%d/' % (a.host, a.port)
    if TOKEN:
        url += '?token=' + TOKEN
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    log('console v2 started at %s ops=%s data=%s' % (url, OPS, DATA_DIR))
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
