#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Aegis-Immune Web Control Center
纯 Python 标准库实现（零第三方依赖），仅监听 127.0.0.1，供本机管理与现场演示。

启动：
    python console.py --port 8808
    python console.py --port 8808 --no-open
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

ROOT = r'C:\Ops'
WEB = os.path.join(ROOT, 'web')
COMPUTER = os.path.join(ROOT, 'computer')
ASSETS = os.path.join(ROOT, 'assets')
LOGDIR = r'C:\Logs'
CONSOLE_LOG = os.path.join(WEB, 'console.log')

PS = 'powershell.exe'
TASKS = ['Guardian', 'PopupBlocker', 'Monitor', 'Cleaner',
         'RotateCanaries', 'MonthlyDeepClean', 'HoneypotSync', 'HoneypotAudit']
DAEMON_TASK = {'Guardian': 'Guardian', 'PopupBlocker': 'PopupBlocker', 'Monitor': 'Monitor'}

_lock = threading.Lock()


def log(msg):
    try:
        os.makedirs(WEB, exist_ok=True)
        with open(CONSOLE_LOG, 'a', encoding='utf-8') as f:
            f.write('[%s] %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), msg))
    except Exception:
        pass


def run_ps(args, timeout=240):
    """Run PowerShell and return (code, output)."""
    cmd = [PS, '-NoProfile', '-ExecutionPolicy', 'Bypass'] + args
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           encoding='utf-8', errors='replace', timeout=timeout,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        out = (p.stdout or '') + (p.stderr or '')
        return p.returncode, out.strip()
    except subprocess.TimeoutExpired:
        return 124, 'TIMEOUT after %ss' % timeout
    except Exception as e:
        return 1, 'ERROR: %s' % e


def get_status():
    out_file = os.path.join(WEB, '_status.json')
    code, out = run_ps(['-File', os.path.join(WEB, 'Get-Status.ps1'), '-OutFile', out_file], timeout=90)
    if code != 0 or not os.path.isfile(out_file):
        return {'error': 'status failed', 'detail': out[-2000:]}
    try:
        with open(out_file, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        return {'error': 'status parse failed', 'detail': str(e)}


def read_log(name, lines=120):
    allow = {
        'Guardian.log': os.path.join(LOGDIR, 'Guardian.log'),
        'Watchdog.log': os.path.join(LOGDIR, 'Watchdog.log'),
        'DeepCleaner.log': os.path.join(LOGDIR, 'DeepCleaner.log'),
        'ImmuneToleranceFIM.log': os.path.join(LOGDIR, 'ImmuneToleranceFIM.log'),
        'Aegis-Guerrilla.log': os.path.join(LOGDIR, 'Aegis-Guerrilla.log'),
        'console.log': CONSOLE_LOG,
    }
    path = allow.get(name)
    if not path or not os.path.isfile(path):
        return '（日志不存在：%s）' % name
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            data = f.readlines()
        return ''.join(data[-lines:])
    except Exception as e:
        return '读取失败: %s' % e


def read_tolerance():
    p = os.path.join(COMPUTER, 'immune-tolerance.json')
    if not os.path.isfile(p):
        return {'error': 'immune-tolerance.json 不存在'}
    with open(p, 'r', encoding='utf-8-sig') as f:
        return json.load(f)


# ---------------- actions ----------------

def act_task(name, start=True):
    if name not in TASKS:
        return 400, '任务不在白名单: %s' % name
    flag = '/Run' if start else '/End'
    code, out = run_ps(['-Command',
                        'schtasks /%s /TN "%s" 2>&1 | Out-String' % (flag.lstrip('/'), name)], timeout=60)
    log('task %s %s -> %s' % (flag, name, code))
    return 200, out or ('执行完成 (exit=%s)' % code)


def act_daemon_restart(name):
    if name not in DAEMON_TASK:
        return 400, '不支持的守护进程: %s' % name
    ps = (
        "$pat='-File.*%s\\.ps1'; "
        "$ps=@(Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | "
        "Where-Object { $_.CommandLine -and $_.CommandLine -match $pat }); "
        "foreach($p in $ps){ & taskkill.exe /F /PID $p.ProcessId 2>&1 | Out-Null }; "
        "Start-Sleep -Milliseconds 800; "
        "schtasks /Run /TN '%s' | Out-String; "
        "Start-Sleep -Seconds 2; "
        "$n=@(Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | "
        "Where-Object { $_.CommandLine -and $_.CommandLine -match $pat }); "
        "'killed=' + $ps.Count + ' now=' + $n.Count"
    ) % (name, DAEMON_TASK[name])
    code, out = run_ps(['-Command', ps], timeout=90)
    log('daemon restart %s -> %s' % (name, code))
    return 200, out


def act_service(name, mode):
    if name != 'WatchdogSvc':
        return 400, '仅支持 WatchdogSvc'
    cmd = {'start': 'Start-Service -Name WatchdogSvc',
           'stop': 'Stop-Service -Name WatchdogSvc -Force',
           'restart': 'Restart-Service -Name WatchdogSvc -Force'}.get(mode)
    if not cmd:
        return 400, '未知服务动作'
    ps = cmd + '; Start-Sleep -Seconds 1; $s=Get-Service -Name WatchdogSvc; "status=" + $s.Status'
    code, out = run_ps(['-Command', ps], timeout=90)
    log('service %s %s -> %s' % (mode, name, code))
    return 200, out


def act_immune(payload):
    script = os.path.join(COMPUTER, 'Add-ImmuneTolerance.ps1')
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
    script = {
        'fim': os.path.join(COMPUTER, 'Verify-ImmuneTolerance.ps1'),
        'deepclean_preview': os.path.join(COMPUTER, 'Deep-Cleaner.ps1'),
    }.get(key)
    if not script:
        return 400, '未知动作'
    args = ['-File', script]
    code, out = run_ps(args, timeout=300)
    log('%s -> %s' % (key, code))
    return 200, out


def act_guerrilla(payload):
    script = os.path.join(COMPUTER, 'Guerrilla-Response.ps1')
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


def dispatch(action, payload):
    with _lock:
        if action == 'task_run':
            return act_task(payload.get('name'), True)
        if action == 'task_end':
            return act_task(payload.get('name'), False)
        if action == 'daemon_restart':
            return act_daemon_restart(payload.get('name'))
        if action in ('svc_start', 'svc_stop', 'svc_restart'):
            return act_service(payload.get('name', 'WatchdogSvc'), action.split('_')[1])
        if action == 'immune':
            return act_immune(payload)
        if action in ('fim', 'deepclean_preview'):
            return act_script(action)
        if action == 'guerrilla':
            return act_guerrilla(payload)
        return 400, '未知动作: %s' % action


# ---------------- HTML ----------------

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Aegis-Immune · 控制与调度中心</title>
<link rel="icon" href="/favicon.ico">
<style>
:root{--bone:#F3EDE4;--ink:#1F2933;--copper:#C17A45;--muted:#6B7785;--card:#FFFDF9;--line:#D8CBB8;--ok:#2F7068;--warn:#C17A45;--bad:#B03A2E}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bone);color:var(--ink);font-family:"Microsoft YaHei","Segoe UI",sans-serif;font-size:14px;line-height:1.6}
a{color:var(--copper);text-decoration:none}
.wrap{max-width:1280px;margin:0 auto;padding:24px 28px 60px}
header{display:flex;align-items:center;gap:18px;padding:16px 0 22px;border-bottom:2px solid var(--line)}
header img{width:56px;height:56px}
header h1{font-size:24px;letter-spacing:1px}
header .sub{color:var(--muted);font-size:12px;letter-spacing:2px}
header .right{margin-left:auto;text-align:right;font-size:12px;color:var(--muted)}
header .right b{color:var(--ink)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;margin:22px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.card .k{font-size:12px;color:var(--muted);letter-spacing:1px}
.card .v{font-size:26px;font-weight:700;margin-top:6px}
.card .v small{font-size:12px;font-weight:400;color:var(--muted)}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;border:1px solid transparent}
.pill.ok{background:#E4F1EE;color:var(--ok);border-color:#B9DCD6}
.pill.warn{background:#FBEFE6;color:var(--warn);border-color:#EBCBAE}
.pill.bad{background:#F8E3E0;color:var(--bad);border-color:#E7BDB6}
h2{font-size:15px;margin:26px 0 10px;padding-left:10px;border-left:4px solid var(--copper);letter-spacing:1px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line);font-size:13px}
th{background:#EFE7DB;font-weight:600;color:#3A4652}
tr:last-child td{border-bottom:none}
td.mono,.mono{font-family:Consolas,monospace;font-size:12px}
button{font:inherit;font-size:12px;padding:4px 10px;border-radius:7px;border:1px solid var(--line);background:#fff;color:var(--ink);cursor:pointer}
button:hover{border-color:var(--copper);color:var(--copper)}
button.primary{background:var(--copper);border-color:var(--copper);color:#fff}
button.primary:hover{background:#A9683A;color:#fff}
button.danger{color:var(--bad);border-color:#E7BDB6}
button.danger:hover{background:#F8E3E0}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
input,select{font:inherit;font-size:13px;padding:5px 9px;border:1px solid var(--line);border-radius:7px;background:#fff;color:var(--ink)}
pre{background:var(--ink);color:#F3EDE4;border-radius:10px;padding:14px 16px;font-family:Consolas,monospace;font-size:12px;line-height:1.7;max-height:300px;overflow:auto;white-space:pre-wrap;word-break:break-all}
.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:900px){.two{grid-template-columns:1fr}}
.note{color:var(--muted);font-size:12px;margin-top:8px}
.tag{font-family:Consolas,monospace;font-size:12px;background:#EFE7DB;padding:1px 6px;border-radius:5px}
footer{margin-top:36px;padding-top:14px;border-top:1px solid var(--line);color:var(--muted);font-size:12px;text-align:center}
</style>
</head>
<body>
<div class="wrap">
<header>
  <img src="/assets/aegis-icon.svg" alt="logo">
  <div>
    <h1>Aegis-Immune · 控制与调度中心</h1>
    <div class="sub">IMMUNE SECURITY HUB · LOCAL CONSOLE</div>
  </div>
  <div class="right">
    <div>主机 <b id="h-host">-</b></div>
    <div>时间 <b id="h-time">-</b></div>
    <div style="margin-top:6px"><button onclick="refresh()">刷新状态</button></div>
  </div>
</header>

<div class="grid">
  <div class="card"><div class="k">免疫耐受条目</div><div class="v" id="c-immuno">-</div><div class="note" id="c-immuno-note">-</div></div>
  <div class="card"><div class="k">守护进程在线</div><div class="v" id="c-daemon">-</div><div class="note" id="c-daemon-note">-</div></div>
  <div class="card"><div class="k">计划任务</div><div class="v" id="c-task">-</div><div class="note">8 项核心任务</div></div>
  <div class="card"><div class="k">WatchdogSvc</div><div class="v" id="c-svc">-</div><div class="note">服务级自愈</div></div>
  <div class="card"><div class="k">完整性监控 FIM</div><div class="v" id="c-fim">-</div><div class="note">以 Git HEAD 为基准</div></div>
</div>

<h2>守护进程与服务</h2>
<table><thead><tr><th>名称</th><th>状态</th><th>PID</th><th>操作</th></tr></thead>
<tbody id="t-daemon"></tbody></table>

<h2>计划任务</h2>
<table><thead><tr><th>任务</th><th>状态</th><th>上次运行</th><th>下次运行</th><th>结果</th><th>操作</th></tr></thead>
<tbody id="t-task"></tbody></table>

<div class="two">
  <div>
    <h2>免疫耐受（白名单）</h2>
    <table><tbody id="t-immune"></tbody></table>
    <div class="row" style="margin-top:12px">
      <input id="im-name" placeholder="进程名（不带 .exe）" style="width:200px">
      <select id="im-cat">
        <option value="systemBaseline">systemBaseline</option>
        <option value="edrSelf">edrSelf</option>
        <option value="dshHost">dshHost</option>
        <option value="networkComponents">networkComponents</option>
        <option value="devTools">devTools</option>
        <option value="inputMethodBrowser">inputMethodBrowser</option>
      </select>
      <button class="primary" onclick="immune(false,false)">加白（提交+热生效）</button>
      <button onclick="immune(false,true)">预览</button>
      <button class="danger" onclick="immune(true,false)">回滚</button>
    </div>
    <div class="note">加白会写入 JSON、自动 git commit，并重启 Guardian / PopupBlocker。</div>
  </div>
  <div>
    <h2>演示动作</h2>
    <div class="row">
      <button onclick="act('fim')">完整性校验（FIM）</button>
      <button onclick="act('deepclean_preview')">深度清理预览</button>
    </div>
    <div class="row" style="margin-top:8px">
      <input id="g-target" placeholder="诱饵基名，可留空" style="width:170px">
      <button onclick="guerrilla('Harass')">认知欺骗诱饵</button>
      <button onclick="guerrilla('Retreat')">现场快照</button>
    </div>
    <div class="note">以上动作只读或只生成本地文件，可放心现场演示。</div>
  </div>
</div>

<h2>执行输出</h2>
<pre id="out">（等待操作…）</pre>

<div class="two" style="margin-top:8px">
  <div>
    <h2>日志</h2>
    <div class="row">
      <select id="log-name">
        <option>Guardian.log</option>
        <option>Watchdog.log</option>
        <option>ImmuneToleranceFIM.log</option>
        <option>Aegis-Guerrilla.log</option>
        <option>DeepCleaner.log</option>
        <option>console.log</option>
      </select>
      <button onclick="loadLog()">读取</button>
    </div>
  </div>
  <div>
    <h2>关于</h2>
    <div class="note" style="line-height:1.9">
      本地控制台仅监听 <span class="tag">127.0.0.1</span>；<br>
      所有动作走白名单校验，不接受任意命令；<br>
      仓库：<a href="https://gitee.com/zhangborui_2026/immune-security-hub" target="_blank" rel="noopener">gitee.com/zhangborui_2026/immune-security-hub</a>
    </div>
  </div>
</div>
<pre id="log" style="margin-top:10px">（选择日志后点击读取）</pre>

<footer>Aegis-Immune v1.2.0 · 双沙箱免疫安全中枢 · 本页无外网依赖，可离线演示</footer>
</div>

<script>
const $ = s => document.querySelector(s);
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
function pill(ok,txt,danger){const c = danger?'bad':(ok?'ok':'warn');return '<span class="pill '+c+'">'+esc(txt)+'</span>';}

async function refresh(){
  try{
    const r = await fetch('/api/status'); const d = await r.json();
    if(d.error){ $('#out').textContent = '状态获取失败: '+d.detail; return; }
    $('#h-host').textContent = d.host || '-';
    $('#h-time').textContent = d.time || '-';

    const im = d.immune || {};
    const total = (im.processNames||0)+(im.hardPaths||0)+(im.pathPrefixes||0)+(im.cmdlinePatterns||0);
    $('#c-immuno').textContent = total;
    $('#c-immuno-note').textContent = '进程名 '+(im.processNames||0)+' · 路径 '+(im.hardPaths||0)+' · 前缀 '+(im.pathPrefixes||0)+' · 命令行 '+(im.cmdlinePatterns||0);

    const ds = d.daemons || [];
    const alive = ds.filter(x=>x.alive).length;
    $('#c-daemon').textContent = alive+' / '+ds.length;
    $('#c-daemon-note').textContent = ds.map(x=>x.name+(x.alive?'●':'○')).join(' ');

    const ts = d.tasks || [];
    $('#c-task').textContent = ts.filter(t=>t.exists).length+' / '+ts.length;
    const svc = (d.services||[])[0]||{};
    $('#c-svc').innerHTML = svc.status==='Running' ? pill(true,'Running') : pill(false, svc.status||'missing');
    $('#c-fim').innerHTML = d.fimOk ? pill(true,'正常') : pill(false,'待检查',true);

    $('#t-daemon').innerHTML = ds.map(x=>{
      const op='<button onclick="daemonRestart(\''+x.name+'\')">重启</button>';
      return '<tr><td>'+esc(x.name)+'</td><td>'+pill(x.alive, x.alive?'在线':'离线')+'</td><td class="mono">'+esc((x.pids||[]).join(','))+'</td><td>'+op+'</td></tr>';
    }).join('') + ((d.services||[]).map(s=>'<tr><td>'+esc(s.name)+'（服务）</td><td>'+pill(s.status==='Running', s.status)+'</td><td class="mono">-</td><td>'+
      '<button onclick="svc(\'start\')">启动</button> <button onclick="svc(\'restart\')">重启</button> <button class="danger" onclick="svc(\'stop\')">停止</button></td></tr>').join(''));

    $('#t-task').innerHTML = ts.map(t=>'<tr><td>'+esc(t.name)+'</td><td>'+(t.exists?pill(t.state==='Ready', t.state):pill(false,'missing'))+'</td><td class="mono">'+esc(t.last)+'</td><td class="mono">'+esc(t.next)+'</td><td class="mono">'+esc(t.lastResult==null?'':t.lastResult)+'</td><td><button onclick="task(\''+t.name+'\',true)">运行</button> <button class="danger" onclick="task(\''+t.name+'\',false)">停止</button></td></tr>').join('');

    $('#t-immune').innerHTML =
      '<tr><td>分类</td><td class="mono">'+esc((im.categories||[]).join(', '))+'</td></tr>'+
      '<tr><td>进程名</td><td class="mono">'+(im.processNames||0)+'</td></tr>'+
      '<tr><td>完整路径</td><td class="mono">'+(im.hardPaths||0)+'</td></tr>'+
      '<tr><td>路径前缀</td><td class="mono">'+(im.pathPrefixes||0)+'</td></tr>'+
      '<tr><td>命令行模式</td><td class="mono">'+(im.cmdlinePatterns||0)+'</td></tr>'+
      '<tr><td>绝对禁区</td><td class="mono">'+(im.forbidden||0)+'</td></tr>'+
      '<tr><td>版本</td><td class="mono">'+esc(im.version)+'</td></tr>';

    const fim = d.fim||[];
    if(fim.length){ $('#log').textContent = '【FIM 最近记录】\n'+fim.join('\n'); }
  }catch(e){ $('#out').textContent = '请求失败: '+e; }
}

async function post(action, payload){
  $('#out').textContent = '执行中：'+action+' …';
  try{
    const r = await fetch('/api/action', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify(Object.assign({action:action}, payload||{}))});
    const d = await r.json();
    $('#out').textContent = (d.ok?'✓ ':'✗ ')+action+'\n\n'+(d.output||d.error||'');
    refresh();
  }catch(e){ $('#out').textContent = '请求失败: '+e; }
}
function task(n,run){ if(!confirm('确认'+(run?'运行':'停止')+'任务 '+n+' ？')) return; post(run?'task_run':'task_end',{name:n}); }
function daemonRestart(n){ if(!confirm('确认重启守护进程 '+n+' ？')) return; post('daemon_restart',{name:n}); }
function svc(m){ if(!confirm('确认对 WatchdogSvc 执行 '+m+' ？')) return; post('svc_'+m,{name:'WatchdogSvc'}); }
function immune(undo,preview){
  const name = $('#im-name').value.trim(); if(!name){ alert('请填写进程名'); return; }
  if(!undo && !preview && !confirm('确认把 '+name+' 加入免疫耐受？将自动 git commit 并重启守护进程。')) return;
  post('immune',{name:name, category:$('#im-cat').value, undo:undo, preview:preview});
}
function act(k){ if(!confirm('确认执行 '+k+' ？')) return; post(k,{}); }
function guerrilla(phase){ post('guerrilla',{phase:phase, target:$('#g-target').value.trim()}); }
async function loadLog(){
  const n = $('#log-name').value;
  const r = await fetch('/api/logs?name='+encodeURIComponent(n)+'&lines=200');
  const t = await r.text(); $('#log').textContent = t || '（空）';
}
refresh(); setInterval(refresh, 15000);
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = 'AegisConsole/1.0'

    def log_message(self, fmt, *args):
        log('%s - %s' % (self.client_address[0], fmt % args))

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

    def do_GET(self):
        u = urlparse(self.path)
        path, qs = u.path, parse_qs(u.query)

        if path in ('/', '/index.html'):
            return self._send(200, HTML_PAGE, 'text/html; charset=utf-8')
        if path == '/favicon.ico':
            return self._file(os.path.join(ASSETS, 'favicon.ico'), 'image/x-icon')
        if path.startswith('/assets/'):
            name = os.path.basename(path)
            ctype = 'image/svg+xml' if name.endswith('.svg') else 'application/octet-stream'
            return self._file(os.path.join(ASSETS, name), ctype)
        if path == '/api/status':
            return self._send(200, json.dumps(get_status(), ensure_ascii=False))
        if path == '/api/tolerance':
            try:
                return self._send(200, json.dumps(read_tolerance(), ensure_ascii=False))
            except Exception as e:
                return self._send(500, json.dumps({'error': str(e)}, ensure_ascii=False))
        if path == '/api/logs':
            name = (qs.get('name') or ['Guardian.log'])[0]
            lines = int((qs.get('lines') or ['120'])[0])
            return self._send(200, read_log(name, lines), 'text/plain; charset=utf-8')
        return self._send(404, json.dumps({'error': 'not found'}, ensure_ascii=False))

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

    def do_POST(self):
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
    ap = argparse.ArgumentParser()
    ap.add_argument('--port', type=int, default=8808)
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--no-open', action='store_true')
    a = ap.parse_args()

    os.makedirs(WEB, exist_ok=True)
    url = 'http://%s:%d/' % (a.host, a.port)
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    log('console started at %s' % url)
    print('Aegis-Immune 控制台已启动: %s' % url)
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
