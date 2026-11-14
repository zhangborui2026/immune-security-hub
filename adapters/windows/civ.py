"""`CIV` 的 Windows 侧适配：只读姿态探测 + 动作翻译（**默认不执行写操作**）。

契约与 ``adapters/windows/adapter.py`` 一致：

  * ``collect_posture()`` **只读**：跑只读探针（``Get-MpPreference`` / ``sc query`` /
    ``auditpol /get`` / ``wevtutil gl`` / ``vssadmin list shadows`` / ``git status``），
    把 stdout 归约成 ``core.civ.Asset``；不写注册表、不改服务、不动文件。
  * ``to_commands()`` 只做**翻译**：把 ``core.civ.Action.key`` 变成一串可审查的命令，
    由人（或 ``computer/Invoke-CIVResponse.ps1 -Apply``）决定是否执行。

为什么探测用「短命令 + stdout 归约」而不是查 WMI 类：这些命令本来就是本项目的
加固/校验脚本在用的同一批入口（``Test-SelfHardening.ps1`` / ``Verify-SysmonIntegrity.ps1``），
输出格式稳定、可在任意 Windows 上离线复现，方便写回归测试。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any, Callable, Dict, List, Optional, Sequence

from core.civ import Action, Asset, IMMUNE_ASSETS, posture_from_dict

DEFAULT_TIMEOUT = 20.0
QUARANTINE_DIR = r'C:\Ops\quarantine\civ'
LOG_DIR = r'C:\Logs\civ'

#: runner 签名：runner(命令参数列表, 超时秒) → 带 returncode/stdout/stderr 的对象。
Runner = Callable[[Sequence[str], float], Any]


def default_runner(args: Sequence[str], timeout: float = DEFAULT_TIMEOUT) -> Any:
    """默认执行器：参数数组、``shell=False``、带超时。只由 ``collect_posture`` 使用。"""
    return subprocess.run(list(args), capture_output=True, text=True,
                          timeout=timeout, check=False, errors='replace')


def _ps(script: str) -> List[str]:
    return ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script]


# ---------------------------------------------------------------- 只读探针
def _check_running(text: str) -> Optional[bool]:
    t = (text or '').upper()
    if 'RUNNING' in t:
        return True
    if 'STOPPED' in t or 'STOP_PENDING' in t or 'NOT FOUND' in t or '失败' in t:
        return False
    return None


def _check_signature_age(text: str) -> Optional[bool]:
    m = re.search(r'(\d+)', text or '')
    if not m:
        return None
    return int(m.group(1)) <= 7  # 7 天内视为新鲜


def _check_shadows(text: str) -> Optional[bool]:
    t = (text or '').lower()
    if not t.strip():
        return None
    if 'no items' in t or '没有' in t or '0 ' in t:
        return False
    return True


def _check_clean_git(text: str) -> Optional[bool]:
    t = (text or '').strip()
    if not t:
        return True
    return not any(line.strip() for line in t.splitlines()
                   if not line.startswith('##'))


#: asset_id → 探针定义。命令全部只读；``check`` 把 stdout 归约成健康/失效/未知。

def _audit_ok(text: str):
    """auditpol /get /category:* 输出中定位 Process Creation 的成功审计开关。"""
    if not text or not text.strip():
        return None
    current = None
    for line in text.splitlines():
        if 'Process Creation' in line:
            current = line
            break
    if current is None:
        return None
    return 'Success' in current


PROBES: Dict[str, Dict[str, Any]] = {
    'av-realtime': {
        'command': _ps('(Get-MpPreference).DisableRealtimeMonitoring'),
        'check': lambda t: None if not t.strip() else (t.strip().lower() != 'true'),
        'hint': 'Defender 实时监控开关（False=健康）',
    },
    'av-signature': {
        'command': _ps('(Get-MpComputerStatus).AntivirusSignatureAge'),
        'check': _check_signature_age,
        'hint': '签名库年龄（天，≤7 视为新鲜）',
    },
    'sensor': {
        'command': ['sc.exe', 'query', 'Sysmon64'],
        'check': _check_running,
        'hint': 'Sysmon64 服务状态',
    },
    'firewall': {
        'command': ['netsh', 'advfirewall', 'show', 'allprofiles', 'state'],
        'check': lambda t: None if not t.strip() else (t.lower().count('on') >= 2
                                                      and 'off' not in t.lower()),
        'hint': '三档 profile 是否全部开启',
    },
    'audit': {
        # auditpol 不接受带空格的 /subcategory:Process Creation（会被拆成两个参数），
        # 改用 /category:* 再在文本里定位 Process Creation 行
        # 用「进程创建」子类的 GUID 查询，避免中文/英文系统上子类名不同、以及带空格参数被拆分
        'command': ['auditpol', '/get', '/subcategory:" + GUID + "'],
        'check': _audit_ok,
        'hint': '进程创建审计是否启用',
    },
    'log': {
        'command': ['wevtutil', 'gl', 'Security'],
        'check': lambda t: None if not t.strip() else (('enabled: true' in t.lower())
                                                      or ('enabled:true' in t.lower())),
        'hint': 'Security 通道是否启用',
    },
    'recovery': {
        'command': ['vssadmin', 'list', 'shadows'],
        'check': _check_shadows,
        'hint': '卷影副本是否存在',
    },
    'integrity': {
        'command': ['git', '-C', r'C:\Ops', 'status', '--porcelain'],
        'check': _check_clean_git,
        'hint': '本项目脚本/白名单是否与 Git 基线一致',
    },
}


def collect_posture(runner: Optional[Runner] = None,
                    json_path: str = '',
                    ops_root: str = r'C:\Ops') -> List[Asset]:
    """采集免疫姿态。

    ``json_path`` 非空时直接读离线快照（测试与「离线复算」用），不碰任何系统 API。
    探测失败（命令不存在 / 超时 / 输出无法归约）一律记 ``healthy=None``（未探测），
    绝不把「没测到」当成「健康」——这是安全工具最容易出的一类假绿。
    """
    if json_path:
        with open(json_path, 'r', encoding='utf-8-sig') as f:
            return posture_from_dict(json.load(f))

    run = runner or default_runner
    out: List[Asset] = []
    for spec in IMMUNE_ASSETS:
        probe = PROBES.get(spec.id)
        if not probe:
            out.append(spec.with_state(None, '无探针'))
            continue
        command = [ops_root if a == r'C:\Ops' else a for a in probe['command']]
        try:
            res = run(command, DEFAULT_TIMEOUT)
            text = (getattr(res, 'stdout', '') or '') + (getattr(res, 'stderr', '') or '')
            healthy = probe['check'](text)
            evidence = (text or '').strip().splitlines()
            out.append(spec.with_state(healthy,
                                       (evidence[0][:160] if evidence else '') or probe['hint']))
        except Exception as e:  # 探测失败不是错误，是「未知」
            out.append(spec.with_state(None, '探测失败：%s' % str(e)[:120]))
    return out


# ---------------------------------------------------------------- 动作翻译
def _quarantine_name(image: str) -> str:
    base = re.sub(r'[^A-Za-z0-9._-]', '_', os.path.basename(image or 'unknown'))
    return os.path.join(QUARANTINE_DIR, base + '.bin')


#: 「抚 ①」修复免疫资产：把被拆掉的组件装回去（全部为幂等配置项）。
REPAIR_COMMANDS: Dict[str, List[Any]] = {
    'av-realtime': [
        _ps('Set-MpPreference -DisableRealtimeMonitoring $false'),
        _ps('Set-MpPreference -DisableBehaviorMonitoring $false'),
        _ps('Set-MpPreference -DisableScriptScanning $false'),
        _ps('Start-Service WinDefend'),
        _ps('Get-MpPreference | Select-Object -ExpandProperty ExclusionPath # 人工复核：非本机基线排除项应删除'),
    ],
    'av-signature': [
        _ps('Update-MpSignature'),
        _ps('Set-MpPreference -MAPSReporting Advanced'),
        _ps('Set-MpPreference -SubmitSamplesConsent SendSafeSamples'),
    ],
    'sensor': [
        _ps('Set-Service Sysmon64 -StartupType Automatic'),
        _ps('Start-Service Sysmon64'),
        _ps(r'& "C:\Ops\computer\Verify-SysmonIntegrity.ps1"'),
    ],
    'firewall': [
        _ps('Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True'),
        ['netsh', 'advfirewall', 'set', 'allprofiles', 'firewallpolicy',
         'blockinbound,allowoutbound'],
    ],
    'audit': [
        ['auditpol', '/set', '/subcategory:Process Creation', '/success:enable'],
        ['auditpol', '/set', '/subcategory:Logon', '/success:enable', '/failure:enable'],
        ['auditpol', '/set', '/category:Detailed Tracking', '/success:enable'],
    ],
    'log': [
        ['wevtutil', 'sl', 'Security', '/e:true'],
        ['wevtutil', 'sl', 'Microsoft-Windows-Sysmon/Operational', '/e:true'],
        ['wevtutil', 'sl', 'Windows PowerShell', '/e:true'],
        ['wevtutil', 'sl', 'Security', '/ms:1073741824'],
    ],
    'recovery': [
        _ps('Enable-ComputerRestore -Drive "$env:SystemDrive\\"'),
        ['vssadmin', 'list', 'shadows'],
    ],
    'integrity': [
        ['git', '-C', r'C:\Ops', 'status', '--porcelain'],
        _ps(r'& "C:\Ops\computer\Verify-ImmuneTolerance.ps1"'),
        _ps(r'& "C:\Ops\tools\New-Sbom.ps1" -Mode Verify'),
    ],
}

#: 「抚 ②」扰动与证据固化：不杀不删，只让对手「待不住」并把现场钉死。
CONTAIN_COMMANDS: Dict[str, List[Any]] = {
    'C1': [_ps('Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension'),
           _ps('Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusEnabled')],
    'C2': [_ps('Get-Service WinDefend,Sense,Sysmon64 -ErrorAction SilentlyContinue | Select-Object Name,Status,StartType'),
           _ps('Get-CimInstance Win32_Service | Where-Object { $_.PathName -match "Temp|AppData" } | Select-Object Name,PathName,State')],
    'C3': [['wevtutil', 'epl', 'Security', os.path.join(LOG_DIR, 'Security-snapshot.evtx')],
           ['wevtutil', 'epl', 'Microsoft-Windows-Sysmon/Operational',
            os.path.join(LOG_DIR, 'Sysmon-snapshot.evtx')],
           ['auditpol', '/get', '/category:*']],
    'C4': [['netsh', 'advfirewall', 'show', 'allprofiles'],
           _ps('Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction')],
    'C5': [['vssadmin', 'list', 'shadows'],
           _ps('Get-ComputerRestorePoint | Select-Object CreationTime,Description')],
    'C6': [_ps(r'reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s'),
           _ps('Get-CimInstance -Namespace root/subscription -Class __EventFilter -ErrorAction SilentlyContinue')],
}


def _flatten(cmds: Sequence[Any]) -> List[str]:
    """统一成「一条命令一行」：参数数组按空格拼接，保证返回值恒为 ``List[str]``。"""
    out: List[str] = []
    for c in cmds:
        if isinstance(c, (list, tuple)):
            out.append(' '.join(str(x) for x in c))
        else:
            out.append(str(c))
    return out


def to_commands(action: Action, ops_root: str = r'C:\Ops') -> List[str]:
    """把 ``core.civ.Action`` 翻译成可审查的命令清单（**只返回字符串，不执行**）。"""
    return _flatten(_raw_commands(action, ops_root))


def _raw_commands(action: Action, ops_root: str = r'C:\Ops') -> List[Any]:
    key = action.key or ''
    head, _, arg = key.partition(':')

    if head == 'repair':
        return list(REPAIR_COMMANDS.get(arg, ['# 无对应修复命令：%s' % arg]))
    if head == 'contain':
        return list(CONTAIN_COMMANDS.get(arg, ['# 无对应扰动命令：%s' % arg]))
    if head == 'freeze':
        # 退守交给游击战引擎：挂起进程树 + 按程序断出站（本项目已有能力，不重复实现）
        name = os.path.basename(arg or '')
        return [
            _ps(r'& "%s\computer\Guerrilla-Response.ps1" -Phase Retreat -Target "%s"' % (ops_root, name)),
            ['netsh', 'advfirewall', 'firewall', 'add', 'rule',
             'name=Aegis-CIV-Block-%s' % name, 'dir=out', 'program=%s' % (arg or name),
             'action=block'],
        ]
    if head == 'strike':
        name = os.path.basename(arg or '')
        return [
            _ps('Get-FileHash -LiteralPath "%s" -Algorithm SHA256' % (arg or '')),
            _ps('Get-CimInstance Win32_Service | Where-Object { $_.PathName -match "%s" } '
                '| Select-Object Name,PathName,StartMode' % re.escape(name)),
            _ps('Get-ScheduledTask | Where-Object { $_.Actions.Execute -match "%s" } '
                '| Select-Object TaskPath,TaskName' % re.escape(name)),
            _ps('Get-CimInstance -Namespace root/subscription -Class __EventConsumer '
                '-ErrorAction SilentlyContinue'),
            _ps('New-Item -ItemType Directory -Path "%s" -Force | Out-Null' % QUARANTINE_DIR),
            _ps('Move-Item -LiteralPath "%s" -Destination "%s" -Force'
                % (arg or '', _quarantine_name(arg or ''))),
            ['taskkill', '/T', '/F', '/IM', name or 'unknown.exe'],
        ]
    if head == 'pursue':
        name = os.path.basename(arg or '')
        return [
            _ps('Get-ChildItem -Path "$env:LOCALAPPDATA","$env:APPDATA","$env:ProgramData" '
                '-Recurse -Filter "%s" -ErrorAction SilentlyContinue | Select-Object FullName' % name),
            _ps(r'reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"'),
            _ps(r'reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Run"'),
            _ps('Add-Content -LiteralPath "%s" -Value (Get-Date -Format o) -Encoding UTF8'
                % os.path.join(LOG_DIR, 'CIV-memory.jsonl')),
        ]
    return ['# 未知动作：%s' % key]


def render_plan(actions: Sequence[Action], ops_root: str = r'C:\Ops') -> str:
    """人类可读的干跑清单：每条动作 + 它将执行的命令。"""
    lines: List[str] = []
    for i, a in enumerate(actions, 1):
        lines.append('%d) [%s/%s] %s' % (i, a.kind, a.ladder_label, a.key))
        lines.append('   理由：%s' % a.reason)
        for cmd in to_commands(a, ops_root):
            lines.append('   $ ' + cmd)
    return '\n'.join(lines)


def summarise(assets: Sequence[Asset]) -> Dict[str, Any]:
    """姿态快照摘要（写日志/上报用）。"""
    return {
        'total': len(assets),
        'broken': [a.id for a in assets if a.healthy is False],
        'unknown': [a.id for a in assets if a.healthy is None],
        'assets': [a.to_dict() for a in assets],
    }
