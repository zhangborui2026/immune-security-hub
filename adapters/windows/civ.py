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
import locale
import os
import re
import shutil
import subprocess
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from core.civ import IMMUNE_ASSETS, Action, Asset, posture_from_dict

DEFAULT_TIMEOUT = 20.0
QUARANTINE_DIR = r'C:\Ops\quarantine\civ'
LOG_DIR = r'C:\Logs\civ'

#: PowerShell 5.1 把 stdout 重定向到管道时，按**控制台输出代码页**写字节（中文系统常见
#: GBK，某些宿主里是 UTF-8）。Python 侧若按进程 locale 去解，两边不一致就会解出 U+FFFD，
#: 让 ``_check_running`` 的 ``失败`` / ``_check_shadows`` 的 ``没有`` 静默失配。
#: 所以命令里先把管道输出钉成 UTF-8（解码端由 :func:`decode_output` 优先按 UTF-8 解），
#: 这样 PowerShell 探针不再依赖宿主控制台代码页 / ``PYTHONUTF8``。
#: 前置语句只有赋值（不产生输出行），原脚本的返回值/输出行原样保留。
#: 顺序有讲究：``[Console]::OutputEncoding`` 必须是**第一条**。``to_commands()`` 会把
#: 参数数组拼成一行交给另一层 PowerShell 重新解析（``web/console.py`` 的「抚」执行路径），
#: 若 ``$ErrorActionPreference`` 在最前面，外层会先把它展开成 ``Continue=Continue`` 塞给
#: 内层 ``-Command``，实测会在 stderr 留下「Continue=Continue 无法识别」的噪音。
PS_UTF8_PREAMBLE = ('[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;'
                    '$ErrorActionPreference="Continue";')

#: UTF-8 解码失败时 Python 放进来的替身字符：出现即说明「两种编码都解不开」。
DECODE_ERROR_CHAR = '\ufffd'

#: 解码失败时写进 ``Asset.evidence`` 的说明（面板显示用，明确「未知」而不是「健康」）。
DECODE_FAILED_HINT = '输出解码失败（U+FFFD）：按未知处理，不当成健康'

#: runner 签名：runner(命令参数列表, 超时秒) → 带 returncode/stdout/stderr 的对象。
#: 两种来源都要照顾：PowerShell 探针（UTF-8）与原生命令（控制台代码页）—— 不要用单一
#: ``encoding`` 硬解：换成 cp936 就轮到 PowerShell 乱码，换成 UTF-8 就轮到
#: ``sc.exe``/``vssadmin`` 这类原生命令乱码，所以必须取字节再按序尝试。
Runner = Callable[[Sequence[str], float], Any]


def _native_encoding() -> str:
    """原生命令写 stdout 时用的代码页：Windows 是 OEM（中文系统 cp936），其余用 locale。"""
    if os.name == 'nt':
        return 'oem'
    return locale.getpreferredencoding(False)


def decode_output(raw: bytes | bytearray | memoryview | str | None) -> str:
    """把子进程的**原始字节**解成文本：按来源、按顺序尝试，不假设单一编码。

    1. ``utf-8``（strict）—— PowerShell 探针已被 :func:`_ps` 的前置声明强制成 UTF-8；
    2. 控制台代码页（``oem``；非 Windows 用 ``locale``）—— ``sc.exe`` / ``vssadmin`` /
       ``netsh`` 等原生命令按控制台代码页写字节（中文系统是 cp936）；
    3. ``utf-8`` + ``replace`` —— 两种编码都解不开的真乱字节，留下 U+FFFD，由
       :func:`_decode_failed` 统一降级为「未知」。

    绝不用 ``errors='ignore'``：那会把乱码吞成空串，比乱码更危险（空串常被判成健康）。
    """
    if raw is None:
        return ''
    if isinstance(raw, str):
        return raw
    data = bytes(raw)
    if not data:
        return ''
    for encoding in ('utf-8', _native_encoding()):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode('utf-8', 'replace')


def default_runner(args: Sequence[str], timeout: float = DEFAULT_TIMEOUT) -> Any:
    """默认执行器：参数数组、``shell=False``、带超时；**取字节后按来源解码**。

    这里刻意**不用** ``text=True``：单一 ``encoding`` 必然解坏一半来源（见模块顶部
    ``decode_output`` 的三段式）。``stdout``/``stderr`` 由 :func:`decode_output` 解码成
    ``str``，调用方（``collect_posture``）拿到的仍然是一个带 ``returncode/stdout/stderr``
    的对象 —— 契约不变。
    """
    proc = subprocess.run(list(args), capture_output=True, timeout=timeout, check=False)
    return subprocess.CompletedProcess(
        getattr(proc, 'args', list(args)),
        proc.returncode,
        decode_output(getattr(proc, 'stdout', b'')),
        decode_output(getattr(proc, 'stderr', b'')),
    )


def _ps(script: str) -> List[str]:
    """构造 PowerShell 命令：先声明管道输出为 UTF-8，再执行原脚本（输出行不被吞掉）。"""
    return ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
            PS_UTF8_PREAMBLE + script]


def _decode_failed(text: str) -> bool:
    """输出里是否出现 U+FFFD：是则「字节 → 文本」已经错位，这段文本不可信。"""
    return DECODE_ERROR_CHAR in (text or '')


# ---------------------------------------------------------------- 只读探针
def _check_running(text: str) -> Optional[bool]:
    if _decode_failed(text):
        return None            # 乱码不可信：宁可「未知」，也不把停服失败读成健康
    t = (text or '').upper()
    if 'RUNNING' in t:
        return True
    if 'STOPPED' in t or 'STOP_PENDING' in t or 'NOT FOUND' in t or '失败' in t:
        return False
    return None


def _check_signature_age(text: str) -> Optional[bool]:
    if _decode_failed(text):
        return None            # 乱码里的数字不可信
    m = re.search(r'(\d+)', text or '')
    if not m:
        return None
    return int(m.group(1)) <= 7  # 7 天内视为新鲜


def _check_shadows(text: str) -> Optional[bool]:
    if _decode_failed(text):
        return None            # 认不出「没有」时不能假设卷影还在
    t = (text or '').lower()
    if not t.strip():
        return None
    if 'no items' in t or '没有' in t or '0 ' in t:
        return False
    return True


#: 「未跟踪」在 ``git status --porcelain`` 行首的标记。
_GIT_UNTRACKED_CODE = '??'
#: evidence 里最多列出的路径条数（其余只保留计数，避免撑爆单行证据）。
_GIT_PATH_SAMPLE = 3


def _git_status_entries(text: str) -> Tuple[List[str], List[str]]:
    """把 ``git status --porcelain`` 输出分成「已跟踪改动」与「未跟踪」两类路径。"""
    tracked: List[str] = []
    untracked: List[str] = []
    for raw in (text or '').splitlines():
        line = raw.rstrip()
        if not line.strip() or line.startswith('##'):
            continue
        code = line[:2]
        path = line[3:].strip() if len(line) > 3 else ''
        entry = path or line.strip()
        if code == _GIT_UNTRACKED_CODE:
            untracked.append(entry)
        else:
            tracked.append(entry)
    return tracked, untracked


def _check_clean_git(text: str) -> Optional[bool]:
    """「已跟踪内容与基线一致 = 健康」；未跟踪的运行期产物**不影响**健康判定。"""
    if _decode_failed(text):
        return None            # 乱码既不能证明干净，也不能证明有改动
    tracked, _untracked = _git_status_entries(text)
    return not tracked


def _git_drift_evidence(text: str) -> str:
    """把两类漂移压成一行情报：``已跟踪改动 N 处 / 未跟踪 M 处``（附前几条路径）。

    未跟踪条目从「健康判据」降级为「情报」：不判失效，但必须**看得见**。
    """
    tracked, untracked = _git_status_entries(text)
    parts = ['已跟踪改动 %d 处 / 未跟踪 %d 处' % (len(tracked), len(untracked))]
    if tracked:
        parts.append('已跟踪：' + '、'.join(tracked[:_GIT_PATH_SAMPLE])
                     + ('…' if len(tracked) > _GIT_PATH_SAMPLE else ''))
    if untracked:
        parts.append('未跟踪：' + '、'.join(untracked[:_GIT_PATH_SAMPLE])
                     + ('…' if len(untracked) > _GIT_PATH_SAMPLE else ''))
    return '；'.join(parts)


# ---------------------------------------------------------------- git 定位（不依赖 PATH）
#: ``git.exe`` 相对安装根目录的标准位置（Windows 版 Git 两套布局都支持）。
_GIT_STANDARD_SUFFIXES = (r'cmd\git.exe', r'bin\git.exe')
#: Git for Windows 安装器写入的注册表键（值名 ``InstallPath``）。
_GIT_REGISTRY_KEY = r'SOFTWARE\GitForWindows'


def _git_standard_roots() -> List[str]:
    """PATH 之外的常见安装根目录（去重、保持优先级）。"""
    roots: List[str] = []
    for env_name in ('ProgramW6432', 'ProgramFiles', 'ProgramFiles(x86)'):
        base = os.environ.get(env_name)
        if base:
            roots.append(os.path.join(base, 'Git'))
    local = os.environ.get('LOCALAPPDATA')
    if local:
        roots.append(os.path.join(local, 'Programs', 'Git'))
    roots.append(r'C:\Tools\Git')   # 本机/部分运维镜像的部署位置

    seen = set()
    out: List[str] = []
    for root in roots:
        key = os.path.normcase(root)
        if key in seen:
            continue
        seen.add(key)
        out.append(root)
    return out


def _git_install_path_from_registry() -> Optional[str]:
    """读 ``HKLM\\SOFTWARE\\GitForWindows`` 的 ``InstallPath``（64/32 位视图都查）。"""
    if os.name != 'nt':
        return None
    try:
        import winreg
    except ImportError:        # 非 Windows 解释器：没有注册表可查
        return None
    access_modes = (winreg.KEY_READ | getattr(winreg, 'KEY_WOW64_64KEY', 0),
                    winreg.KEY_READ | getattr(winreg, 'KEY_WOW64_32KEY', 0))
    for access in access_modes:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _GIT_REGISTRY_KEY, 0,
                                access) as key:
                value, _ = winreg.QueryValueEx(key, 'InstallPath')
        except OSError:        # 键不存在 / 无权限：试下一个视图
            continue
        if value:
            return str(value)
    return None


def _find_git() -> Optional[str]:
    """定位 ``git.exe``：PATH → 标准安装路径 → 注册表；都没有才 ``None``。

    本机 ``git`` 装在 ``C:\\Tools\\Git\\cmd\\git.exe`` 但不在 PATH：只靠 ``shutil.which``
    会把 ``integrity`` 永远判成「未知」。定位到之后再执行原有的只读 ``git status``
    （「干净=健康」口径不变）。
    """
    found = shutil.which('git')
    if found and os.path.isfile(found):
        return found

    for root in _git_standard_roots():
        for suffix in _GIT_STANDARD_SUFFIXES:
            candidate = os.path.join(root, suffix)
            if os.path.isfile(candidate):
                return candidate

    install = _git_install_path_from_registry()
    if install:
        for suffix in _GIT_STANDARD_SUFFIXES:
            candidate = os.path.join(install, suffix)
            if os.path.isfile(candidate):
                return candidate
    return None


def _resolve_git_command(command: Sequence[str]) -> Optional[List[str]]:
    """把探针里的 ``git`` 占位符换成定位到的绝对路径；找不到返回 ``None``。"""
    git = _find_git()
    if not git:
        return None
    return [git] + [str(a) for a in command[1:]]


# ---------------------------------------------------------------- 本地化判据
#: auditpol 的「进程创建」审核子类别 GUID：跨语言恒定，不随系统 UI 语言变化。
#: 用 GUID 查询可避开「子类别名被本地化」与「带空格的名字被拆成两个参数」两个坑。
AUDIT_PROCESS_CREATION_GUID = '{0CCE922B-69AE-11D9-BED3-505054503030}'

#: 审核开关的文本取值：英文 / 简体中文 / 繁体中文。
_AUDIT_NO_AUDITING = ('no auditing', '无审核', '無稽核')
_AUDIT_SUCCESS = ('success', '成功')
_AUDIT_FAILURE = ('failure', '失败', '失敗')


def _parse_audit_setting(text: str) -> Optional[bool]:
    """把 auditpol 的**单个设置值**判成开关（``Success``/``成功``/``No Auditing``/…）。

    ``Success and Failure`` / ``成功和失败`` 含「成功」→ 开启（进程创建有成功审计可看）；
    只开失败审计不算健康：检测进程创建要看成功事件。
    """
    t = (text or '').strip().lower()
    if not t:
        return None
    if any(k in t for k in _AUDIT_NO_AUDITING):
        return False
    if any(k in t for k in _AUDIT_SUCCESS):
        return True
    if any(k in t for k in _AUDIT_FAILURE):
        return False
    return None


def _audit_csv_setting(line: str) -> Optional[bool]:
    """``auditpol ... /r`` 的 CSV 行：取 Inclusion Setting 一列（本地化文本）。"""
    fields = [f.strip() for f in line.split(',')]
    for field in fields[4:]:   # 前四列是机器/范围/子类别/GUID
        value = _parse_audit_setting(field)
        if value is not None:
            return value
    return None


def _audit_ok(text: str) -> Optional[bool]:
    """判「进程创建」审核是否开启：命令按 GUID 查询，输出可中/英、可为 ``/r`` 的 CSV。"""
    if _decode_failed(text):
        return None
    if not text or not text.strip():
        return None
    low = text.lower()
    if 'auditpol' in low and ('用法' in text or 'usage:' in low):
        return None            # 参数写错时只回用法：不能读成「开启」或「关闭」
    for line in text.splitlines():
        if AUDIT_PROCESS_CREATION_GUID.upper() in line.upper():
            return _audit_csv_setting(line)
        value = _parse_audit_setting(line)
        if value is not None:
            return value
    return None


#: 三档防火墙配置文件（``netsh advfirewall show allprofiles state`` 的段标题，中英都认）。
_FIREWALL_PROFILES = ('domain', 'private', 'public')
_FIREWALL_HEADING_PATTERNS = (
    ('domain', re.compile(r'(?i)(domain\s+profile|域\s*配置文件)')),
    ('private', re.compile(r'(?i)(private\s+profile|专用\s*配置文件|私人\s*配置文件)')),
    ('public', re.compile(r'(?i)(public\s+profile|公用\s*配置文件|公共\s*配置文件)')),
)


def _firewall_profile(line: str) -> Optional[str]:
    for name, pattern in _FIREWALL_HEADING_PATTERNS:
        if pattern.search(line):
            return name
    return None


def _parse_switch_value(line: str) -> Optional[bool]:
    """解析「状态」行的开关值：英 ``ON``/``OFF``、中 ``启用``/``关闭``/``禁用``。"""
    t = (line or '').strip()
    if not t:
        return None
    if re.search(r'(?i)\bon\b', t):
        return True
    if re.search(r'(?i)\boff\b', t):
        return False
    if '启用' in t:
        return True
    if '关闭' in t or '禁用' in t:
        return False
    return None


def _check_firewall(text: str) -> Optional[bool]:
    """域/专用/公用三档是否**全部**开启（中英输出都判）。

    判定口径：三档全开 → ``True``；任一档明确关闭 → ``False``；
    缺档位或状态行解析不到 → ``None``（不猜，既不当健康也不当失效）。
    """
    if _decode_failed(text):
        return None
    if not text or not text.strip():
        return None
    values: Dict[str, Optional[bool]] = {}
    current: Optional[str] = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        profile = _firewall_profile(line)
        if profile:
            current = profile
            values.setdefault(profile, None)
            continue
        if current is None:
            continue
        value = _parse_switch_value(line)
        if value is not None and values.get(current) is None:
            values[current] = value

    if any(v is False for v in values.values()):
        return False           # 任一档关闭即不健康，其余档解析不到也不改变结论
    if set(values) != set(_FIREWALL_PROFILES):
        return None            # 三档没认全：不猜
    if any(values[p] is None for p in _FIREWALL_PROFILES):
        return None
    return True


#: asset_id → 探针定义。命令全部只读；``check`` 把 stdout 归约成健康/失效/未知。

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
        'check': _check_firewall,
        'hint': '三档 profile 是否全部开启',
    },
    'audit': {
        # auditpol 不接受带空格的 /subcategory:Process Creation（会被拆成两个参数），
        # 且子类别名随系统 UI 语言变化；改用跨语言恒定的 GUID 查询，再解析输出里的
        # 设置值（Success/成功、No Auditing/无审核 …）。
        'command': ['auditpol', '/get', '/subcategory:' + AUDIT_PROCESS_CREATION_GUID],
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
        # git 不在 PATH 时由 ``resolve`` 换成定位到的绝对路径（标准安装路径/注册表）。
        # **一次** ``git status --porcelain`` 同时拿两类信号：
        #   * 已跟踪改动（X/Y 非 '?'）→ 决定 healthy（有则 False，与原口径一致）；
        #   * 未跟踪（行首 '??'）→ 不影响 healthy，但计数/前几条路径写进 evidence。
        # 运行期产物（如 C:\Ops\server\攻击日报/）不属于「脚本与基线一致」，不应误报为篡改；
        # 但「仓库里多了东西」这件事仍要看得见（降级为情报，不删除信号）。
        # ``--no-optional-locks``：只读探针不刷新索引、不留锁。
        # ``core.quotepath=false``：让 evidence 里的中文路径可读（仍是**一次**调用）。
        'command': ['git', '--no-optional-locks', '-c', 'core.quotepath=false',
                    '-C', r'C:\Ops', 'status', '--porcelain', '--untracked-files=normal'],
        'resolve': _resolve_git_command,
        'missing': '未找到 git（PATH/标准安装路径/注册表均无）：无法比对基线',
        'evidence': _git_drift_evidence,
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
        with open(json_path, encoding='utf-8-sig') as f:
            return posture_from_dict(json.load(f))

    run = runner or default_runner
    out: List[Asset] = []
    for spec in IMMUNE_ASSETS:
        probe = PROBES.get(spec.id)
        if not probe:
            out.append(spec.with_state(None, '无探针'))
            continue
        command = [ops_root if a == r'C:\Ops' else a for a in probe['command']]
        resolve = probe.get('resolve')
        if resolve is not None:
            resolved = resolve(command)
            if resolved is None:
                # 工具本身找不到（如 git 不在 PATH/标准路径/注册表）：未知，不崩。
                out.append(spec.with_state(None, probe.get('missing', '探针不可用')))
                continue
            command = resolved
        try:
            res = run(command, DEFAULT_TIMEOUT)
            text = (getattr(res, 'stdout', '') or '') + (getattr(res, 'stderr', '') or '')
            if _decode_failed(text):
                # 解码坏了只等于「没测到」：文本不可信 → 未知（None），绝不能判健康。
                # 这条兜底对 lambda 形式的 check（av-realtime/firewall/audit/log）同样生效。
                healthy = None
                evidence = [DECODE_FAILED_HINT]
            else:
                healthy = probe['check'](text)
                builder = probe.get('evidence')
                if builder is not None:
                    # 某些探针的「情报」比原始输出更有用（如 git 的已跟踪/未跟踪计数）
                    evidence = [builder(text)]
                else:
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
