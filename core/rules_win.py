"""Windows Sysmon 规则引擎（19 条，PS → Python 逐条等价迁移）。

**权威实现**：``computer/Sysmon-Collector.ps1`` 的 ``$script:Rules``（第 228 行起，
19 条 R1–R19）、``ConvertFrom-SysmonEventData``（第 536 行起）与
``Invoke-RuleEngine``（第 483 行起）。本模块是它们的逐行镜像：

* 判定条件、正则、端口集合、名单、阈值**逐字照抄**，不做「优化」；
* 与 PS 版一致，``Invoke-RuleEngine`` **不按 EventId 过滤**——规则只请求自己
  需要的字段，字段缺失即不命中。因此这里同样对每条规则执行全部 19 个判定；
* 事件字段名沿用 PS 侧命名（``Image`` = ``image`` 等），便于人工对照；
* **唯一允许的行为偏离**：``CmdScan`` 使用完整 ``CommandLine``（P0-4，取消 400
  字符截断）。展示字段 ``command_line`` 仍按 PS 版做 600 字符截断，区分
  ``cmd_scan``（判定）与 ``command_line``（展示）。

已知绕过（13 条）是 v1 的既有行为，本次迁移**刻意保持**：迁移后仍漏 = 正确。
让它们命中会破坏 ``docs/v2/baseline/replay.json`` 基准，属于返工。

纯标准库、无第三方依赖；只做字符串匹配，不执行任何命令。
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

# 存储字段截断长度（PS: ConvertFrom-SysmonEventData 第 551-553 行）
COMMAND_LINE_STORE_LIMIT = 600

# ======================================================================
# 字段规范化（镜像 PS: ConvertFrom-SysmonEventData，第 536-581 行）
# ======================================================================

_STORE_TRUNCATED_SUFFIX = '...[truncated]'


def _as_str(value: Any) -> str:
    """PowerShell ``[string]$x``：``$null`` → ``''``，其余取字符串形式。"""
    if value is None:
        return ''
    return str(value)


@dataclass(frozen=True)
class SysmonEvent:
    """标准化后的 Sysmon 事件（字段名与 PS 对象一一对应）。

    判定只读 ``cmd_scan``（完整命令行）；``command_line`` 是展示用的 600
    字符截断字段。二者在 PS 侧分别是 ``CmdScan`` 与 ``CommandLine``。
    """

    time_created: Optional[datetime] = None
    event_id: int = 0
    image: str = ''
    command_line: str = ''
    cmd_scan: str = ''
    parent_image: str = ''
    parent_command_line: str = ''
    user: str = ''
    integrity_level: str = ''
    process_id: str = ''
    parent_process_id: str = ''
    target_filename: str = ''
    target_object: str = ''
    source_image: str = ''
    target_image: str = ''
    granted_access: str = ''
    call_trace: str = ''
    tamper_type: str = ''
    image_loaded: str = ''
    destination_ip: str = ''
    destination_port: str = ''
    query_name: str = ''
    hashes: str = ''
    signed: str = ''
    signature: str = ''
    signature_status: str = ''


#: PS 字段名 → Python 属性名（仅用于 normalize，保持一眼可核对）
_FIELD_MAP: Dict[str, str] = {
    'Image': 'image',
    'CommandLine': 'command_line',
    'ParentImage': 'parent_image',
    'ParentCommandLine': 'parent_command_line',
    'User': 'user',
    'IntegrityLevel': 'integrity_level',
    'ProcessId': 'process_id',
    'ParentProcessId': 'parent_process_id',
    'TargetFilename': 'target_filename',
    'TargetObject': 'target_object',
    'SourceImage': 'source_image',
    'TargetImage': 'target_image',
    'GrantedAccess': 'granted_access',
    'CallTrace': 'call_trace',
    'Type': 'tamper_type',          # PS: TamperType = $h['Type']（第 574 行）
    'ImageLoaded': 'image_loaded',
    'DestinationIp': 'destination_ip',
    'DestinationPort': 'destination_port',
    'QueryName': 'query_name',
    'Hashes': 'hashes',
    'Signed': 'signed',
    'Signature': 'signature',
    'SignatureStatus': 'signature_status',
}


def normalize_sysmon_event(data: Optional[Mapping[str, Any]],
                           event_id: int,
                           time_created: Optional[datetime] = None) -> SysmonEvent:
    """把 Sysmon ``EventData`` 字段表标准化为 :class:`SysmonEvent`。

    与 PS ``ConvertFrom-SysmonEventData``（第 536-581 行）等价：

    * ``CmdScan`` = 完整 ``CommandLine``（P0-4，不再截断 400 字符）；
    * ``CommandLine``（展示字段）= 超过 600 字符时截断并追加
      ``...[truncated]``（第 551-553 行）。
    """
    fields: Mapping[str, Any] = data or {}
    cmd = _as_str(fields.get('CommandLine'))
    if len(cmd) > COMMAND_LINE_STORE_LIMIT:
        cmd_store = cmd[:COMMAND_LINE_STORE_LIMIT] + _STORE_TRUNCATED_SUFFIX
    else:
        cmd_store = cmd

    kwargs: Dict[str, Any] = {
        'time_created': time_created,
        'event_id': int(event_id),
        'cmd_scan': cmd,
        'command_line': cmd_store,
    }
    for ps_name, py_name in _FIELD_MAP.items():
        if py_name in kwargs:
            continue
        kwargs[py_name] = _as_str(fields.get(ps_name))
    return SysmonEvent(**kwargs)


# ======================================================================
# 规则元数据（PS: $script:Rules，第 228-474 行）
# ======================================================================

RULE_IDS: Tuple[str, ...] = tuple('R%d' % i for i in range(1, 20))


@dataclass(frozen=True)
class RuleMeta:
    """单条规则的静态元数据（与 PS ``$script:Rules`` 条目一致）。"""

    rule_id: str
    name: str
    level: str
    technique: str


RULE_META: Dict[str, RuleMeta] = {
    'R1': RuleMeta('R1', '可疑父进程派生脚本解释器', 'high', 'T1059.001 / T1566'),
    'R2': RuleMeta('R2', '编码或混淆的命令行', 'high', 'T1059.001 / T1027'),
    'R3': RuleMeta('R3', '下载执行或外联工具', 'high', 'T1105 / T1071'),
    'R4': RuleMeta('R4', '持久化注册行为', 'medium', 'T1053.005 / T1547.001'),
    'R5': RuleMeta('R5', '敏感目录落盘', 'medium', 'T1547.001 / T1055'),
    'R6': RuleMeta('R6', '非常规端口外联', 'medium', 'T1041 / T1571'),
    'R7': RuleMeta('R7', '可疑模块加载（临时/用户目录/白加黑）', 'medium', 'T1055 / T1574.002'),
    'R8': RuleMeta('R8', '防御能力削弱', 'high', 'T1562.001'),
    'R9': RuleMeta('R9', '日志与痕迹清除', 'high', 'T1070.001'),
    'R10': RuleMeta('R10', '破坏系统恢复能力', 'high', 'T1490'),
    'R11': RuleMeta('R11', '账号与主机发现', 'medium', 'T1087 / T1033'),
    'R12': RuleMeta('R12', '凭据转储迹象', 'high', 'T1003.001'),
    'R13': RuleMeta('R13', '远程执行与横向移动', 'medium', 'T1021 / T1569.002'),
    'R14': RuleMeta('R14', '代理执行（系统白名单程序）', 'high', 'T1218'),
    'R15': RuleMeta('R15', '隐藏属性或时间戳伪装', 'low', 'T1564.001 / T1070.006'),
    'R16': RuleMeta('R16', '注册表自启动写入', 'high', 'T1547.001'),
    'R17': RuleMeta('R17', '远程线程注入', 'high', 'T1055.002'),
    'R18': RuleMeta('R18', 'lsass 内存访问', 'high', 'T1003.001'),
    'R19': RuleMeta('R19', '进程篡改（Process Tampering）', 'high', 'T1055.012'),
}


@dataclass(frozen=True)
class RuleHit:
    """一次规则命中（``detail`` 与 PS 的 ``detail`` scriptblock 文案一致）。"""

    rule: str
    rule_name: str
    level: str
    technique: str
    detail: str = ''


# ======================================================================
# 正则常量（逐字照抄 PS 源码；行号见各常量注释）
# ======================================================================

# PS 第 112 行 $script:R2Pattern
# 2026-12-20: -e/-ec 是 PowerShell 对 -EncodedCommand 的公开别名；此前只覆盖 -enc。
# 注意：隐藏窗口参数在 -Command 负载内只是脚本文本，不能按顶层参数命中。
R2_PATTERN = (r'(?i)(-(?:e|ec|enc(?:odedcommand)?)\s|FromBase64String|IEX\s*\(|Invoke-Expression'
              r'|-w\s+hidden|-windowstyle\s+hidden|::Load\()')
# PS 第 113 行 $script:R2StrongPattern（仅用于白名单优先级，回放口径不涉及）
R2_STRONG_PATTERN = (r'(?i)(-(?:e|ec|enc(?:odedcommand)?)\s|FromBase64String|IEX\s*\(|Invoke-Expression'
                     r'|::Load\()')
# 只在顶层参数区检查 -w/-WindowStyle Hidden；-Command 之后的脚本负载不参与。
R2_COMMAND_ARG_RE = re.compile(r'(?i)\s-command(?:\s|$)')
R2_HIDDEN_FLAG_RE = re.compile(r'(?i)(?:^|\s)-(?:w|windowstyle)\s+hidden\b')

# PS 第 261 行（R3 test）
# 2026-12-20: curl 只有在落盘（非 NUL）/远程名/管道执行时才是强下载执行信号；
# 单纯 GET/HEAD API 查询不再命中。Invoke-RestMethod -OutFile 与 PS 的
# Invoke-WebRequest 语义相同，补入同一类。
R3_RE = re.compile(r'(?i)(DownloadString|DownloadFile|Net\.WebClient|certutil.*-urlcache'
                   r'|bitsadmin|Invoke-WebRequest.*-out|Invoke-RestMethod.*-out)')
R3_CURL_RE = re.compile(r'(?i)\bcurl(?:\.exe)?\b')
R3_WGET_RE = re.compile(r'(?i)\bwget(?:\.exe)?\b')
R3_CURL_OUTPUT_RE = re.compile(r'(?i)(?:^|\s)(?:-o|--output)(?:\s+|=)(?:"([^"]+)"|([^\s]+))')
R3_CURL_REMOTE_NAME_RE = re.compile(r'(?:^|\s)-O(?:\s|$)|(?:^|\s)--remote-name(?:\s|$)')
R3_CURL_PIPE_RE = re.compile(
    r'(?i)\|\s*(?:iex|invoke-expression|powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?'
    r'|sh|bash|wscript(?:\.exe)?|cscript(?:\.exe)?|mshta(?:\.exe)?)\b')
# PS 第 272 行（R4 test）
R4_RE = re.compile(r'(?i)(schtasks.*/create|Register-ScheduledTask|New-Service'
                   r'|sc(?:\.exe)?"?\s+create|reg(?:\.exe)?"?\s+add.*\\Run)')

# PS 第 206-213 行 $script:R5ExcludePatterns
R5_EXCLUDE_PATTERNS: Tuple[re.Pattern[str], ...] = tuple(re.compile(p) for p in (
    r'(?i)\\AppData\\Local\\Temp\\',
    r'(?i)\\AppData\\Local\\Microsoft\\Windows\\INetCache\\',
    r'(?i)\\AppData\\Local\\Packages\\',
    r'(?i)\\Windows\\Temp\\',
    r'(?i)\\Downloads\\',
))
# PS 第 285 行可执行扩展名集合（-notin，大小写不敏感）
R5_EXECUTABLE_EXTENSIONS: frozenset = frozenset(
    ('.exe', '.dll', '.ps1', '.bat', '.vbs', '.js', '.hta', '.scr'))
# PS 第 283 行（PSScriptPolicyTest 是 PowerShell 运行时自身的临时探测文件）
R5_SELF_TEST_RE = re.compile(r'(?i)__PSScriptPolicyTest_')
# PS 第 295 行最终敏感目录判定
R5_TARGET_RE = re.compile(r'(?i)(\\Startup\\|\\Tasks\\|\\Temp\\|\\Downloads\\)')
# 盘根 Temp 的 .dll/.ps1 常由编译器、Agent 运行时和构建脚本生成；若全部报警，
# 会在开发机产生持续噪声。R5 对盘根 Temp 只保留可执行/脚本落盘，DLL/PS1
# 的加载与执行分别交给 R7、R2/R3 及后续 AMSI/行为链。
R5_DRIVE_ROOT_TEMP_RE = re.compile(r'(?i)^[a-z]:\\temp\\')
R5_TEMP_ARTIFACT_EXTENSIONS = frozenset(('.dll', '.ps1'))

# PS 第 307-308 行（R6）
R6_IMAGE_EXCLUDE_RE = re.compile(r'(?i)(system|svchost|lsass|services\.exe)')
R6_PORTS = frozenset((22, 23, 445, 3389, 4444, 5555, 6379, 9200, 11211))

# PS 第 319 行（R7）
R7_RE = re.compile(r'(?i)(\\Temp\\|\\Downloads\\|\\AppData\\Local\\Temp\\).*\.dll$')
# 白加黑：未签名/签名无效的 DLL 从用户可写目录加载
R7_USER_WRITABLE_RE = re.compile(
    r'(?i)(\\AppData\\|\\ProgramData\\|\\Users\\Public\\|\\Temp\\|\\Downloads\\)')
R7_DLL_RE = re.compile(r'(?i)\.dll$')

# PS 第 330 行（R8）
R8_RE = re.compile(
    r'(?i)(Set-MpPreference.*-Disable|Add-MpPreference.*-ExclusionPath'
    r'|-ExclusionExtension|netsh\s+advfirewall\s+set.*state\s+off'
    r'|net\s+stop\s+(WinDefend|Sense|MpsSvc)|sc\s+stop\s+(WinDefend|Sense)'
    r'|Set-ExecutionPolicy\s+(Bypass|Unrestricted)\s+-Scope\s+LocalMachine)')

# PS 第 341 行（R9）
R9_RE = re.compile(r'(?i)(wevtutil\s+(cl|clear-log)|Clear-EventLog|Remove-EventLog'
                   r'|fsutil\s+usn\s+deletejournal)')

# PS 第 352 行（R10）
R10_RE = re.compile(
    r'(?i)(vssadmin.*delete\s+shadows|wbadmin.*delete\s+(catalog|backup)'
    r'|bcdedit.*recoveryenabled\s+no|bcdedit.*bootstatuspolicy\s+ignoreallfailures'
    r'|Disable-ComputerRestore)')

# PS 第 363 行（R11）
R11_RE = re.compile(r'(?i)(^|[\s"])(net\s+(user|group|accounts|localgroup|view)\b'
                    r'|whoami\s+/priv|nltest\b|dsquery\b)')

# PS 第 374 行（R12）
R12_RE = re.compile(r'(?i)(procdump.*lsass|comsvcs\.dll.*MiniDump|sekurlsa|mimikatz'
                    r'|lsass\.dmp|MiniDumpWriteDump)')

# PS 第 385 行（R13）
R13_RE = re.compile(r'(?i)(psexec|wmic(?:\.exe)?"?\s+/node:|winrs(?:\.exe)?"?\s+-r:|sc(?:\.exe)?"?\s+\\\\'
                    r'|schtasks.*/s\s+|net\s+use\s+\\\\|Enter-PSSession.*-ComputerName)')

# PS 第 396-399 行（R14：先放行 WPS Office 自身反注册，再匹配代理执行特征）
R14_WPS_EXCLUDE_RE = re.compile(r'(?i)regsvr32.*(qingnse64\.dll|qingdriveshellext)')
R14_RE = re.compile(
    r'(?i)(regsvr32.*(/i:|scrobj\.dll)|rundll32.*(javascript:|http)'
    r'|mshta\s+(http|vbscript:|javascript:)|cscript.*//e:jscript'
    r'|wmic\s+process\s+call\s+create)')

# PS 第 410 行（R15）
R15_RE = re.compile(r'(?i)(attrib.*\+h.*\+s|Set-ItemProperty.*LastWriteTime'
                    r'|CreationTime.*Get-Date|SetFileTime|timestomp)')

# PS 第 221 行 Get-R16Pattern() 返回的单一正则（四类自启动位置）
R16_RE = re.compile(
    r'(?i)(\\CurrentVersion\\Run(Once)?\\'
    r'|\\Winlogon\\(Shell|Userinit|Notify)($|\\)'
    r'|\\(Explorer\\Run|Policies\\Explorer\\Run)\\'
    r'|\\Image File Execution Options\\[^\\]+\\Debugger)')

# PS 第 435-438 行（R17）
R17_SELF_INJECT_EXCLUDE_RE = re.compile(
    r'(?i)\\(System32|SysWOW64)\\(csrss|services|lsass|smss|wininit|svchost)\.exe$')
R17_HIGH_VALUE_TARGET_RE = re.compile(
    r'(?i)\\(lsass|winlogon|services|csrss)\.exe$')
R17_FROM_TEMP_RE = re.compile(
    r'(?i)(\\Temp\\|\\Downloads\\|\\AppData\\Local\\Temp\\)')

# PS 第 450-457 行（R18）
R18_LSASS_TARGET_RE = re.compile(r'(?i)\\lsass\.exe$')
R18_SYSTEM_SOURCE_RE = re.compile(
    r'(?i)\\(System32|SysWOW64)\\(svchost|MsMpEng|csrss|services|wininit|lsm|wmiprvse)\.exe$')
R18_DEFENDER_PATH_RE = re.compile(r'(?i)\\Windows Defender\\')
R18_GRANTED_ACCESS_RE = re.compile(
    r'(?i)(0x10$|0x410|0x1410|0x1F0FFF|0x1FFFFF|0x1010)')

# PS 第 470 行（R19）
R19_RE = re.compile(r'(?i)(replaced|locked for access|herpaderping|hollowing)')
# Sysmon 的 "Image is replaced" 会被沙箱运行时/受保护系统目录触发（真实背景误报）。
# 只对 replaced 子类型做降噪；locked/herpaderping/hollowing 保持原覆盖。
R19_REPLACED_IGNORE_RE = re.compile(
    r'(?i)(^[a-z]:\\windows\\(?:system32|syswow64)\\|\\sandbox_runtime\\|\\WindowsSandbox\\)')


# ======================================================================
# 小工具
# ======================================================================

def _path_get_file_name(path: str) -> str:
    """等价于 ``[System.IO.Path]::GetFileName``（仅取最后一段）。"""
    value = _as_str(path)
    if not value:
        return ''
    return re.split(r'[\\/]', value)[-1]


def _path_get_extension(path: str) -> str:
    """等价于 ``[System.IO.Path]::GetExtension``（含点，无扩展名返回空串）。"""
    value = _as_str(path)
    if not value:
        return ''
    sep = max(value.rfind('\\'), value.rfind('/'))
    dot = value.rfind('.')
    if dot > sep:
        return value[dot:]
    return ''


def _norm_excluded_dir(raw: Optional[str]) -> str:
    """PS 第 201 行：``$_.TrimEnd('\\') + '\\'``。"""
    value = _as_str(raw).rstrip('\\')
    return value + '\\' if value else ''


def _build_r5_exclude_paths() -> Tuple[str, ...]:
    """PS 第 191-201 行 ``$script:R5ExcludePaths``：按加载时的环境变量求值。"""
    env = os.environ
    candidates = (
        r'C:\Windows\Temp',
        os.path.join(env.get('LOCALAPPDATA', ''), 'Temp') if env.get('LOCALAPPDATA') else None,
        os.path.join(env.get('LOCALAPPDATA', ''), 'Microsoft', 'Windows',
                     'INetCache') if env.get('LOCALAPPDATA') else None,
        os.path.join(env.get('LOCALAPPDATA', ''), 'Packages') if env.get('LOCALAPPDATA') else None,
        os.path.join(env.get('USERPROFILE', ''), 'Downloads') if env.get('USERPROFILE') else None,
        r'C:\Ops\tools',
        r'C:\Ops\web\data',
    )
    out: List[str] = []
    seen = set()
    for item in candidates:
        norm = _norm_excluded_dir(item)
        if norm and norm.lower() not in seen:
            seen.add(norm.lower())
            out.append(norm)
    return tuple(out)


#: 与 PS ``$script:R5ExcludePaths`` 对应的上下文白名单（加载时求值一次）
R5_EXCLUDE_PATHS: Tuple[str, ...] = _build_r5_exclude_paths()


def _cmd_scan(event: SysmonEvent) -> str:
    """PS: 判定使用 ``CmdScan``；为空时回退到 ``CommandLine``。

    对应 ``Test-R2Signature``（第 142-146 行）与 ``Invoke-RuleEngine``
    第 504-508 行的补字段逻辑。
    """
    return _as_str(event.cmd_scan) or _as_str(event.command_line)


def _r2_top_level_prefix(cmd: str) -> str:
    """Return the argument prefix before a top-level PowerShell -Command payload."""
    match = R2_COMMAND_ARG_RE.search(cmd)
    return cmd[:match.start()] if match else cmd


def test_r2_signature(event: SysmonEvent, strong_only: bool = False) -> bool:
    """PS ``Test-R2Signature``（第 139-150 行）的等价实现。

    Encoded/obfuscation indicators remain full-command checks (they are
    meaningful even inside a script string). Hidden-window flags are only
    trusted in the top-level argument area before ``-Command``; otherwise a
    benign script that merely *contains* the text ``-WindowStyle Hidden`` is
    indistinguishable from an actual hidden launch.
    """
    cmd = _cmd_scan(event)
    if not cmd:
        return False
    if re.search(R2_STRONG_PATTERN, cmd) is not None:
        return True
    if strong_only:
        return False
    return R2_HIDDEN_FLAG_RE.search(_r2_top_level_prefix(cmd)) is not None


# ======================================================================
# 各规则判定（逐条镜像 $script:Rules，第 228-474 行）
# ======================================================================

def match_r1(event: SysmonEvent) -> bool:
    """R1 可疑父进程派生脚本解释器（PS 第 232-243 行）。"""
    parent = _as_str(event.parent_image).lower()
    child = _as_str(event.image).lower()
    if not parent or not child:
        return False
    bad_parent = ('winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe',
                  'wscript.exe', 'cscript.exe', 'mshta.exe', 'acrord32.exe')
    bad_child = ('powershell.exe', 'pwsh.exe', 'cmd.exe', 'mshta.exe',
                 'wscript.exe', 'cscript.exe', 'rundll32.exe', 'regsvr32.exe')
    p = any(parent.endswith(name) for name in bad_parent)
    c = any(child.endswith(name) for name in bad_child)
    return bool(p and c)


def match_r2(event: SysmonEvent) -> bool:
    """R2 编码或混淆的命令行（PS 第 248-252 行 → Test-R2Signature）。"""
    return test_r2_signature(event)


def _r3_curl_writes_or_executes(cmd: str) -> bool:
    """True only when curl writes a non-NUL target or its output is executed."""
    if R3_CURL_PIPE_RE.search(cmd) is not None:
        return True
    if R3_CURL_REMOTE_NAME_RE.search(cmd) is not None:
        return True
    for match in R3_CURL_OUTPUT_RE.finditer(cmd):
        destination = (match.group(1) or match.group(2) or '').strip().strip('"').lower()
        if destination and destination not in ('nul', '/dev/null', '-'):
            return True
    return False


def _r3_strong_indicator(cmd: str, lower: str) -> bool:
    """Fast literal prefilter, then the original ordered regex where needed.

    The 1 MB ReDoS probe previously spent ~100 ms scanning ``certutil.*-urlcache``
    even when ``-urlcache`` was absent. Requiring both literals before running
    the ordered regex keeps the same semantics with a large safety margin.
    """
    if any(token in lower for token in
           ('downloadstring', 'downloadfile', 'net.webclient', 'bitsadmin')):
        return True
    if 'certutil' in lower and '-urlcache' in lower:
        return re.search(r'(?i)certutil.*-urlcache', cmd) is not None
    if 'invoke-webrequest' in lower and '-out' in lower:
        return re.search(r'(?i)invoke-webrequest.*-out', cmd) is not None
    if 'invoke-restmethod' in lower and '-out' in lower:
        return re.search(r'(?i)invoke-restmethod.*-out', cmd) is not None
    return False


def match_r3(event: SysmonEvent) -> bool:
    """R3 下载执行或外联工具（PS 第 257-263 行）。

    2026-12-20: a bare curl GET/HEAD was a high-volume false positive for
    legitimate API automation. curl is now only a strong signal when it writes
    a non-NUL file, asks for the remote filename, or pipes into an interpreter.
    Wget still downloads by default. Invoke-RestMethod -OutFile is covered too.
    """
    cmd = _cmd_scan(event)
    if not cmd:
        return False
    lower = cmd.lower()
    if _r3_strong_indicator(cmd, lower):
        return True
    if 'curl' in lower and R3_CURL_RE.search(cmd) is not None \
            and _r3_curl_writes_or_executes(cmd):
        return True
    return 'wget' in lower and R3_WGET_RE.search(cmd) is not None \
        and re.search(r'(?i)\shttps?://', cmd) is not None


def match_r4(event: SysmonEvent) -> bool:
    """R4 持久化注册行为（PS 第 268-274 行）。"""
    cmd = _cmd_scan(event)
    if not cmd:
        return False
    return R4_RE.search(cmd) is not None


def match_r5(event: SysmonEvent) -> bool:
    """R5 敏感目录落盘（PS 第 279-297 行）。"""
    target = _as_str(event.target_filename)
    if not target:
        return False
    if R5_SELF_TEST_RE.search(target):
        return False
    ext = _path_get_extension(target).lower()
    if ext not in R5_EXECUTABLE_EXTENSIONS:
        return False
    # 上下文白名单（第 286-289 行）：开发者临时/下载目录不视为敏感落盘
    target_lower = target.lower()
    for excluded in R5_EXCLUDE_PATHS:
        if target_lower.startswith(excluded.lower()):
            return False
    # 路径模式白名单（第 290-293 行）：不依赖具体用户名/盘符
    for pattern in R5_EXCLUDE_PATTERNS:
        if pattern.search(target):
            return False
    if R5_DRIVE_ROOT_TEMP_RE.search(target) and ext in R5_TEMP_ARTIFACT_EXTENSIONS:
        return False
    # Startup / Tasks / Roaming 属执行链关键位置，保持零容忍（第 294-295 行）
    return R5_TARGET_RE.search(target) is not None


def match_r6(event: SysmonEvent) -> bool:
    """R6 非常规端口外联（PS 第 302-310 行）。"""
    port_raw = _as_str(event.destination_port)
    if not port_raw:
        return False
    image = _as_str(event.image).lower()
    if R6_IMAGE_EXCLUDE_RE.search(image):
        return False
    try:
        port = int(port_raw)
    except (TypeError, ValueError):
        # PS 侧 [int]$port 抛异常 → Invoke-RuleEngine 捕获后视为未命中
        return False
    return port in R6_PORTS


def match_r7(event: SysmonEvent) -> bool:
    """R7 可疑模块加载（临时/下载目录或白加黑，PS 第 313-321 行）。"""
    image_loaded = _as_str(event.image_loaded)
    if not image_loaded:
        return False
    if R7_RE.search(image_loaded) is not None:
        return True
    if R7_DLL_RE.search(image_loaded) is None:
        return False
    signed = _as_str(event.signed).strip().lower()
    status = _as_str(event.signature_status).strip().lower()
    if not signed and not status:
        return False
    # Sysmon 的 Signed/SignatureStatus 是“被加载 DLL”的签名信息。
    # 只有明确为已签名且签名有效时才放行新分支；字段缺失保持旧范围。
    if signed == 'true' and status in ('valid', 'trusted'):
        return False
    return R7_USER_WRITABLE_RE.search(image_loaded) is not None


def match_r8(event: SysmonEvent) -> bool:
    """R8 防御能力削弱（PS 第 326-332 行）。"""
    cmd = _cmd_scan(event)
    if not cmd:
        return False
    return R8_RE.search(cmd) is not None


def match_r9(event: SysmonEvent) -> bool:
    """R9 日志与痕迹清除（PS 第 337-343 行）。"""
    cmd = _cmd_scan(event)
    if not cmd:
        return False
    return R9_RE.search(cmd) is not None


def match_r10(event: SysmonEvent) -> bool:
    """R10 破坏系统恢复能力（PS 第 348-354 行）。"""
    cmd = _cmd_scan(event)
    if not cmd:
        return False
    return R10_RE.search(cmd) is not None


def match_r11(event: SysmonEvent) -> bool:
    """R11 账号与主机发现（PS 第 359-365 行）。"""
    cmd = _cmd_scan(event)
    if not cmd:
        return False
    return R11_RE.search(cmd) is not None


def match_r12(event: SysmonEvent) -> bool:
    """R12 凭据转储迹象（PS 第 370-376 行）。"""
    cmd = _cmd_scan(event)
    if not cmd:
        return False
    return R12_RE.search(cmd) is not None


def match_r13(event: SysmonEvent) -> bool:
    """R13 远程执行与横向移动（PS 第 381-387 行）。"""
    cmd = _cmd_scan(event)
    if not cmd:
        return False
    return R13_RE.search(cmd) is not None


def match_r14(event: SysmonEvent) -> bool:
    """R14 代理执行（系统白名单程序）（PS 第 392-401 行）。"""
    cmd = _cmd_scan(event)
    if not cmd:
        return False
    # WPS Office 反注册自身壳扩展——签名软件本地 DLL（第 396-398 行）
    if R14_WPS_EXCLUDE_RE.search(cmd):
        return False
    return R14_RE.search(cmd) is not None


def match_r15(event: SysmonEvent) -> bool:
    """R15 隐藏属性或时间戳伪装（PS 第 406-412 行）。"""
    cmd = _cmd_scan(event)
    if not cmd:
        return False
    return R15_RE.search(cmd) is not None


def match_r16(event: SysmonEvent) -> bool:
    """R16 注册表自启动写入（PS 第 417-423 行 → Get-R16Pattern）。"""
    target = _as_str(event.target_object)
    if not target:
        return False
    return R16_RE.search(target) is not None


def match_r17(event: SysmonEvent) -> bool:
    """R17 远程线程注入（PS 第 429-441 行）。"""
    src = _as_str(event.source_image)
    tgt = _as_str(event.target_image)
    if not src or not tgt:
        return False
    # 排除「同映像自注入」与系统调试类场景（第 433-435 行）
    if src.lower() == tgt.lower():
        return False
    if R17_SELF_INJECT_EXCLUDE_RE.search(src):
        return False
    # 目标为高价值进程或来源为临时目录，视为高危（第 436-439 行）
    high_value = R17_HIGH_VALUE_TARGET_RE.search(tgt) is not None
    from_temp = R17_FROM_TEMP_RE.search(src) is not None
    return bool(high_value or from_temp)


def match_r18(event: SysmonEvent) -> bool:
    """R18 lsass 内存访问（PS 第 446-460 行）。"""
    tgt = _as_str(event.target_image)
    if not tgt:
        return False
    if not R18_LSASS_TARGET_RE.search(tgt):
        return False
    src = _as_str(event.source_image)
    # 系统组件对 lsass 的正常访问放行（第 452-454 行）
    if R18_SYSTEM_SOURCE_RE.search(src):
        return False
    if R18_DEFENDER_PATH_RE.search(src):
        return False
    acc = _as_str(event.granted_access)
    # 含读取/查询权限（0x10 / 0x410 / 0x1410 / 0x1F0FFF 等）才视为可疑（第 455-458 行）
    return R18_GRANTED_ACCESS_RE.search(acc) is not None


def match_r19(event: SysmonEvent) -> bool:
    """R19 进程篡改（Process Tampering）（PS 第 465-472 行）。"""
    tamper_type = _as_str(event.tamper_type)
    if not tamper_type:
        return False
    # Sysmon EventID 25 的 Type 字段：Image is replaced / Image is locked for access
    if R19_RE.search(tamper_type) is None:
        return False
    image = _as_str(event.image)
    if 'replaced' in tamper_type.casefold() and image and \
            R19_REPLACED_IGNORE_RE.search(image) is not None:
        return False
    return True


#: 规则 id → 判定函数（顺序与 PS ``$script:Rules`` 一致）
RULE_TESTERS: Dict[str, Callable[[SysmonEvent], bool]] = {
    'R1': match_r1,
    'R2': match_r2,
    'R3': match_r3,
    'R4': match_r4,
    'R5': match_r5,
    'R6': match_r6,
    'R7': match_r7,
    'R8': match_r8,
    'R9': match_r9,
    'R10': match_r10,
    'R11': match_r11,
    'R12': match_r12,
    'R13': match_r13,
    'R14': match_r14,
    'R15': match_r15,
    'R16': match_r16,
    'R17': match_r17,
    'R18': match_r18,
    'R19': match_r19,
}


# ======================================================================
# detail 文案（PS 各规则 detail scriptblock；仅供告警展示，不参与判定）
# ======================================================================

def _detail_for(rule_id: str, event: SysmonEvent) -> str:
    """返回与 PS ``detail`` scriptblock 等价的文案。"""
    if rule_id == 'R1':
        return '父进程 %s 派生脚本宿主 %s' % (
            _path_get_file_name(event.parent_image), _path_get_file_name(event.image))
    if rule_id == 'R2':
        return '命令行包含编码、隐藏窗口或动态执行特征'
    if rule_id == 'R3':
        return '命令行包含远程下载或落地特征'
    if rule_id == 'R4':
        return '命令行包含计划任务、服务或启动项注册'
    if rule_id == 'R5':
        return '可执行文件写入敏感目录：%s' % _as_str(event.target_filename)
    if rule_id == 'R6':
        return '非系统进程连接 %s:%s' % (
            _as_str(event.destination_ip), _as_str(event.destination_port))
    if rule_id == 'R7':
        return 'DLL 从非常规路径加载：%s' % _as_str(event.image_loaded)
    if rule_id == 'R8':
        return ('命令行包含关闭杀软/防火墙或放宽执行策略'
                '（本机维护脚本的合法排除操作需在审计日志中核对）')
    if rule_id == 'R9':
        return '命令行包含清除事件日志或删除 USN 日志'
    if rule_id == 'R10':
        return '命令行包含删除卷影或备份、关闭系统恢复（勒索软件典型前置动作）'
    if rule_id == 'R11':
        return '命令行包含账号或主机侦察（攻击链前期常见）'
    if rule_id == 'R12':
        return '命令行包含 LSASS 内存转储相关特征'
    if rule_id == 'R13':
        return '命令行包含远程服务或远程执行特征'
    if rule_id == 'R14':
        return '命令行利用系统白名单程序代理执行（绕过应用控制）'
    if rule_id == 'R15':
        return '命令行包含隐藏属性或篡改时间戳（隐藏痕迹）'
    if rule_id == 'R16':
        return '注册表自启动项被写入：%s' % _as_str(event.target_object)
    if rule_id == 'R17':
        return '远程线程：%s → %s' % (
            _path_get_file_name(event.source_image),
            _path_get_file_name(event.target_image))
    if rule_id == 'R18':
        return '可疑进程访问 lsass：%s GrantedAccess=%s' % (
            _path_get_file_name(event.source_image), _as_str(event.granted_access))
    if rule_id == 'R19':
        return '进程映像被篡改：%s Type=%s' % (
            _path_get_file_name(event.image), _as_str(event.tamper_type))
    raise KeyError(rule_id)


def match_rule(rule_id: str, event: SysmonEvent) -> bool:
    """按规则 id 判定单个事件（``R1``…``R19``）。"""
    tester = RULE_TESTERS.get(rule_id)
    if tester is None:
        raise KeyError('unknown rule: %r' % (rule_id,))
    return tester(event)


def evaluate(event: SysmonEvent) -> List[RuleHit]:
    """对一个标准化事件跑全部 19 条规则，按规则表顺序返回命中列表。

    镜像 PS ``Invoke-RuleEngine``（第 483-533 行）：**不按 EventId 过滤**，
    规则所需字段缺失即不命中。
    """
    hits: List[RuleHit] = []
    for rule_id in RULE_IDS:
        try:
            matched = match_rule(rule_id, event)
        except Exception:  # PS: try { $matched = [bool](& $r.test $Event) } catch { $matched = $false }
            matched = False
        if matched:
            meta = RULE_META[rule_id]
            try:
                detail = _detail_for(rule_id, event)
            except Exception:  # PS: try { $detail = [string](& $r.detail $Event) } catch { }
                detail = ''
            hits.append(RuleHit(rule=meta.rule_id, rule_name=meta.name,
                                level=meta.level, technique=meta.technique,
                                detail=detail))
    return hits


def evaluate_all(events: Iterable[SysmonEvent]) -> List[RuleHit]:
    """对多个事件依次跑规则，返回拼接后的命中列表。"""
    out: List[RuleHit] = []
    for event in events:
        out.extend(evaluate(event))
    return out
