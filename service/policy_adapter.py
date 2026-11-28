# -*- coding: utf-8 -*-
"""S13 · 免疫耐受语义适配器（事件级压制，逐行对齐 v1 规则引擎口径）。

本模块逐行复刻 ``computer/Sysmon-Collector.ps1`` 中规则引擎**实际使用**的三个
函数（行号以 v1 源码为准）：

    PS 行号      PowerShell 函数                 Python 实现
    ----------  ------------------------------  -----------------------------
    115-129     Test-CmdlinePatternMatch        :func:`cmdline_pattern_match`
    131-137     Test-StandardPowerShellPath     :func:`is_standard_powershell_path`
    152-182     Test-ImmuneSuppressed           :func:`is_suppressed`

为什么不直接用 ``core.policy.is_tolerated``
------------------------------------------
``core.policy.is_tolerated`` 等价 ``Load-Immunity.ps1::Test-ImmuneTolerance``：进程名 /
路径 / 命令行三路任一命中即放行。但 v1 规则引擎（``Invoke-RuleEngine`` 第 500 行）
调用的是 ``Test-ImmuneSuppressed``，它对 ``powershell`` / ``pwsh`` 有额外约束——
**不按进程名整体放行**。

历史背景（2026-11-14 修正，见 PS 第 103-113 行注释）：``processNames`` 里曾包含
``powershell`` / ``pwsh``，导致 ``Test-ImmuneSuppressed`` 对所有 PowerShell 事件直接
放行，R2（``-EncodedCommand`` / ``IEX`` / ``FromBase64String``）完全失明。现在的规则是：

    ① 事件进程为 powershell/pwsh 时：
       · 先按受信宿主目录（``hardPaths`` + ``pathPrefixes``）前缀放行；
       · 非标准系统 PowerShell 路径 → **永不**按进程名放行（防替换/伪装）；
       · 标准系统路径 → **只**看命令行模式，不看进程名。
    ② 非 PowerShell 进程：保持「进程名 / 路径前缀 / 命令行模式」白名单语义。

本模块是**新增**适配层：复用 ``core.policy.load_tolerance`` 与
``core.models.Tolerance`` 的数据结构，**不修改**共享内核 ``core/policy.py``
（其他适配器仍依赖其 ``Test-ImmuneTolerance`` 语义）。

与 ``fnmatch`` 的差异（``Test-CmdlinePatternMatch`` 源码口径）
-------------------------------------------------------------
``core.policy.is_tolerated`` 用 ``fnmatch.fnmatchcase``；v1 命令行匹配不是 glob：

1. 命令行空或全空白 → ``False``（``[string]::IsNullOrWhiteSpace``）；
2. 模式**含字面量 ``*``** → 按 PowerShell ``WildcardPattern``（``IgnoreCase``）：
   整串锚定匹配，支持 ``*`` / ``?`` / ``[...]``，转义符是**反引号**；
   ``[!x]`` / ``[^x]`` **不是取反**（``!``、``^`` 都是集合里的普通字符）；
3. 模式**不含 ``*``** → 按 **.NET 正则**（``-match``）：**大小写不敏感**、
   **非锚定的子串搜索**（``re.search``），不是整串匹配；
4. 空模式条目跳过。

已知边界（有意为之，见 README/汇报）：v1 遇到非法通配符（如未闭合的 ``[``）会抛
``WildcardPatternException``，遇到非法正则会抛 ``ArgumentException``；本适配器把这类
条目当作「不匹配」（不压制 → 事件继续进入规则引擎），避免配置错误把检测循环打死。
"""
from __future__ import annotations

import re
from typing import Any, FrozenSet, Iterable, List, Optional, Sequence

from core.models import Tolerance

__all__ = [
    'cmdline_pattern_match',
    'is_standard_powershell_path',
    'is_suppressed',
]

#: PS 第 131-137 行：只有这两个路径算「标准」Windows PowerShell（``-ieq``，忽略大小写）。
_STANDARD_POWERSHELL_IMAGES = frozenset((
    'c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe',
    'c:\\windows\\syswow64\\windowspowershell\\v1.0\\powershell.exe',
))

#: PS 第 161 行：``($leaf -ieq 'powershell') -or ($leaf -ieq 'pwsh')``。
_POWERSHELL_LEAVES = frozenset(('powershell', 'pwsh'))

#: PowerShell 通配符的转义符（反引号）。``fnmatch`` 用 ``[[]``，两者不同。
_PS_WILDCARD_ESCAPE = '`'


def _path_stem(image: str) -> str:
    """等价 ``[System.IO.Path]::GetFileNameWithoutExtension``（PS 第 160 行）。

    只看最后一个路径分隔符之后的文件名，再去掉最后一个扩展名：:

        'C:\\a\\b.tar.gz' → 'b.tar'
        'C:\\a\\b.'       → 'b'
        'C:\\a\\.exe'     → ''        （首个字符就是 '.'，与 .NET 一致）
        'C:\\a\\'         → ''
    """
    raw = str(image or '')
    cut = max(raw.rfind('\\'), raw.rfind('/'))
    leaf = raw[cut + 1:] if cut >= 0 else raw
    dot = leaf.rfind('.')
    return leaf[:dot] if dot >= 0 else leaf


def _character_class(body: str) -> str:
    """把 PowerShell 通配符的 ``[...]`` 内容翻译成正则字符类。

    PS 的 WildcardPattern 不支持取反：``[!ab]`` / ``[^ab]`` 里的 ``!`` / ``^``
    都是**普通字符**（已用 Windows PowerShell 5.1 实测确认）。``-`` 在中间才是
    区间（``a-c``），在首/尾是普通字符。
    """
    parts: List[str] = []
    index, length = 0, len(body)
    while index < length:
        if index + 2 < length and body[index + 1] == '-':
            parts.append(re.escape(body[index]) + '-' + re.escape(body[index + 2]))
            index += 3
        else:
            parts.append(re.escape(body[index]))
            index += 1
    return '[' + ''.join(parts) + ']'


def _wildcard_to_regex(pattern: str) -> Optional[str]:
    """把 PowerShell ``WildcardPattern`` 翻译成**整串锚定**的正则。

    对应 PS 第 121-123 行：含 ``*`` 的模式走 ``WildcardPattern`` +
    ``WildcardOptions::IgnoreCase``。返回 ``None`` 表示非法通配符
    （v1 会抛 ``WildcardPatternException``，本适配器按不匹配处理）。
    """
    out: List[str] = []
    index, length = 0, len(pattern)
    while index < length:
        char = pattern[index]
        if char == _PS_WILDCARD_ESCAPE:
            if index + 1 >= length:      # 结尾孤立转义符：按字面反引号
                out.append(re.escape(char))
                index += 1
            else:
                out.append(re.escape(pattern[index + 1]))
                index += 2
            continue
        if char == '*':
            out.append('.*')
            index += 1
            continue
        if char == '?':
            out.append('.')
            index += 1
            continue
        if char == '[':
            # 紧跟 '[' 的 ']' 是字面量（实测 ']' -like '[]]' → True）。
            scan = index + 1
            if scan < length and pattern[scan] == ']':
                scan += 1
            close = pattern.find(']', scan)
            if close < 0:                # 未闭合的 '['：v1 抛 WildcardPatternException
                return None
            out.append(_character_class(pattern[index + 1:close]))
            index = close + 1
            continue
        out.append(re.escape(char))
        index += 1
    return ''.join(out)


def cmdline_pattern_match(command_line: str, patterns: Any) -> bool:
    """PS ``Test-CmdlinePatternMatch``（第 115-129 行）的逐行等价实现。

    :param command_line: 事件展示命令行（PS ``$Event.CommandLine``，可能被 600 字符截断；
        注意不是规则判定用的 ``CmdScan``——v1 白名单用的就是 ``CommandLine``）
    :param patterns: 命令行模式集合（``Tolerance.cmdline_patterns``）
    """
    text = str(command_line or '')
    if not text.strip():                 # PS 第 118 行 IsNullOrWhiteSpace
        return False
    if isinstance(patterns, str):        # PS `@($Patterns)` 会把单个字符串包成数组
        patterns = (patterns,)
    for raw_pattern in patterns or ():
        if not raw_pattern:              # PS 第 120 行 if (-not $pat) { continue }
            continue
        pattern = str(raw_pattern)
        if '*' in pattern:               # PS 第 121 行 $pat -match '\*'
            translated = _wildcard_to_regex(pattern)
            if translated is None:
                continue
            if re.fullmatch(translated, text, re.IGNORECASE | re.DOTALL):
                return True
        else:                            # PS 第 124 行 $CommandLine -match $pat
            try:
                if re.search(pattern, text, re.IGNORECASE):
                    return True
            except re.error:
                continue
    return False


def is_standard_powershell_path(image: str) -> bool:
    """PS ``Test-StandardPowerShellPath``（第 131-137 行）。

    只有 System32 / SysWOW64 下的 ``powershell.exe`` 算标准路径；**``pwsh.exe`` 永远
    不算**（它不是 Windows 自带 PowerShell）。空/空白图像 → ``False``。整串 ``-ieq``
    比较（不是前缀匹配），大小写不敏感。
    """
    raw = str(image or '')
    if not raw.strip():
        return False
    return raw.lower() in _STANDARD_POWERSHELL_IMAGES


def _trusted_paths(tolerance: Tolerance) -> List[str]:
    """PS ``$Immune.paths``：``Get-ImmuneTolerance`` 第 80 行 = ``HardPaths + PathPrefixes``。

    注意：在 ``Test-ImmuneSuppressed`` 里，这两个集合**都按前缀**使用
    （``$img.StartsWith($p, OrdinalIgnoreCase)``），``hardPaths`` 不是精确相等。
    """
    merged = list(getattr(tolerance, 'hard_paths', ()) or ()) + \
        list(getattr(tolerance, 'path_prefixes', ()) or ())
    return [str(path) for path in merged if path]


def _matches_trusted_path(image: str, trusted: Sequence[str]) -> bool:
    """``$img.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)``。"""
    if not image:
        return False
    lowered = image.lower()
    return any(lowered.startswith(path.lower()) for path in trusted if path)


def _process_names(tolerance: Tolerance) -> FrozenSet[str]:
    """``$Immune.processNames`` 的规范化集合（``-contains`` 大小写不敏感）。"""
    cached = getattr(tolerance, '_process_norm', None)
    if cached is not None:
        return cached
    names: Iterable[Any] = getattr(tolerance, 'process_names', ()) or ()
    return frozenset(str(name).strip().lower() for name in names if name)


def is_suppressed(event: Any, tolerance: Optional[Tolerance]) -> bool:
    """PS ``Test-ImmuneSuppressed``（第 152-182 行）的逐行等价实现。

    :param event: 任何带 ``image`` / ``command_line`` 属性的事件对象
        （``collector.models.NormalizedEvent`` 或 ``core.rules_win.SysmonEvent``）
    :param tolerance: 已加载的白名单；``None`` 等价 PS 的 ``-not $Immune`` → 不压制
    :return: ``True`` = 整条事件在免疫耐受范围内（规则引擎应返回空命中）
    """
    if tolerance is None:                # PS 第 156 行 if (-not $Immune) { return $false }
        return False

    image = str(getattr(event, 'image', '') or '')
    command_line = str(getattr(event, 'command_line', '') or '')
    leaf = _path_stem(image)
    is_powershell = leaf.lower() in _POWERSHELL_LEAVES      # PS 第 161 行（-ieq）
    trusted = _trusted_paths(tolerance)

    if is_powershell:
        # ① 受信宿主目录（如 DSH 运行时）仍按路径前缀放行，**优先于**标准路径判定。
        if _matches_trusted_path(image, trusted):           # PS 第 165-167 行
            return True
        # ② 非标准路径的 powershell/pwsh：不按进程名放行（v1 历史修正点）。
        if not is_standard_powershell_path(image):          # PS 第 169 行
            return False
        # ③ 标准路径：只放行已登记的受管脚本命令行，不看进程名。
        return cmdline_pattern_match(command_line, tolerance.cmdline_patterns)

    # 非 PowerShell 进程：保持「进程名 / 路径前缀 / 命令行」白名单语义（PS 第 174-181 行）。
    if image:
        if leaf and leaf.lower() in _process_names(tolerance):   # PS 第 176 行
            return True
        if _matches_trusted_path(image, trusted):                # PS 第 177-179 行
            return True
    return cmdline_pattern_match(command_line, tolerance.cmdline_patterns)
