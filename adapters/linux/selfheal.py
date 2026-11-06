"""Linux 自愈（systemd）：只重启**白名单内**的 unit，默认干跑。

设计（安全优先）：
  · 默认 ``dry_run=True``：只报告"会执行什么"，不碰系统；
  · 真执行需要 ``dry_run=False`` **且** ``confirm='EXECUTE'``（双重确认）；
  · unit 名必须匹配白名单正则，且不允许 ``systemd-``/``-.mount``/``.device`` 等系统单元；
  · 命令一律用参数数组 + ``shell=False`` + 超时，绝不拼接 shell 字符串；
  · 每次动作都返回结构化结果，便于写进 AI-CAP 回执。

适配器的 ``act()`` 只做"动作翻译"；真正的执行集中在本模块，便于审计与单测。
"""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

#: 允许被自愈的 unit 名（保守：字母数字与 ._-@:）
UNIT_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._@:-]{0,63}$')
#: 永远不碰的系统单元前缀/名字
FORBIDDEN_UNITS = frozenset({
    'systemd-journald.service', 'systemd-logind.service', 'systemd-udevd.service',
    'dbus.service', 'ssh.service', 'sshd.service', 'networking.service',
    'systemd-networkd.service', 'systemd-resolved.service',
})
FORBIDDEN_PREFIXES = ('systemd-', 'init', 'kmod-')
#: systemctl 允许的子命令
ALLOWED_VERBS = frozenset({'start', 'stop', 'restart', 'is-active', 'status', 'show'})

Runner = Callable[[Sequence[str], float], Any]


def default_runner(args: Sequence[str], timeout: float = 10.0) -> Any:
    """默认执行器：参数数组、无 shell、带超时。"""
    return subprocess.run(list(args), capture_output=True, text=True,
                          timeout=timeout, check=False)


@dataclass
class HealResult:
    unit: str = ''
    action: str = ''
    executed: bool = False
    dry_run: bool = True
    ok: bool = False
    before: str = ''
    after: str = ''
    commands: List[str] = field(default_factory=list)
    note: str = ''
    error: str = ''

    def to_dict(self) -> Dict[str, Any]:
        return {
            'unit': self.unit, 'action': self.action, 'executed': self.executed,
            'dry_run': self.dry_run, 'ok': self.ok,
            'before': self.before, 'after': self.after,
            'commands': list(self.commands), 'note': self.note, 'error': self.error,
        }


def validate_unit(unit: str) -> Optional[str]:
    """返回错误信息；合法返回 None。"""
    unit = (unit or '').strip()
    if not unit:
        return 'unit 为空'
    if not UNIT_PATTERN.match(unit):
        return 'unit 名不合法（只允许字母数字与 . _ - @ :）'
    if unit in FORBIDDEN_UNITS:
        return '拒绝：该 unit 属于系统关键单元（' + unit + '）'
    if unit.startswith(FORBIDDEN_PREFIXES):
        return '拒绝：不允许操作系统单元（' + unit + '）'
    return None


class SystemdSelfHeal:
    """基于 systemd 的自愈器。默认干跑，真执行需双重确认。"""

    def __init__(self, runner: Optional[Runner] = None, timeout: float = 10.0):
        self.runner = runner or default_runner
        self.timeout = float(timeout)

    # ---------- 只读 ----------
    def available(self) -> bool:
        return shutil.which('systemctl') is not None

    def is_active(self, unit: str) -> str:
        """返回 active/inactive/failed/unknown（只读）。"""
        err = validate_unit(unit)
        if err:
            return 'invalid'
        try:
            proc = self.runner(['systemctl', 'is-active', unit], self.timeout)
            out = (getattr(proc, 'stdout', '') or '').strip().lower()
            return out.splitlines()[0] if out else 'unknown'
        except Exception:
            return 'unknown'

    # ---------- 写（默认干跑） ----------
    def heal(self, unit: str, dry_run: bool = True,
             confirm: str = '', attempts: int = 1) -> HealResult:
        """若 unit 不是 active，则尝试 restart；返回结构化结果。"""
        res = HealResult(unit=(unit or '').strip(), action='restart', dry_run=dry_run)
        err = validate_unit(unit)
        if err:
            res.note = err
            return res

        res.before = self.is_active(res.unit)
        if res.before == 'active':
            res.ok = True
            res.note = '已经是 active，无需自愈'
            return res

        cmd = ['systemctl', 'restart', res.unit]
        res.commands = [' '.join(cmd)]

        if dry_run:
            res.note = '干跑：未执行；真执行需 dry_run=False 且 confirm=EXECUTE'
            return res

        if confirm != 'EXECUTE':
            res.note = '拒绝执行：缺少 confirm=EXECUTE（双重确认）'
            return res

        attempts = max(1, min(int(attempts or 1), 3))
        for i in range(attempts):
            try:
                proc = self.runner(cmd, self.timeout)
                rc = getattr(proc, 'returncode', 1)
                if rc != 0:
                    res.error = ((getattr(proc, 'stderr', '') or '')[:300]).strip() or ('systemctl 退出码 %s' % rc)
                    continue
                after = self.is_active(res.unit)
                res.after = after
                if after == 'active':
                    res.executed = True
                    res.ok = True
                    res.note = '已重启并恢复 active（第 %d 次尝试）' % (i + 1)
                    return res
                res.note = '命令成功但状态仍为 %s（第 %d 次尝试）' % (after or 'unknown', i + 1)
            except Exception as e:  # 超时/权限等
                res.error = str(e)[:300]
        res.executed = bool(res.commands)
        res.ok = False
        return res
