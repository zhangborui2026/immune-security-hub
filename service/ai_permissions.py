# -*- coding: utf-8 -*-
"""内置智能体权限（用户可选）：只读 / 工作区内修改。

完全权限（full）与自动审查（auto_review）暂时下线：不出现在可选项里，
即使旧配置文件仍写着这两个值，也会按默认只读处理。
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict

MODES = {
    'readonly': {
        'label': '仅可查看',
        'desc': '内置智能体只能读取状态、日志、报告；不能修改任何配置或执行处置。',
        'rank': 0,
    },
    'workspace': {
        'label': '工作区内修改',
        'desc': '允许读取、扫描、导出报告、修改工作区内的配置/白名单；不允许停服务、杀进程、剿杀。',
        'rank': 1,
    },
    'full': {
        'label': '完全权限',
        'desc': '允许内置智能体管理全部 Aegis-Immune 功能，包括服务、任务、进程与剿杀。',
        'rank': 2,
    },
    'auto_review': {
        'label': '自动审查 EXP',
        'desc': '实验模式：内置智能体可自动审查并执行非破坏性动作；破坏性动作仍要求 approved=true。',
        'rank': 3,
    },
}
# 当前开放的权限模式；full / auto_review 暂时下线（保留定义供日后恢复）。
ENABLED_MODES = ('readonly', 'workspace')
DEFAULT_MODE = 'readonly'
CONFIG_NAME = 'ai-permission.json'
AUDIT_NAME = 'ai-permission-audit.jsonl'


def _home() -> Path:
    return Path(os.environ.get('ProgramData', r'C:\ProgramData')) / 'Aegis-Immune'


def config_path() -> Path:
    return _home() / CONFIG_NAME


def get_mode() -> str:
    try:
        data = json.loads(config_path().read_text(encoding='utf-8'))
        mode = str(data.get('mode') or DEFAULT_MODE)
        return mode if mode in ENABLED_MODES else DEFAULT_MODE
    except (OSError, ValueError):
        return DEFAULT_MODE


def set_mode(mode: str, *, actor: str = 'console') -> Dict[str, Any]:
    if mode not in MODES:
        raise ValueError('未知权限模式：%s' % mode)
    if mode not in ENABLED_MODES:
        raise ValueError('权限模式暂未开放：%s' % mode)
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {'mode': mode, 'updated_at': __import__('datetime').datetime.now().astimezone().isoformat(timespec='seconds')}
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
    os.replace(tmp, path)
    try:
        with (_home() / AUDIT_NAME).open('a', encoding='utf-8') as fh:
            fh.write(json.dumps({'at': data['updated_at'], 'actor': actor, 'mode': mode}, ensure_ascii=False) + '\n')
    except OSError:
        pass
    return {'mode': mode, 'label': MODES[mode]['label']}


def can(action: str, *, approved: bool = False) -> bool:
    """按智能体动作类别判断是否允许。"""
    mode = get_mode()
    if mode == 'readonly':
        return action in {'read', 'status', 'metrics', 'alerts', 'logs', 'civ', 'processes', 'report'}
    if mode == 'workspace':
        return action in {'read', 'status', 'metrics', 'alerts', 'logs', 'civ', 'processes',
                          'report', 'scan', 'whitelist', 'config'}
    return False


def snapshot() -> Dict[str, Any]:
    mode = get_mode()
    return {'mode': mode, 'modes': [{'id': k, **MODES[k]} for k in ENABLED_MODES if k in MODES],
            'can_destructive': False}
