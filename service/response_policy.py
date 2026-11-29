# -*- coding: utf-8 -*-
"""杀毒响应策略：先抚后剿、以抚为主、以剿为柱。

默认：
* 扫描（抚）自动执行，只检测不修正；
* 剿（Defender 实际修正）必须由管理员显式确认；
* 仅当调用方标记 emergency（正在加密/破坏备份等）时才允许自动剿。
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from service import av_defender


def triage(scan_result: Dict[str, Any]) -> Dict[str, Any]:
    """把扫描结果分成 抚/剿 建议，不执行破坏动作。"""
    status = str(scan_result.get('status') or '')
    detected = status == 'detected'
    return {
        'verdict': 'threat' if detected else ('clean' if status == 'clean' else 'unknown'),
        'recommended_action': 'eradicate' if detected else 'none',
        'requires_approval': detected,
        'rationale': ('Defender 检出，建议先保留证据并请求管理员剿' if detected
                      else '未检出或扫描异常，不做破坏动作'),
        'scan': scan_result,
    }


def respond(path: Path | str, *, approved: bool = False, emergency: bool = False,
            timeout: float = 300.0) -> Dict[str, Any]:
    """执行一次「先抚后剿」响应。

    第一步总是只检测；只有 approved/emergency 才进入实际修正。
    """
    pacify = av_defender.scan(path, remediate=False, timeout=timeout)
    triage_result = triage(pacify)
    if triage_result['verdict'] != 'threat':
        return {'ok': True, 'phase': 'pacify', 'action': 'none', **triage_result}
    if not (approved or emergency):
        return {
            'ok': True,
            'phase': 'pacify',
            'action': 'quarantine_recommended',
            'requires_approval': True,
            'message': '已检出，但默认不剿；请管理员确认后再执行 eradicate',
            **triage_result,
        }
    eradicate = av_defender.scan(path, remediate=True, timeout=timeout)
    return {
        'ok': bool(eradicate.get('ok')),
        'phase': 'eradicate',
        'action': 'eradicated' if eradicate.get('ok') else 'failed',
        'emergency': bool(emergency),
        'triage': triage_result,
        'eradicate': eradicate,
    }
