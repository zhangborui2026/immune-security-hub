"""读写工具：标准事件 / 告警 / 白名单文件（纯文本，不依赖平台）。"""
from __future__ import annotations

import json
import os
from typing import Iterable, Iterator, List

from .models import Alert, Event


def read_events(path: str) -> Iterator[Event]:
    """从 jsonl 读标准事件；坏行跳过（不中断）。"""
    if not os.path.isfile(path):
        return
    with open(path, encoding='utf-8-sig', errors='replace') as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line:
                continue
            try:
                yield Event.from_json(line)
            except Exception:
                continue


def write_alerts(path: str, alerts: Iterable[Alert]) -> int:
    """追加写告警 jsonl，返回写入条数。"""
    os.makedirs(os.path.dirname(os.path.abspath(path)) or '.', exist_ok=True)
    n = 0
    with open(path, 'a', encoding='utf-8', newline='\n') as f:
        for a in alerts:
            f.write(a.to_json() + '\n')
            n += 1
    return n


def read_alerts(path: str, limit: int = 50) -> List[Alert]:
    """读最近 N 条告警（新→旧）。"""
    if not os.path.isfile(path):
        return []
    with open(path, encoding='utf-8-sig', errors='replace') as f:
        lines = f.readlines()[-limit * 2:]
    out: List[Alert] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            out.append(Alert.from_dict(json.loads(line)))
        except Exception:
            continue
    out = out[-limit:]
    out.reverse()
    return out
