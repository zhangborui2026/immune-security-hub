# -*- coding: utf-8 -*-
"""检测后的用户态处置编排（v2.0.5）。

链路：检测告警 → 智能体分析（未配置/失败时按规则降级）→ 危险则生成
``pending`` 待确认项 → 用户通过控制台确认 → 终止进程/隔离文件 → 审计。

约束：

* 任何终止/隔离动作都必须经过用户确认；本模块不会自动执行；
* AI 只提供建议，动作集合由本地规则和可用目标再校验；
* 待确认项与结果按 ID 分文件落盘，避免引擎与 Web 进程并发写同一个 JSON；
* 审计写入 ``logs/response-audit.jsonl``，不依赖告警文件解析。
"""
from __future__ import annotations

import hashlib
import json
import os
import queue
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import ai_analyst, ai_providers, response_actions
from .alerts import KIND_DETECTION, Alert, now_text
from .paths import Layout

RESPONSE_SCHEMA = 'aegis-response/v1'
HISTORY_SCHEMA = 'aegis-response-history/v1'
AUTO_ANALYSIS_LEVELS = frozenset(('high', 'medium', 'critical'))
FALLBACK_LEVELS = frozenset(('high', 'critical'))
FALLBACK_RULES = frozenset(('R7',))


class ResponseCenterError(RuntimeError):
    """待确认项不存在/状态不对，或处置动作被拒绝。"""


class _AIUnavailable(RuntimeError):
    """没有可用的 AI provider；调用方应走规则降级。"""


def _normalized_rule(alert: Dict[str, Any]) -> str:
    return str(alert.get('rule') or '')


def _parse_pid(value: Any) -> int:
    try:
        pid = int(str(value).strip())
    except (TypeError, ValueError):
        return 0
    return pid if pid > 0 else 0


class ResponseCenter:
    """告警分析与待确认处置队列。

    :param layout: 运行布局
    :param analyzer: 可注入的分析函数，接收摘要字符串，返回 ``ai_analyst`` 同结构
        的字典；测试用。传 ``None`` 走 ``ai_analyst`` + provider 自动解析。
    :param executor: 可注入的执行函数，接收待确认记录并返回结果；测试用。
        传 ``None`` 走 :func:`service.response_actions.execute_actions`。
    :param synchronous: ``True`` 时 ``consider()`` 同步分析（测试用）；默认入队。
    :param provider_resolver: 返回 provider id 的函数；测试/部署可覆盖。
    """

    def __init__(self, layout: Layout, *, logger: Any = None,
                 analyzer: Optional[Callable[[str], Dict[str, Any]]] = None,
                 executor: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
                 provider_resolver: Optional[Callable[[], str]] = None,
                 synchronous: bool = False,
                 clock: Optional[Callable[[], float]] = None,
                 timeout: float = 60.0) -> None:
        self.layout = layout
        self.logger = logger
        self._analyzer = analyzer
        self._executor = executor
        self._provider_resolver = provider_resolver
        self._synchronous = bool(synchronous)
        self._clock = clock or time.monotonic
        self._timeout = float(timeout)
        self._response_dir = layout.state_dir / 'responses'
        self._pending_dir = self._response_dir / 'pending'
        self._done_dir = self._response_dir / 'done'
        self._audit_path = layout.logs_dir / 'response-audit.jsonl'
        self._quarantine_root = layout.home / 'quarantine' / 'responses'
        self._protected_roots = [
            Path(os.environ.get('SystemRoot', r'C:\Windows')),
            Path(layout.home),
            Path(layout.repo_root),
        ]
        self._queue: queue.Queue[Dict[str, Any]] = queue.Queue()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._start_lock = threading.Lock()

    # ------------------------------------------------------------ 生命周期
    def start(self) -> None:
        """启动后台分析线程（幂等）。"""
        if self._synchronous:
            return
        with self._start_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._worker, name='aegis-response',
                                            daemon=True)
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """通知后台线程停止。正在进行的 AI 请求最多等待由调用方控制。"""
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        self._thread = None

    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                candidate = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                self._analyze_candidate(candidate)
            except Exception as exc:  # 线程边界：单条分析失败不能杀掉队列
                self._log('error', '处置分析线程异常：%r', exc)
                self._audit('analysis_error', candidate, error=str(exc))

    # ------------------------------------------------------------ 入队
    def consider(self, alert: Alert, *, process_id: Any = 0, target_path: str = '',
                 target_image: str = '', image_loaded: str = '',
                 target_object: str = '', record_id: Any = 0,
                 event_id: Any = 0) -> Optional[str]:
        """把一条检测告警送入分析队列；低危、自愈和非检测记录直接忽略。

        :return: 候选 ID（进入队列/同步分析时）；忽略时返回 ``None``
        """
        if alert.kind != KIND_DETECTION or alert.level not in AUTO_ANALYSIS_LEVELS:
            return None
        alert_data = alert.to_dict()
        candidate = {
            'id': '',
            'alert': alert_data,
            'process_id': _parse_pid(process_id),
            'target_path': str(target_path or ''),
            'target_image': str(target_image or alert.image or ''),
            'image_loaded': str(image_loaded or ''),
            'target_object': str(target_object or ''),
            'record_id': int(record_id or 0),
            'event_id': int(event_id or alert.event_id or 0),
        }
        candidate['id'] = self._candidate_id(candidate)
        if self._find(candidate['id']) is not None:
            return candidate['id']
        if self._synchronous:
            self._analyze_candidate(candidate)
        else:
            self.start()
            self._queue.put(candidate)
        return candidate['id']

    # ------------------------------------------------------------ 分析
    def _candidate_id(self, candidate: Dict[str, Any]) -> str:
        alert = candidate['alert']
        parts = [
            str(alert.get('rule') or ''),
            str(candidate.get('record_id') or 0),
            str(candidate.get('process_id') or 0),
            os.path.normcase(str(candidate.get('target_path') or '')),
            str(candidate.get('event_id') or 0),
            str(alert.get('image') or ''),
        ]
        return hashlib.sha256('|'.join(parts).encode('utf-8', 'replace')).hexdigest()[:24]

    def _analyze_candidate(self, candidate: Dict[str, Any]) -> None:
        if self._find(candidate['id']) is not None:
            return
        alert = candidate['alert']
        analysis: Optional[Dict[str, Any]] = None
        source = 'ai'
        error = ''
        try:
            analysis = self._ask_ai(candidate)
        except Exception as exc:
            error = str(exc)
            analysis = None
        if analysis is None or not analysis.get('ok'):
            fallback = self._fallback(alert, error or str((analysis or {}).get('error') or 'AI 无结果'))
            if fallback is None:
                self._archive({
                    'schema': HISTORY_SCHEMA,
                    'id': candidate['id'],
                    'status': 'analysis_unavailable',
                    'created_at': now_text(),
                    'alert': alert,
                    'target_pid': candidate['process_id'],
                    'target_image': candidate['target_image'],
                    'target_path': candidate['target_path'],
                    'error': error,
                })
                self._audit('analysis_unavailable', candidate, error=error)
                return
            analysis = fallback
            source = 'rule_fallback'
        verdict = str(analysis.get('verdict') or 'unknown').lower()
        if verdict not in ('benign', 'suspicious', 'malicious', 'unknown'):
            verdict = 'unknown'
            analysis['verdict'] = verdict
        analysis['source'] = source
        if verdict != 'malicious' and source != 'rule_fallback':
            self._archive({
                'schema': HISTORY_SCHEMA,
                'id': candidate['id'],
                'status': verdict,
                'created_at': now_text(),
                'alert': alert,
                'target_pid': candidate['process_id'],
                'target_image': candidate['target_image'],
                'target_path': candidate['target_path'],
                'analysis': analysis,
                'analysis_source': source,
            })
            self._audit('analysis', candidate, verdict=verdict, source=source,
                        recommended_action=analysis.get('recommended_action', ''),
                        error=error)
            return
        actions = self._actions(candidate, analysis, fallback=(source == 'rule_fallback'))
        if not actions:
            self._archive({
                'schema': HISTORY_SCHEMA,
                'id': candidate['id'],
                'status': 'no_action',
                'created_at': now_text(),
                'alert': alert,
                'target_pid': candidate['process_id'],
                'target_image': candidate['target_image'],
                'target_path': candidate['target_path'],
                'analysis': analysis,
                'analysis_source': source,
            })
            self._audit('no_action', candidate, verdict=verdict, source=source,
                        error=error)
            return
        record = {
            'schema': RESPONSE_SCHEMA,
            'id': candidate['id'],
            'created_at': now_text(),
            'status': 'pending',
            'alert': alert,
            'record_id': candidate['record_id'],
            'event_id': candidate['event_id'],
            'target_pid': candidate['process_id'],
            'target_image': candidate['target_image'],
            'target_path': candidate['target_path'],
            'image_loaded': candidate['image_loaded'],
            'target_object': candidate['target_object'],
            'actions': actions,
            'analysis': analysis,
            'analysis_source': source,
            'requires_confirmation': True,
        }
        self._write_json(self._pending_dir / (record['id'] + '.json'), record)
        self._audit('pending', candidate, actions=actions, verdict=verdict,
                    source=source, target_pid=candidate['process_id'],
                    target_path=candidate['target_path'])

    def _ask_ai(self, candidate: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        summary = self._summary(candidate)
        if self._analyzer is not None:
            result = self._analyzer(summary)
        else:
            provider = self._resolve_provider()
            if not provider:
                raise _AIUnavailable('未配置 AI provider，按规则降级')
            result = ai_analyst.analyze(summary, provider=provider, timeout=self._timeout)
        if not isinstance(result, dict):
            return {'ok': False, 'error': 'AI 返回不是对象'}
        return result

    def _resolve_provider(self) -> str:
        if self._provider_resolver is not None:
            return self._provider_resolver()
        configured = ai_providers.configured()
        preferred = os.environ.get('AEGIS_AI_PROVIDER') or ai_providers.DEFAULT_PROVIDER
        if configured.get(preferred):
            return preferred
        for name in ai_providers.PROVIDERS:
            if configured.get(name):
                return name
        return ''

    def _fallback(self, alert: Dict[str, Any], reason: str) -> Optional[Dict[str, Any]]:
        rule = _normalized_rule(alert)
        if rule not in FALLBACK_RULES and alert.get('level') not in FALLBACK_LEVELS:
            return None
        action = 'quarantine' if rule == 'R7' else 'eradicate'
        return {
            'ok': True,
            'verdict': 'suspicious',
            'confidence': 0.0,
            'evidence': ['AI 不可用或不完整；按规则等级生成候选，必须由用户确认'],
            'recommended_action': action,
            'requires_approval': True,
            'rationale': '规则 %s（%s）的默认处置方向；未调用 AI：%s' % (
                rule, alert.get('level') or '-', reason[:300]),
        }

    def _summary(self, candidate: Dict[str, Any]) -> str:
        alert = candidate['alert']
        payload = {
            'rule': alert.get('rule'),
            'rule_name': alert.get('rule_name'),
            'level': alert.get('level'),
            'technique': alert.get('technique'),
            'detail': alert.get('detail'),
            'image': alert.get('image'),
            'command_line': alert.get('command_line'),
            'user': alert.get('user'),
            'event_id': alert.get('event_id'),
            'record_id': candidate.get('record_id'),
            'target_pid': candidate.get('process_id'),
            'target_path': candidate.get('target_path'),
            'image_loaded': candidate.get('image_loaded'),
            'target_object': candidate.get('target_object'),
            'alert_time': alert.get('time'),
        }
        return ('Aegis-Immune 检测告警；请判断是否真实恶意，并给 '
                'recommended_action=none|monitor|quarantine|eradicate。\n'
                + json.dumps(payload, ensure_ascii=False, indent=2))

    # ------------------------------------------------------------ 动作/安全
    def _is_protected_path(self, path: str) -> bool:
        return response_actions.is_protected_path(path, self._protected_roots)

    def _can_quarantine(self, candidate: Dict[str, Any]) -> bool:
        target = str(candidate.get('target_path') or '')
        if not target or self._is_protected_path(target):
            return False
        try:
            return Path(target).is_absolute() and Path(target).is_file()
        except OSError:
            return False

    def _can_kill(self, candidate: Dict[str, Any]) -> bool:
        pid = _parse_pid(candidate.get('process_id'))
        image = str(candidate.get('target_image') or candidate['alert'].get('image') or '')
        if pid <= 4 or not image:
            return False
        return not response_actions.is_protected_process(image)

    def _actions(self, candidate: Dict[str, Any], analysis: Dict[str, Any],
                 *, fallback: bool) -> List[str]:
        alert = candidate['alert']
        rule = _normalized_rule(alert)
        recommended = str(analysis.get('recommended_action') or '')
        actions: List[str] = []
        if fallback:
            if rule == 'R7':
                if self._can_quarantine(candidate):
                    actions.append('quarantine')
            else:
                if self._can_kill(candidate):
                    actions.append('kill')
                if self._can_quarantine(candidate):
                    actions.append('quarantine')
            return actions
        # AI 判恶意：由本地目标校验决定能做什么；AI 的推荐只用于收敛顺序。
        # R7 的宿主通常是合法程序，默认只隔离 DLL；只有 AI 明确建议 eradicate
        # 时才把宿主进程终止也列为候选，仍然必须用户确认。
        if self._can_kill(candidate) and (rule != 'R7' or recommended == 'eradicate'):
            actions.append('kill')
        if self._can_quarantine(candidate):
            actions.append('quarantine')
        if recommended == 'quarantine' and 'quarantine' in actions:
            actions = ['quarantine']
        elif recommended == 'eradicate' and 'kill' in actions:
            actions = [action for action in actions if action in ('kill', 'quarantine')]
        return actions

    # ------------------------------------------------------------ 查询/确认
    def pending(self) -> List[Dict[str, Any]]:
        """列出待确认项，按创建顺序。"""
        if not self._pending_dir.is_dir():
            return []
        items: List[Dict[str, Any]] = []
        for path in sorted(self._pending_dir.glob('*.json')):
            item = self._read_json(path)
            if item and item.get('status') == 'pending':
                items.append(item)
        items.sort(key=lambda item: (str(item.get('created_at') or ''), str(item.get('id') or '')))
        return items

    def find_pending(self, item_id: str) -> Optional[Dict[str, Any]]:
        path = self._pending_dir / (str(item_id) + '.json')
        return self._read_json(path)

    def approve(self, item_id: str) -> Dict[str, Any]:
        """用户确认后执行待确认项。"""
        pending_path = self._pending_dir / (str(item_id) + '.json')
        record = self._read_json(pending_path)
        if not record or record.get('status') != 'pending':
            raise ResponseCenterError('待确认项不存在：%s' % item_id)
        try:
            if self._executor is not None:
                result = self._executor(record)
            else:
                result = response_actions.execute_actions(
                    record, quarantine_root=self._quarantine_root,
                    protected_roots=self._protected_roots)
        except Exception as exc:
            result = {'ok': False, 'actions': [], 'error': '执行异常：%s' % exc}
        ok = bool(result.get('ok'))
        record = dict(record)
        record.update({
            'status': 'executed' if ok else 'failed',
            'resolved_at': now_text(),
            'result': result,
        })
        try:
            self._archive(record)
            pending_path.unlink(missing_ok=True)
        except OSError as exc:
            self._audit('resolve_error', record, error=str(exc))
            raise ResponseCenterError('待确认项状态落盘失败：%s' % exc) from exc
        self._audit('resolved', record, ok=ok, actions=record.get('actions'),
                    result=result)
        return {'ok': ok, 'id': record['id'], 'status': record['status'],
                'result': result}

    def deny(self, item_id: str) -> Dict[str, Any]:
        """用户拒绝：不执行任何动作，仅归档。"""
        pending_path = self._pending_dir / (str(item_id) + '.json')
        record = self._read_json(pending_path)
        if not record or record.get('status') != 'pending':
            raise ResponseCenterError('待确认项不存在：%s' % item_id)
        record = dict(record)
        record.update({'status': 'denied', 'resolved_at': now_text()})
        try:
            self._archive(record)
            pending_path.unlink(missing_ok=True)
        except OSError as exc:
            self._audit('resolve_error', record, error=str(exc))
            raise ResponseCenterError('待确认项状态落盘失败：%s' % exc) from exc
        self._audit('resolved', record, ok=False, denied=True)
        return {'ok': True, 'id': record['id'], 'status': 'denied'}

    # ------------------------------------------------------------ 持久化
    def _find(self, item_id: str) -> Optional[Dict[str, Any]]:
        for folder in (self._pending_dir, self._done_dir):
            found = self._read_json(folder / (str(item_id) + '.json'))
            if found is not None:
                return found
        return None

    def _archive(self, record: Dict[str, Any]) -> None:
        self._write_json(self._done_dir / (str(record['id']) + '.json'), record)

    def _write_json(self, path: Path, data: Dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + '.' + uuid.uuid4().hex[:8] + '.tmp')
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(tmp, path)

    @staticmethod
    def _read_json(path: Path) -> Optional[Dict[str, Any]]:
        try:
            if not path.is_file():
                return None
            data = json.loads(path.read_text(encoding='utf-8'))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def _audit(self, event: str, candidate: Dict[str, Any], **fields: Any) -> None:
        record = {
            'at': datetime.now().astimezone().isoformat(timespec='seconds'),
            'event': event,
            'id': candidate.get('id'),
            'rule': (candidate.get('alert') or {}).get('rule'),
            'target_pid': candidate.get('process_id'),
            'target_path': candidate.get('target_path'),
        }
        record.update(fields)
        try:
            self._audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self._audit_path.open('a', encoding='utf-8') as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + '\n')
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            self._log('error', '处置审计落盘失败：%s', exc)

    def _log(self, level: str, message: str, *args: Any) -> None:
        if self.logger is None:
            return
        try:
            getattr(self.logger, level)(message, *args)
        except Exception:
            pass
