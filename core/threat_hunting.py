"""蜜罐攻击溯源：源画像、同源聚类、封禁建议与 Abuse 草稿（纯标准库）。

模块只做**被动分析**：读取 OpenCanary 风格的 JSONL 事件，按源 IP 聚合端口/
日志类型/SSH 客户端指纹/用户名与密码集合，随后：

1. 用参照字典做“集合包含度”匹配（适合识别跨日期轮换的同一套字典）；
2. 用同日相似度（Jaccard）把共享客户端指纹 + 端口 + 字典的源合并成簇；
3. 为每个簇生成 **/32 级**封禁建议和 Abuse 邮件草稿。

设计边界：
  · 不联网、不主动扫描、不自动下发防火墙、不自动发送邮件；
  · 规则明确拒绝把“同 ASN / 同宿主商 / 同 /24”直接等同于同一组织；
  · 输出中只保留字典哈希和统计量，不输出明文口令集合。
"""
from __future__ import annotations

import hashlib
import json
import os
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator

SCHEMA = 'aegis-threat-hunt/v1'
SSH_CONNECT_TYPE = '4000'
LOGIN_LOG_TYPES = frozenset(('4002', '8001', '2000'))
USER_FIELDS = frozenset(('username', 'user', 'user_name', 'login'))
PASSWORD_FIELDS = frozenset(('password', 'pass', 'pwd'))


def _event_time(event: dict[str, Any]) -> str:
    return str(event.get('local_time_adjusted') or event.get('local_time') or event.get('utc_time') or '')


def _event_logdata(event: dict[str, Any]) -> dict[str, Any]:
    logdata = event.get('logdata')
    return logdata if isinstance(logdata, dict) else {}


def iter_honeypot_events(lines: Iterable[str]) -> Iterator[dict[str, Any]]:
    """逐行解析 JSONL；空行/损坏行跳过（日志采集场景容错优先）。"""
    for line in lines:
        text = line.strip()
        if not text:
            continue
        try:
            event = json.loads(text)
        except (TypeError, ValueError):
            continue
        if isinstance(event, dict):
            yield event


def load_honeypot_events(path: str) -> list[dict[str, Any]]:
    with open(path, encoding='utf-8-sig') as handle:
        return list(iter_honeypot_events(handle))


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _set_sha256(items: Iterable[str]) -> str | None:
    values = sorted(set(items))
    if not values:
        return None
    return _sha256_text('\n'.join(values))


def _jaccard(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    union = left | right
    return len(left & right) / len(union) if union else 0.0


def _containment(small: set[str], reference: set[str]) -> tuple[float, int]:
    if not small:
        return 0.0, 0
    overlap = len(small & reference)
    return overlap / len(small), overlap


@dataclass
class SourceProfile:
    """单个源 IP 的被动行为画像。"""

    ip: str
    events: int = 0
    first: str | None = None
    last: str | None = None
    ports: Counter[str] = field(default_factory=Counter)
    logtypes: Counter[str] = field(default_factory=Counter)
    clients: Counter[str] = field(default_factory=Counter)
    usernames: set[str] = field(default_factory=set)
    passwords: set[str] = field(default_factory=set)
    sessions: int = 0
    login_attempts: int = 0
    days: Counter[str] = field(default_factory=Counter)
    minutes: Counter[str] = field(default_factory=Counter)

    def add(self, event: dict[str, Any]) -> None:
        self.events += 1
        timestamp = _event_time(event)
        if timestamp:
            short = timestamp[:19]
            if self.first is None or short < self.first:
                self.first = short
            if self.last is None or short > self.last:
                self.last = short
            self.days[timestamp[:10]] += 1
            self.minutes[timestamp[:16]] += 1
        port = event.get('dst_port')
        if port is not None:
            self.ports[str(port)] += 1
        logtype = str(event.get('logtype', ''))
        self.logtypes[logtype] += 1
        if logtype == SSH_CONNECT_TYPE:
            self.sessions += 1
        if logtype in LOGIN_LOG_TYPES:
            self.login_attempts += 1
        for key, value in _event_logdata(event).items():
            lowered = str(key).lower()
            if lowered in USER_FIELDS and value not in (None, ''):
                self.usernames.add(str(value))
            elif lowered in PASSWORD_FIELDS and value is not None:
                self.passwords.add(str(value))
            elif lowered == 'remoteversion' and value not in (None, ''):
                self.clients[str(value)] += 1

    @property
    def primary_client(self) -> str:
        return self.clients.most_common(1)[0][0] if self.clients else '-'

    @property
    def port_signature(self) -> tuple[str, ...]:
        return tuple(sorted(self.ports))

    @property
    def username_sha256(self) -> str | None:
        return _set_sha256(self.usernames)

    @property
    def password_sha256(self) -> str | None:
        return _set_sha256(self.passwords)

    @property
    def peak_minute(self) -> tuple[str, int] | None:
        return self.minutes.most_common(1)[0] if self.minutes else None

    def to_dict(self) -> dict[str, Any]:
        peak = self.peak_minute
        return {
            'ip': self.ip,
            'events': self.events,
            'first': self.first,
            'last': self.last,
            'ports': dict(self.ports),
            'logtypes': dict(self.logtypes),
            'clients': dict(self.clients),
            'primary_client': self.primary_client,
            'sessions': self.sessions,
            'login_attempts': self.login_attempts,
            'unique_usernames': len(self.usernames),
            'unique_passwords': len(self.passwords),
            'username_sha256': self.username_sha256,
            'password_sha256': self.password_sha256,
            'active_days': len(self.days),
            'peak_minute': {'minute': peak[0], 'events': peak[1]} if peak else None,
        }


def profile_sources(events: Iterable[dict[str, Any]], date: str | None = None) -> dict[str, SourceProfile]:
    """按源 IP 聚合；date=YYYY-MM-DD 时只保留该日（CST 本地时间）事件。"""
    profiles: dict[str, SourceProfile] = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        if date and not _event_time(event).startswith(date):
            continue
        source = event.get('src_host')
        if not source:
            continue
        key = str(source)
        profile = profiles.get(key)
        if profile is None:
            profile = SourceProfile(ip=key)
            profiles[key] = profile
        profile.add(event)
    return profiles


@dataclass
class ReferenceDictionary:
    """已知组织的参照字典（用于跨日期匹配轮换节点）。"""

    id: str
    label: str = ''
    remote_version: str | None = None
    ports: tuple[str, ...] = ()
    usernames: set[str] = field(default_factory=set)
    passwords: set[str] = field(default_factory=set)
    abuse_to: str = ''
    abuse_cc: tuple[str, ...] = ()
    case_reference: str = ''
    source_ip: str = ''
    note: str = ''

    def to_dict(self) -> dict[str, Any]:
        return {
            'id': self.id,
            'label': self.label,
            'remote_version': self.remote_version,
            'ports': list(self.ports),
            'usernames': sorted(self.usernames),
            'passwords': sorted(self.passwords),
            'username_sha256': _set_sha256(self.usernames),
            'password_sha256': _set_sha256(self.passwords),
            'abuse_to': self.abuse_to,
            'abuse_cc': list(self.abuse_cc),
            'case_reference': self.case_reference,
            'source_ip': self.source_ip,
            'note': self.note,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReferenceDictionary:
        return cls(
            id=str(data.get('id') or data.get('cluster_id') or 'reference'),
            label=str(data.get('label') or ''),
            remote_version=(str(data['remote_version']) if data.get('remote_version') else None),
            ports=tuple(str(port) for port in (data.get('ports') or [])),
            usernames={str(item) for item in (data.get('usernames') or [])},
            passwords={str(item) for item in (data.get('passwords') or [])},
            abuse_to=str(data.get('abuse_to') or ''),
            abuse_cc=tuple(str(item) for item in (data.get('abuse_cc') or [])),
            case_reference=str(data.get('case_reference') or ''),
            source_ip=str(data.get('source_ip') or ''),
            note=str(data.get('note') or ''),
        )


def reference_from_profile(
    profile: SourceProfile,
    ref_id: str,
    label: str = '',
    *,
    abuse_to: str = '',
    abuse_cc: Iterable[str] = (),
    case_reference: str = '',
) -> ReferenceDictionary:
    return ReferenceDictionary(
        id=ref_id,
        label=label or ref_id,
        remote_version=profile.primary_client if profile.clients else None,
        ports=profile.port_signature,
        usernames=set(profile.usernames),
        passwords=set(profile.passwords),
        abuse_to=abuse_to,
        abuse_cc=tuple(abuse_cc),
        case_reference=case_reference,
        source_ip=profile.ip,
    )


def load_references(path: str) -> list[ReferenceDictionary]:
    """支持单对象 / 数组 / {"references": [...]} 三种 JSON 形态。"""
    with open(path, encoding='utf-8-sig') as handle:
        data = json.load(handle)
    raw_items: list[dict[str, Any]]
    if isinstance(data, list):
        raw_items = [item for item in data if isinstance(item, dict)]
    elif isinstance(data, dict) and isinstance(data.get('references'), list):
        raw_items = [item for item in data['references'] if isinstance(item, dict)]
    elif isinstance(data, dict):
        raw_items = [data]
    else:
        raw_items = []
    return [ReferenceDictionary.from_dict(item) for item in raw_items]


def _profile_list(profiles: Iterable[SourceProfile] | dict[str, SourceProfile]) -> list[SourceProfile]:
    values = profiles.values() if isinstance(profiles, dict) else profiles
    return [item for item in values if isinstance(item, SourceProfile)]


class _DSU:
    def __init__(self, items: Iterable[str]):
        self.parent = {item: item for item in items}

    def find(self, item: str) -> str:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, left: str, right: str) -> None:
        root_left, root_right = self.find(left), self.find(right)
        if root_left != root_right:
            self.parent[root_right] = root_left


def _fingerprint_ok(profile: SourceProfile, reference: ReferenceDictionary) -> bool:
    if reference.remote_version and profile.primary_client != reference.remote_version:
        return False
    if reference.ports and profile.port_signature != tuple(sorted(reference.ports)):
        return False
    return True


def _reference_match(
    profile: SourceProfile,
    references: list[ReferenceDictionary],
    user_containment: float,
    pwd_containment: float,
    min_overlap: int,
) -> dict[str, Any] | None:
    for reference in references:
        if not _fingerprint_ok(profile, reference):
            continue
        user_ratio, user_overlap = _containment(profile.usernames, reference.usernames)
        pwd_ratio, pwd_overlap = _containment(profile.passwords, reference.passwords)
        if (user_ratio >= user_containment and pwd_ratio >= pwd_containment
                and user_overlap >= min_overlap and pwd_overlap >= min_overlap):
            return {
                'reference': reference,
                'user_containment': round(user_ratio, 3),
                'pwd_containment': round(pwd_ratio, 3),
                'user_overlap': user_overlap,
                'pwd_overlap': pwd_overlap,
            }
    return None


def _member_dict(profile: SourceProfile, match: dict[str, Any] | None = None) -> dict[str, Any]:
    item = profile.to_dict()
    if match:
        reference = match['reference']
        item['matched_by'] = 'reference-dictionary'
        item['matched_reference'] = reference.id
        item['user_containment'] = match['user_containment']
        item['pwd_containment'] = match['pwd_containment']
    else:
        item['matched_by'] = 'same-day-similarity'
    return item


def _block_suggestions(members: list[dict[str, Any]], reference: ReferenceDictionary | None) -> dict[str, Any]:
    addresses = [str(member['ip']) for member in members]
    priority = 'high' if reference else 'medium'
    return {
        'priority': priority,
        'addresses': addresses,
        'cidrs': [address + '/32' for address in addresses],
        'policy': '只封单个 /32；不要把同 ASN、同托管商或整个 /24 直接当成同一组织。',
    }


def _abuse_draft(
    cluster_id: str,
    label: str,
    members: list[dict[str, Any]],
    reference: ReferenceDictionary | None,
    date: str,
) -> dict[str, Any]:
    addresses = [str(member['ip']) for member in members]
    to = (reference.abuse_to if reference and reference.abuse_to else '')
    cc = list(reference.abuse_cc) if reference else []
    subject_prefix = 'SUPPLEMENT to existing abuse case — ' if reference and reference.case_reference else ''
    subject = '%sRepeated SSH login attacks from %s%s' % (
        subject_prefix, addresses[0], (' (+%d more IPs)' % (len(addresses) - 1)) if len(addresses) > 1 else '')
    lines = [
        'We operate a self-hosted SSH honeypot that records unauthorized login attempts.',
        'The following source IP(s) performed automated SSH login attempts on TCP/2222.',
        'Activity date: %s (UTC+8). Cluster: %s — %s.' % (date or '-', cluster_id, label),
        'Source IP(s): ' + ', '.join(addresses),
        '',
        'Per-IP statistics:',
    ]
    for member in members:
        lines.append('  %s | events=%s | sessions=%s | login_attempts=%s | client=%s | ports=%s | username_sha256=%s | password_sha256=%s' % (
            member['ip'], member.get('events'), member.get('sessions'), member.get('login_attempts'),
            member.get('primary_client'), ','.join(sorted((member.get('ports') or {}).keys())),
            member.get('username_sha256'), member.get('password_sha256')))
    if reference and reference.case_reference:
        lines.append('')
        lines.append('This is a follow-up to existing case: %s' % reference.case_reference)
    lines.append('')
    lines.append('Raw JSON-line logs are available on request.')
    return {
        'to': to,
        'cc': cc,
        'subject': subject,
        'body': '\n'.join(lines),
        'auto_send': False,
    }


def cluster_sources(
    profiles: Iterable[SourceProfile] | dict[str, SourceProfile],
    references: Iterable[ReferenceDictionary] | None = None,
    *,
    date: str = '',
    min_events: int = 10,
    min_login: int = 5,
    user_jaccard: float = 0.60,
    pwd_jaccard: float = 0.60,
    reference_user_containment: float = 0.90,
    reference_pwd_containment: float = 0.90,
    reference_min_overlap: int = 50,
) -> dict[str, Any]:
    refs = list(references or [])
    all_profiles = _profile_list(profiles)
    candidates = [p for p in all_profiles if p.events >= min_events and p.login_attempts >= min_login]
    by_ip = {p.ip: p for p in candidates}

    matches: dict[str, dict[str, Any]] = {}
    for profile in candidates:
        match = _reference_match(
            profile, refs, reference_user_containment, reference_pwd_containment, reference_min_overlap)
        if match:
            matches[profile.ip] = match

    dsu = _DSU(by_ip)
    for index, left in enumerate(candidates):
        for right in candidates[index + 1:]:
            if left.primary_client != right.primary_client:
                continue
            if left.port_signature != right.port_signature:
                continue
            if (_jaccard(left.usernames, right.usernames) >= user_jaccard
                    and _jaccard(left.passwords, right.passwords) >= pwd_jaccard):
                dsu.union(left.ip, right.ip)

    components: dict[str, list[SourceProfile]] = defaultdict(list)
    for profile in candidates:
        components[dsu.find(profile.ip)].append(profile)

    ref_groups: dict[str, list[SourceProfile]] = defaultdict(list)
    normal_groups: list[list[SourceProfile]] = []
    for component in components.values():
        ref_ids = sorted({matches[profile.ip]['reference'].id for profile in component if profile.ip in matches})
        if len(ref_ids) == 1:
            ref_groups[ref_ids[0]].extend(component)
        elif len(ref_ids) > 1:
            for ref_id in ref_ids:
                ref_groups[ref_id].extend(
                    profile for profile in component
                    if profile.ip in matches and matches[profile.ip]['reference'].id == ref_id)
        else:
            normal_groups.append(component)

    clusters: list[dict[str, Any]] = []
    used: set[str] = set()
    references_by_id = {reference.id: reference for reference in refs}
    for ref_id, component in ref_groups.items():
        unique = {profile.ip: profile for profile in component}
        reference = references_by_id.get(ref_id)
        profiles_sorted = sorted(unique.values(), key=lambda profile: -profile.login_attempts)
        members = [_member_dict(profile, matches.get(profile.ip)) for profile in profiles_sorted]
        used.update(profile.ip for profile in profiles_sorted)
        cluster_id = ref_id
        label = reference.label if reference and reference.label else ref_id
        clusters.append({
            'cluster_id': cluster_id,
            'label': label,
            'kind': 'reference-match',
            'member_count': len(members),
            'members': members,
            'summary': {
                'total_events': sum(member['events'] for member in members),
                'total_login_attempts': sum(member['login_attempts'] for member in members),
                'first': min((member['first'] for member in members if member.get('first')), default=None),
                'last': max((member['last'] for member in members if member.get('last')), default=None),
            },
            'block_suggestions': _block_suggestions(members, reference),
            'abuse_draft': _abuse_draft(cluster_id, label, members, reference, date),
        })

    normal_groups = [group for group in normal_groups if len(group) >= 2]
    for index, component in enumerate(
            sorted(normal_groups, key=lambda group: -sum(profile.login_attempts for profile in group)), 1):
        members = [_member_dict(profile) for profile in sorted(component, key=lambda p: -p.login_attempts)]
        used.update(profile.ip for profile in component)
        client = component[0].primary_client
        ports = ','.join(component[0].port_signature)
        cluster_id = 'cluster-%02d' % index
        label = '相似字典簇 #%02d（%s / %s）' % (index, client, ports or '-')
        clusters.append({
            'cluster_id': cluster_id,
            'label': label,
            'kind': 'same-day-similarity',
            'member_count': len(members),
            'members': members,
            'summary': {
                'total_events': sum(member['events'] for member in members),
                'total_login_attempts': sum(member['login_attempts'] for member in members),
                'first': min((member['first'] for member in members if member.get('first')), default=None),
                'last': max((member['last'] for member in members if member.get('last')), default=None),
            },
            'block_suggestions': _block_suggestions(members, None),
            'abuse_draft': _abuse_draft(cluster_id, label, members, None, date),
        })

    clusters.sort(key=lambda cluster: (-cluster['summary']['total_login_attempts'], cluster['cluster_id']))
    unclustered = []
    for profile in sorted(all_profiles, key=lambda p: (-p.events, p.ip))[:30]:
        if profile.ip not in used:
            item = profile.to_dict()
            unclustered.append({
                'ip': item['ip'], 'events': item['events'],
                'login_attempts': item['login_attempts'], 'sessions': item['sessions'],
                'ports': item['ports'], 'primary_client': item['primary_client'],
            })

    return {
        'schema': SCHEMA,
        'date': date,
        'generated_at': datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        'rules': {
            'min_events': min_events, 'min_login': min_login,
            'same_day_user_jaccard': user_jaccard, 'same_day_pwd_jaccard': pwd_jaccard,
            'reference_user_containment': reference_user_containment,
            'reference_pwd_containment': reference_pwd_containment,
            'reference_min_overlap': reference_min_overlap,
        },
        'references': [
            {'id': reference.id, 'label': reference.label,
             'username_sha256': _set_sha256(reference.usernames),
             'password_sha256': _set_sha256(reference.passwords)}
            for reference in refs
        ],
        'profile_count': len(all_profiles),
        'candidate_count': len(candidates),
        'clusters': clusters,
        'unclustered_top': unclustered,
    }


def analyze_events(
    events: Iterable[dict[str, Any]],
    references: Iterable[ReferenceDictionary] | None = None,
    *,
    date: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    profiles = profile_sources(events, date=date)
    return cluster_sources(profiles, references, date=date or '', **kwargs)


def render_cluster_markdown(result: dict[str, Any]) -> str:
    lines = ['# 同源簇分析（%s）' % (result.get('date') or '-'), '']
    lines.append('> 被动聚合蜜罐日志；只按客户端指纹 + 端口集合 + 用户名/密码集合 Jaccard 或参照字典包含度聚类。')
    lines.append('')
    clusters = result.get('clusters') or []
    if not clusters:
        lines.append('未发现达到阈值的同源簇。')
        lines.append('')
    for cluster in clusters:
        lines.append('## %s — %s' % (cluster['cluster_id'], cluster['label']))
        lines.append('')
        lines.append('- 类型：%s；成员 %d；合计事件 %s；合计登录尝试 %s' % (
            cluster['kind'], cluster['member_count'],
            format(cluster['summary']['total_events'], ','),
            format(cluster['summary']['total_login_attempts'], ',')))
        lines.append('')
        lines.append('| IP | 事件 | 登录尝试 | 会话 | 去重用户名 | 去重密码 | 客户端 |')
        lines.append('| :--- | ---: | ---: | ---: | ---: | ---: | :--- |')
        for member in cluster['members']:
            lines.append('| %s | %s | %s | %s | %s | %s | %s |' % (
                member['ip'], format(member['events'], ','), format(member['login_attempts'], ','),
                format(member['sessions'], ','), member['unique_usernames'],
                member['unique_passwords'], member['primary_client']))
        lines.append('')
    unclustered = result.get('unclustered_top') or []
    if unclustered:
        lines.append('## 未入簇的高频源（Top 10，供人工复核）')
        lines.append('')
        lines.append('| IP | 事件 | 登录尝试 | 会话 | 端口 |')
        lines.append('| :--- | ---: | ---: | ---: | :--- |')
        for item in unclustered[:10]:
            lines.append('| %s | %s | %s | %s | %s |' % (
                item['ip'], format(item['events'], ','), format(item['login_attempts'], ','),
                format(item['sessions'], ','), ','.join(item['ports'].keys())))
        lines.append('')
    return '\n'.join(lines) + '\n'


def render_actions_markdown(result: dict[str, Any]) -> str:
    lines = ['# 同源簇处置建议（%s）' % (result.get('date') or '-'), '']
    lines.append('> 自动生成 /32 建议与 Abuse 邮件草稿；**不自动下发防火墙，也不自动发信**，需人工确认。')
    lines.append('')
    for cluster in result.get('clusters') or []:
        block = cluster.get('block_suggestions') or {}
        draft = cluster.get('abuse_draft') or {}
        lines.append('## %s — %s' % (cluster['cluster_id'], cluster['label']))
        lines.append('')
        lines.append('- 优先级：%s；建议 /32：%s' % (
            block.get('priority'), '、'.join(block.get('addresses') or [])))
        lines.append('- 策略：%s' % block.get('policy'))
        lines.append('- Abuse 收件：%s；抄送：%s' % (draft.get('to') or '（需查 RDAP）', '、'.join(draft.get('cc') or []) or '无'))
        lines.append('- 主题：%s' % draft.get('subject'))
        lines.append('')
        lines.append('```text')
        lines.append(draft.get('body') or '')
        lines.append('```')
        lines.append('')
    return '\n'.join(lines) + '\n'


def write_outputs(result: dict[str, Any], outdir: str, stem: str = 'threat-hunt') -> list[str]:
    """写出四份文件，返回路径列表；stem 为空时默认 threat-hunt。"""
    os.makedirs(outdir, exist_ok=True)
    prefix = stem or 'threat-hunt'
    paths = [
        os.path.join(outdir, prefix + '.clusters.json'),
        os.path.join(outdir, prefix + '.clusters.md'),
        os.path.join(outdir, prefix + '.cluster_actions.json'),
        os.path.join(outdir, prefix + '.cluster_actions.md'),
    ]
    with open(paths[0], 'w', encoding='utf-8') as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    with open(paths[1], 'w', encoding='utf-8') as handle:
        handle.write(render_cluster_markdown(result))
    actions = {
        'schema': 'aegis-threat-actions/v1',
        'date': result.get('date'),
        'generated_at': result.get('generated_at'),
        'policy': '建议仅作为 /32 封锁与 Abuse 草稿；不自动下发、不自动发送。',
        'clusters': [
            {
                'cluster_id': cluster['cluster_id'], 'label': cluster['label'],
                'kind': cluster['kind'],
                'block_suggestions': cluster.get('block_suggestions'),
                'abuse_draft': cluster.get('abuse_draft'),
            }
            for cluster in result.get('clusters') or []
        ],
    }
    with open(paths[2], 'w', encoding='utf-8') as handle:
        json.dump(actions, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    with open(paths[3], 'w', encoding='utf-8') as handle:
        handle.write(render_actions_markdown(result))
    return paths
