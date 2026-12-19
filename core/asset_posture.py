"""资产加固审计：SSH 配置、authorized_keys 卫生与监听面（纯标准库、只读解析）。

输入是已经采集好的文本（`sshd -T`、`authorized_keys`、`ss -lntp`），模块本身
不登录主机、不修改配置，便于在离线环境与测试中复核结论。

安全检查项：
  · PasswordAuthentication / PermitRootLogin / PermitEmptyPasswords
  · authorized_keys 重复、占位注释，以及已知恶意公钥哈希 IOC
  · 22 / 2222 / 3306 等监听端口对应的进程（区分真实数据库与蜜罐诱饵）
"""
from __future__ import annotations

import base64
import hashlib
import re
import shlex
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

SCHEMA = 'aegis-posture-audit/v1'
SEVERITY_ORDER = {'info': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}

# 事件响应中提取的 mdrfckr 相关公钥/authorized_keys 哈希 IOC。
# 匹配时同时检查：显式哈希文本、公钥 blob 的 SHA256、整行文本的 SHA256。
KNOWN_BAD_SSH_KEY_SHA256 = {
    'a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2': 'mdrfckr-ssh-key-ioc',
}
PLACEHOLDER_COMMENTS = frozenset(('your_email@example.com', 'user@example.com', 'email@example.com'))

_LISTEN_RE = re.compile(r'^\s*LISTEN\s+\d+\s+\d+\s+(\S+)\s+\S+\s+(.*)$')
_PROCESS_RE = re.compile(r'"([^"]+)"')
_DB_PROCESSES = frozenset(('mysqld', 'mariadbd', 'mysql', 'mariadb'))
_HONEYPOT_PROCESSES = frozenset(('twistd', 'opencanary', 'python', 'python3'))


@dataclass
class Finding:
    section: str
    check: str
    severity: str
    title: str
    evidence: str = ''
    remediation: str = ''

    def to_dict(self) -> dict[str, Any]:
        return {
            'section': self.section,
            'check': self.check,
            'severity': self.severity,
            'title': self.title,
            'evidence': self.evidence,
            'remediation': self.remediation,
        }


def _finding(section: str, check: str, severity: str, title: str,
             evidence: str = '', remediation: str = '') -> Finding:
    return Finding(section, check, severity, title, evidence, remediation)


def _highest_severity(findings: Iterable[Finding]) -> str:
    current = 'info'
    for finding in findings:
        if SEVERITY_ORDER.get(finding.severity, 0) > SEVERITY_ORDER.get(current, 0):
            current = finding.severity
    return current


def _severity_counts(findings: Iterable[Finding]) -> dict[str, int]:
    counts = {name: 0 for name in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def parse_sshd_effective(text: str) -> dict[str, str]:
    """解析 `sshd -T` 输出；键统一小写，值保留完整字符串。"""
    settings: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        settings[parts[0].lower()] = parts[1].strip().lower()
    return settings


def audit_sshd(settings: Mapping[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    if not settings:
        findings.append(_finding(
            'sshd', 'parse', 'medium', '未解析到 sshd -T 配置',
            remediation='确认采集命令成功执行，例如 sshd -T。'))
        return findings
    if settings.get('passwordauthentication') != 'no':
        findings.append(_finding(
            'sshd', 'passwordauthentication', 'high', 'SSH 密码认证仍可能开启',
            'passwordauthentication=%s' % settings.get('passwordauthentication', '<missing>'),
            '设置 PasswordAuthentication no，并保留密钥登录回退路径。'))
    root_login = settings.get('permitrootlogin')
    if root_login == 'yes':
        findings.append(_finding(
            'sshd', 'permitrootlogin', 'high', 'root 允许密码/任意方式登录',
            'permitrootlogin=yes', '设置 PermitRootLogin prohibit-password 或 no。'))
    elif root_login not in ('no', 'prohibit-password', 'without-password', 'forced-commands-only'):
        findings.append(_finding(
            'sshd', 'permitrootlogin', 'medium', '无法确认 root 登录被限制',
            'permitrootlogin=%s' % (root_login or '<missing>'),
            '设置 PermitRootLogin prohibit-password。'))
    if settings.get('permitemptypasswords') == 'yes':
        findings.append(_finding(
            'sshd', 'permitemptypasswords', 'high', '允许空密码',
            'permitemptypasswords=yes', '设置 PermitEmptyPasswords no。'))
    if settings.get('pubkeyauthentication') == 'no':
        findings.append(_finding(
            'sshd', 'pubkeyauthentication', 'medium', '公钥认证被关闭',
            'pubkeyauthentication=no', '至少保留 PubkeyAuthentication yes。'))
    if settings.get('kbdinteractiveauthentication') == 'yes':
        findings.append(_finding(
            'sshd', 'kbdinteractiveauthentication', 'medium', '键盘交互认证开启',
            'kbdinteractiveauthentication=yes',
            '如无 PAM/OTP 依赖，设置 KbdInteractiveAuthentication no。'))
    max_tries = settings.get('maxauthtries', '')
    try:
        if int(max_tries) > 6:
            findings.append(_finding(
                'sshd', 'maxauthtries', 'low', '单连接尝试次数偏高',
                'maxauthtries=%s' % max_tries, '可降为 6 或更低。'))
    except ValueError:
        pass
    methods = settings.get('authenticationmethods', '')
    if any(word in methods for word in ('password', 'keyboard-interactive')):
        findings.append(_finding(
            'sshd', 'authenticationmethods', 'medium', 'AuthenticationMethods 含口令类方式',
            'authenticationmethods=%s' % methods,
            '优先使用 publickey，或 publickey,keyboard-interactive（OTP）。'))
    return findings


def audit_sshd_text(text: str) -> dict[str, Any]:
    settings = parse_sshd_effective(text)
    findings = audit_sshd(settings)
    return {'settings': settings, 'findings': [item.to_dict() for item in findings]}


def _banned_map(banned_sha256: Iterable[str] | Mapping[str, str] | None) -> dict[str, str]:
    result = dict(KNOWN_BAD_SSH_KEY_SHA256)
    if banned_sha256 is None:
        return result
    if isinstance(banned_sha256, Mapping):
        result.update({str(key).lower(): str(value) for key, value in banned_sha256.items()})
    elif isinstance(banned_sha256, str):
        result[banned_sha256.lower()] = 'custom-ioc'
    else:
        for item in banned_sha256:
            result[str(item).lower()] = 'custom-ioc'
    return result


def _parse_authorized_key(line: str) -> dict[str, str] | None:
    try:
        tokens = shlex.split(line, posix=True)
    except ValueError:
        tokens = line.split()
    for index, token in enumerate(tokens):
        if token in ('ssh-rsa', 'ssh-ed25519', 'ssh-dss') or token.startswith(
                ('ssh-', 'ecdsa-', 'sk-')):
            if index + 1 >= len(tokens):
                return None
            return {
                'type': token,
                'key': tokens[index + 1],
                'comment': ' '.join(tokens[index + 2:]),
                'raw': line,
            }
    return None


def audit_authorized_keys(
    text: str,
    banned_sha256: Iterable[str] | Mapping[str, str] | None = None,
    placeholder_comments: Iterable[str] | None = None,
) -> dict[str, Any]:
    banned = _banned_map(banned_sha256)
    placeholders = {item.lower() for item in (placeholder_comments or PLACEHOLDER_COMMENTS)}
    findings: list[Finding] = []
    parsed: list[dict[str, str]] = []
    malformed = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        item = _parse_authorized_key(line)
        if not item:
            malformed += 1
            continue
        parsed.append(item)

    if malformed:
        findings.append(_finding(
            'authorized_keys', 'parse', 'low', '存在无法解析的 authorized_keys 行',
            '无法解析 %d 行，请人工确认是否包含选项或注释格式。' % malformed))

    seen: dict[tuple[str, str], int] = {}
    keys: list[dict[str, Any]] = []
    banned_hits: dict[str, list[str]] = {}
    placeholder_hits = 0
    missing_comment = 0
    for item in parsed:
        key_id = (item['type'], item['key'])
        seen[key_id] = seen.get(key_id, 0) + 1
        try:
            blob = base64.b64decode(item['key'], validate=False)
        except (ValueError, TypeError):
            blob = b''
        digest = hashlib.sha256(blob).hexdigest() if blob else ''
        fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=') if blob else ''
        line_sha = hashlib.sha256(item['raw'].encode('utf-8')).hexdigest()
        composite = {digest, line_sha}
        for bad_hash, label in banned.items():
            if bad_hash in composite or bad_hash in item['raw'].lower():
                banned_hits.setdefault(bad_hash, []).append('%s (%s)' % (fingerprint or 'unparsed', label))
        comment = item['comment'].strip()
        if not comment:
            missing_comment += 1
        elif comment.lower() in placeholders:
            placeholder_hits += 1
        keys.append({
            'type': item['type'],
            'fingerprint': fingerprint,
            'key_sha256': digest,
            'comment': comment,
            'line_sha256': line_sha,
        })

    duplicate_count = sum(count - 1 for count in seen.values() if count > 1)
    if duplicate_count:
        findings.append(_finding(
            'authorized_keys', 'duplicates', 'low', 'authorized_keys 存在重复公钥',
            '重复行数：%d；唯一公钥：%d。' % (duplicate_count, len(seen)),
            '保留一行即可；删除前先备份并确认当前登录密钥仍可用。'))
    if placeholder_hits:
        findings.append(_finding(
            'authorized_keys', 'placeholder-comment', 'low', '公钥注释仍是占位符',
            '占位注释：%d 行。' % placeholder_hits,
            '把注释改成可追溯的负责人/工单标识。'))
    if missing_comment:
        findings.append(_finding(
            'authorized_keys', 'missing-comment', 'info', '部分公钥没有注释',
            '%d 行无注释。' % missing_comment, '补充负责人或用途注释便于审计。'))
    for bad_hash, hits in banned_hits.items():
        findings.append(_finding(
            'authorized_keys', 'banned-key', 'critical', 'authorized_keys 命中已知恶意公钥哈希 IOC',
            'IOC=%s；命中：%s' % (bad_hash, '; '.join(hits)),
            '立即隔离该公钥，核查对应私钥是否泄露，并轮换全部运维密钥。'))

    return {
        'keys': keys,
        'unique_keys': len(seen),
        'duplicate_count': duplicate_count,
        'banned_hits': {key: value for key, value in banned_hits.items()},
        'findings': [item.to_dict() for item in findings],
    }


def audit_listeners(text: str) -> dict[str, Any]:
    listeners: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        match = _LISTEN_RE.match(raw_line)
        if not match:
            continue
        address, rest = match.group(1), match.group(2)
        port_text = address.rsplit(':', 1)[-1]
        if not port_text.isdigit():
            continue
        port = int(port_text)
        process_match = _PROCESS_RE.search(rest)
        process = process_match.group(1) if process_match else ''
        listeners.append({'address': address, 'port': port, 'process': process})

    findings: list[Finding] = []
    for item in listeners:
        address, port, process = item['address'], item['port'], item['process']
        host = address.rsplit(':', 1)[0].strip('[]')
        public = not (host.startswith('127.') or host in ('::1', 'localhost'))
        if port == 3306 and process in _DB_PROCESSES:
            findings.append(_finding(
                'listeners', 'mysql-exposed', 'high' if public else 'info',
                '真实 MySQL/MariaDB 监听 3306%s' % ('（全接口）' if public else '（仅本机）'),
                'address=%s process=%s' % (address, process),
                '确认是否生产库；如为真实库，改为 127.0.0.1 并核对安全组/UFW。'))
        elif port == 3306 and process in _HONEYPOT_PROCESSES:
            findings.append(_finding(
                'listeners', 'honeypot-3306', 'info', '3306 由诱饵进程监听（疑似 OpenCanary）',
                'address=%s process=%s' % (address, process),
                '保留为蜜罐采集；不要把 3306 误判为生产数据库。'))
        elif port == 2222 and process == 'sshd':
            findings.append(_finding(
                'listeners', 'sshd-2222', 'medium', '真实 sshd 监听 2222（非标准端口）',
                'address=%s process=%s' % (address, process),
                '确认是否预期；如是真实 sshd，仍需限制来源并关闭密码认证。'))
        elif port == 2222 and process in _HONEYPOT_PROCESSES:
            findings.append(_finding(
                'listeners', 'honeypot-2222', 'info', '2222 由诱饵进程监听（SSH 蜜罐）',
                'address=%s process=%s' % (address, process), '无需按生产 SSH 处理。'))
        elif port == 22 and process == 'sshd' and public:
            findings.append(_finding(
                'listeners', 'sshd-22', 'info', 'sshd 在 22 端口监听',
                'address=%s process=%s' % (address, process),
                '确认 UFW/安全组仅放行运维白名单或 WireGuard 网段。'))
        elif port in (8021, 8081, 8090) and process in _HONEYPOT_PROCESSES:
            findings.append(_finding(
                'listeners', 'honeypot-port-%d' % port, 'info', '%d 由诱饵进程监听' % port,
                'address=%s process=%s' % (address, process), '属于蜜罐采集端口。'))

    return {'listeners': listeners, 'findings': [item.to_dict() for item in findings]}


def _coerce_finding(section: str, raw: dict[str, Any]) -> Finding:
    return Finding(
        section=section,
        check=str(raw.get('check') or ''),
        severity=str(raw.get('severity') or 'info'),
        title=str(raw.get('title') or ''),
        evidence=str(raw.get('evidence') or ''),
        remediation=str(raw.get('remediation') or ''),
    )


def run_posture_audit(
    *,
    sshd_text: str | None = None,
    authorized_keys_text: str | None = None,
    listeners_text: str | None = None,
    banned_sha256: Iterable[str] | Mapping[str, str] | None = None,
) -> dict[str, Any]:
    sections: dict[str, Any] = {}
    all_findings: list[Finding] = []
    if sshd_text is not None:
        sshd = audit_sshd_text(sshd_text)
        sections['sshd'] = sshd
        all_findings.extend(_coerce_finding('sshd', item) for item in sshd['findings'])
    if authorized_keys_text is not None:
        keys = audit_authorized_keys(authorized_keys_text, banned_sha256=banned_sha256)
        sections['authorized_keys'] = keys
        all_findings.extend(_coerce_finding('authorized_keys', item) for item in keys['findings'])
    if listeners_text is not None:
        listeners = audit_listeners(listeners_text)
        sections['listeners'] = listeners
        all_findings.extend(_coerce_finding('listeners', item) for item in listeners['findings'])

    return {
        'schema': SCHEMA,
        'generated_at': datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        'sections': sections,
        'findings': [item.to_dict() for item in all_findings],
        'summary': {
            'total': len(all_findings),
            'by_severity': _severity_counts(all_findings),
            'highest': _highest_severity(all_findings) if all_findings else 'info',
        },
    }


def has_blocking_findings(result: Mapping[str, Any]) -> bool:
    """存在 high/critical 时返回 True（CLI 用它决定退出码 2）。"""
    findings = result.get('findings') or []
    return any(str(item.get('severity', '')).lower() in ('high', 'critical') for item in findings)
