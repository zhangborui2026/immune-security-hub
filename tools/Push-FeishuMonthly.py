#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""攻击月报飞书推送（纯标准库，默认 dry-run）。

读取 `服务器攻击月报-<YYYY-MM>.json` 与 `电脑攻击月报-<YYYY-MM>.json`（兼容旧英文名），组装中文摘要
（text 或 post 富文本），经飞书自定义机器人 Webhook 推送到群。

用法（在仓库根目录）::

    python tools/Push-FeishuMonthly.py                     # 默认 dry-run，自动选最新月
    python tools/Push-FeishuMonthly.py --month 2026-11     # 指定月份，仍 dry-run
    python tools/Push-FeishuMonthly.py --send              # 真正推送（需配置 webhook）

安全约定
--------
* Webhook URL / 签名密钥**只从环境变量或配置文件读取**，不硬编码、不打印明文；
  日志里只显示脱敏后的地址（token 隐藏）。
* 默认 dry-run：只把将要发送的 JSON 打到 stdout，不发起任何网络请求。
* 通过 `--send` 显式开启推送；HTTP/飞书错误码非 0 时返回非 0 退出码。

配置读取顺序（前者优先）
------------------------
1. 环境变量：`FEISHU_WEBHOOK_URL` / `FEISHU_WEBHOOK` / `HONEYPOT_FEISHU_WEBHOOK` / `WEBHOOK_URL`；
   签名密钥：`FEISHU_WEBHOOK_SECRET` / `HONEYPOT_FEISHU_SECRET` / `WEBHOOK_SECRET`；
2. `--config <file>` 指向的 `.env` 或 JSON；
3. 默认候选文件：`<repo>/server/scripts/.env`、`/opt/opencanary/.env`、
   `<repo>/server/scripts/feishu.json`、`/opt/opencanary/feishu.json`。
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Tuple

#: 仓库根目录（tools/ 的上一级）
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
#: 月报默认目录（Windows 本机）
DEFAULT_REPORT_DIR = r'C:\Logs\reports\monthly'

#: 配置文件候选（.env / JSON；按顺序尝试，第一个有 WEBHOOK_URL 的生效）
DEFAULT_CONFIG_FILES = (
    os.path.join(REPO_ROOT, 'server', 'scripts', '.env'),
    '/opt/opencanary/.env',
    os.path.join(REPO_ROOT, 'server', 'scripts', 'feishu.json'),
    '/opt/opencanary/feishu.json',
)

#: 环境变量里的 webhook URL / 签名密钥候选名
ENV_URL_KEYS = ('FEISHU_WEBHOOK_URL', 'FEISHU_WEBHOOK',
                'HONEYPOT_FEISHU_WEBHOOK', 'WEBHOOK_URL')
ENV_SECRET_KEYS = ('FEISHU_WEBHOOK_SECRET', 'HONEYPOT_FEISHU_SECRET',
                   'WEBHOOK_SECRET')

#: 配置文件里的键名（兼容 .env 的 WEBHOOK_* 与 JSON 的小写写法）
FILE_URL_KEYS = ('WEBHOOK_URL', 'FEISHU_WEBHOOK_URL', 'feishu_webhook_url',
                 'webhook_url', 'webhook', 'url')
FILE_SECRET_KEYS = ('WEBHOOK_SECRET', 'FEISHU_WEBHOOK_SECRET',
                    'feishu_webhook_secret', 'webhook_secret', 'secret')

MONTH_RE = re.compile(r'^(?:attack-monthly-|服务器攻击月报-)(\d{4}-\d{2})(?:-server)?\.json$')
MONTH_ARG_RE = re.compile(r'^\d{4}-\d{2}$')


class ConfigError(RuntimeError):
    """webhook 配置缺失/不可用（消息里不包含密钥）。"""


# ---------------------------------------------------------------- 读取月报 JSON

def read_json_report(path: str) -> Tuple[Dict[str, Any], str]:
    """读取一个月报 JSON，返回 ``(data, error)``。

    文件不存在、JSON 损坏、顶层不是对象时**不抛异常**：
    data 为空 dict，error 为可读原因（渲染时会如实写"未读取到"）。
    """
    if not path:
        return {}, '未提供路径'
    if not os.path.isfile(path):
        return {}, '文件不存在：%s' % path
    try:
        with open(path, 'r', encoding='utf-8-sig') as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        return {}, '读取/解析失败：%s' % exc
    if not isinstance(data, dict):
        return {}, 'JSON 顶层不是对象'
    return data, ''


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _fmt_int(value: Any) -> str:
    return '{:,}'.format(_as_int(value))


def _pick(mapping: Dict[str, Any], keys: Sequence[str]) -> str:
    """大小写不敏感地取第一个非空值。"""
    if not isinstance(mapping, dict):
        return ''
    lowered = {str(key).lower(): value for key, value in mapping.items()}
    for key in keys:
        value = mapping.get(key)
        if value is None:
            value = lowered.get(key.lower())
        if value is not None and str(value).strip():
            return str(value).strip()
    return ''


# ---------------------------------------------------------------- 摘要组装

def _top_ip_lines(items: Any, top_n: int = 5) -> List[str]:
    lines: List[str] = []
    for index, item in enumerate((items or [])[:top_n], start=1):
        if isinstance(item, dict):
            ip = item.get('ip') or item.get('src_host') or item.get('host') or '?'
            count = item.get('count', 0)
        else:
            ip, count = str(item), 0
        lines.append('%d. %s（%s 次）' % (index, ip, _fmt_int(count)))
    return lines or ['（无数据）']


def _port_items(ports: Any) -> List[Dict[str, Any]]:
    """兼容 list[{'port','service','count'}] 与 dict{port: {...}} 两种结构。"""
    if isinstance(ports, dict):
        out: List[Dict[str, Any]] = []
        for port, info in ports.items():
            entry: Dict[str, Any] = {'port': str(port)}
            if isinstance(info, dict):
                entry.update(info)
            else:
                entry['count'] = info
            out.append(entry)
        return out
    return list(ports or [])


def _top_port_lines(ports: Any, top_n: int = 5) -> List[str]:
    lines: List[str] = []
    for index, item in enumerate(_port_items(ports)[:top_n], start=1):
        if not isinstance(item, dict):
            lines.append('%d. %s' % (index, item))
            continue
        port = item.get('port', '?')
        service = item.get('service') or 'unknown'
        count = item.get('count', 0)
        lines.append('%d. %s/%s（%s 次）' % (index, service, port, _fmt_int(count)))
    return lines or ['（无数据）']


def _coverage_line(server: Dict[str, Any]) -> str:
    """生成"采集覆盖 N/M 天（缺 X 天）"的如实描述。"""
    coverage = server.get('coverage')
    coverage = coverage if isinstance(coverage, list) else []
    missing = server.get('missing_days')
    missing = [str(day) for day in missing] if isinstance(missing, list) else []
    days_with_data = _as_int(server.get('days_with_data') or len(coverage), 0)
    days_in_month = _as_int(server.get('days_in_month'), 0)
    error_days = server.get('error_days')
    error_days = error_days if isinstance(error_days, list) else []

    if days_with_data and days_in_month:
        line = '采集覆盖：%d/%d 天' % (days_with_data, days_in_month)
        if missing:
            line += '（缺 %d 天：%s ~ %s）' % (len(missing), missing[0], missing[-1])
        elif days_with_data < days_in_month:
            line += '（有 %d 天无数据）' % (days_in_month - days_with_data)
        if error_days:
            line += '；另有 %d 天解析异常' % len(error_days)
        return line
    return '采集覆盖：未读取到（缺 days_with_data/days_in_month 字段）'


def _local_alerts_lines(local: Dict[str, Any]) -> List[str]:
    alerts = local.get('alerts') or {}
    if not isinstance(alerts, dict) or not alerts:
        return ['本机告警：未读取到']
    total = _as_int(alerts.get('total'), 0)
    by_level = alerts.get('by_level') or {}
    if not isinstance(by_level, dict):
        by_level = {}
    high = _as_int(alerts.get('high', by_level.get('high', 0)), 0)
    medium = _as_int(by_level.get('medium', 0), 0)
    low = _as_int(by_level.get('low', 0), 0)
    lines = ['本机告警：%s 条（high %s / medium %s / low %s）'
             % (_fmt_int(total), _fmt_int(high), _fmt_int(medium), _fmt_int(low))]
    by_rule = alerts.get('by_rule') or {}
    if isinstance(by_rule, dict) and by_rule:
        top_rules = sorted(by_rule.items(), key=lambda kv: (-_as_int(kv[1], 0), str(kv[0])))[:3]
        lines.append('告警 TOP3 规则：' + '、'.join(
            '%s（%s）' % (rule, _fmt_int(count)) for rule, count in top_rules))
    return lines


def _local_respond_lines(local: Dict[str, Any]) -> List[str]:
    respond = local.get('respond') or {}
    if not isinstance(respond, dict) or not respond:
        return ['自动查杀：未读取到']
    total = _as_int(respond.get('total'), 0)
    by_result = respond.get('by_result') or {}
    if not isinstance(by_result, dict):
        by_result = {}
    terminated = _as_int(by_result.get('terminated'), 0)
    pending = _as_int(by_result.get('contained-pending'), 0)
    if not total and (terminated or pending):
        total = terminated + pending
    line = '自动查杀/处置：%s 次（终止 %s / 隔离待确认 %s）' % (
        _fmt_int(total), _fmt_int(terminated), _fmt_int(pending))
    return [line]


def _hardening_line(local: Dict[str, Any]) -> str:
    hardening = local.get('hardening') or {}
    if not isinstance(hardening, dict) or not hardening.get('available'):
        return '自身加固：未采集到结果'
    verdict = hardening.get('verdict') or 'UNKNOWN'
    passed = _as_int(hardening.get('pass'), 0)
    failed = _as_int(hardening.get('fail'), 0)
    total = passed + failed
    when = hardening.get('time') or ''
    line = '自身加固：%s（%s/%s 项通过' % (verdict, passed, total)
    if when:
        line += '，检查时间 %s' % when
    line += '）'
    if failed:
        line += '；失败 %d 项' % failed
    return line


def build_summary_lines(month: str, server: Optional[Dict[str, Any]],
                        local: Optional[Dict[str, Any]],
                        report_files: Optional[Dict[str, str]] = None,
                        server_error: str = '', local_error: str = '',
                        now: Optional[str] = None) -> List[str]:
    """把 server/local 月报数据渲染成中文摘要行（纯函数，可测试）。"""
    server = server or {}
    local = local or {}
    files = report_files or {}
    lines: List[str] = ['【攻击月报】%s' % month]
    lines.append('生成时间：%s' % (now or datetime.now().astimezone().isoformat(timespec='seconds')))
    lines.append('')

    # 服务器（蜜罐）
    lines.append('■ 服务器（蜜罐）')
    if not server:
        lines.append('服务器数据：未读取到（%s）' % (server_error or '文件不存在'))
    else:
        lines.append('事件总数：%s 条' % _fmt_int(server.get('events_total')))
        lines.append(_coverage_line(server))
        unique_note = server.get('unique_ips_note') or ''
        if server.get('unique_ips_per_day_sum') is not None:
            line = '独立 IP（按天累加）：%s' % _fmt_int(server.get('unique_ips_per_day_sum'))
            if unique_note:
                line += '（跨天未去重）'
            lines.append(line)
        lines.append('攻击源 TOP5：')
        lines.extend(_top_ip_lines(server.get('top_ips'), 5))
        lines.append('端口 TOP5：')
        lines.extend(_top_port_lines(server.get('ports'), 5))

    # 本机（Windows）
    lines.append('')
    lines.append('■ 本机（Windows）')
    if not local:
        lines.append('本机数据：未读取到（%s）' % (local_error or '文件不存在'))
    else:
        lines.extend(_local_alerts_lines(local))
        lines.extend(_local_respond_lines(local))
        lines.append(_hardening_line(local))

    # 月报文件
    lines.append('')
    lines.append('■ 月报文件')
    file_lines = []
    for key, label in (('docx', 'DOCX'), ('pdf', 'PDF')):
        path = (files.get(key) or '').strip()
        if path:
            file_lines.append('%s：%s' % (label, path))
    lines.extend(file_lines or ['未找到 docx/pdf 文件（仅有 JSON 数据）'])

    # 数据口径说明
    lines.append('')
    lines.append('说明：缺失日期未纳入统计，数字以有效采集天数为准；'
                 '服务器 IP 为本地未脱敏版本，对外分享前需先脱敏。')
    return lines


def build_message(month: str, server: Optional[Dict[str, Any]],
                  local: Optional[Dict[str, Any]],
                  report_files: Optional[Dict[str, str]] = None,
                  msg_format: str = 'post', now: Optional[str] = None,
                  server_error: str = '', local_error: str = '') -> Dict[str, Any]:
    """组装飞书消息体（``post`` 富文本或 ``text`` 纯文本）。"""
    lines = build_summary_lines(month, server, local, report_files,
                                server_error=server_error,
                                local_error=local_error, now=now)
    if msg_format == 'text':
        return {'msg_type': 'text', 'content': {'text': '\n'.join(lines)}}
    # post 的标题由 title 单独承载，正文去掉第一行"【攻击月报】..."，避免重复
    paragraphs = [[{'tag': 'text', 'text': line}] for line in lines[1:]]
    return {
        'msg_type': 'post',
        'content': {
            'post': {
                'zh_cn': {
                    'title': '攻击月报 · %s' % month,
                    'content': paragraphs,
                }
            }
        },
    }


# ---------------------------------------------------------------- webhook 配置

def load_config_file(path: str) -> Dict[str, Any]:
    """读取 .env 或 JSON 配置为 dict；失败抛 :class:`ConfigError`（不含密钥）。"""
    if not os.path.isfile(path):
        raise ConfigError('配置文件不存在：%s' % path)
    try:
        with open(path, 'r', encoding='utf-8-sig') as handle:
            text = handle.read()
    except OSError as exc:
        raise ConfigError('配置文件读取失败：%s（%s）' % (path, exc))
    if path.lower().endswith('.json') or text.lstrip().startswith('{'):
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ConfigError('配置文件 JSON 解析失败：%s（%s）' % (path, exc))
        if not isinstance(data, dict):
            raise ConfigError('配置文件 JSON 顶层不是对象：%s' % path)
        return dict(data)
    values: Dict[str, Any] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, _, value = line.partition('=')
        value = value.strip().strip('"').strip("'")
        if key.strip():
            values[key.strip()] = value
    return values


def resolve_webhook_config(explicit_path: Optional[str] = None,
                           env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """解析 webhook 配置，返回 ``{'url','secret','source'}``。

    ``source`` 只用于说明来源（环境变量 / 文件路径），**不包含密钥**。
    配置缺失时抛 :class:`ConfigError`，消息里给出可操作的修复建议。
    """
    env = os.environ if env is None else env
    url = _pick(env, ENV_URL_KEYS)
    secret = _pick(env, ENV_SECRET_KEYS)
    if url:
        return {'url': url, 'secret': secret, 'source': '环境变量'}

    candidates: List[str] = [explicit_path] if explicit_path else list(DEFAULT_CONFIG_FILES)
    last_error = ''
    for candidate in candidates:
        if not candidate:
            continue
        try:
            values = load_config_file(candidate)
        except ConfigError as exc:
            last_error = str(exc)
            continue
        file_url = _pick(values, FILE_URL_KEYS)
        if file_url:
            return {
                'url': file_url,
                'secret': _pick(values, FILE_SECRET_KEYS) or secret,
                'source': '配置文件：%s' % candidate,
            }
        last_error = '配置文件 %s 中缺少 WEBHOOK_URL' % candidate

    hint = ('未配置飞书 webhook：请设置环境变量 FEISHU_WEBHOOK_URL（兼容 WEBHOOK_URL / '
            'HONEYPOT_FEISHU_WEBHOOK），或用 --config 指向含 WEBHOOK_URL 的 .env/JSON 文件。'
            '可先用 --dry-run 检查消息内容。')
    if explicit_path:
        raise ConfigError('%s（%s）' % (hint, last_error) if last_error else hint)
    raise ConfigError(hint)


def mask_webhook(url: str) -> str:
    """脱敏显示 webhook：只保留 scheme/host，隐藏 token/path。"""
    if not url:
        return '（未配置）'
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme and parts.netloc:
            return '%s://%s/…（token 已隐藏）' % (parts.scheme, parts.netloc)
    except ValueError:
        pass
    return '（已配置，内容已隐藏）'


# ---------------------------------------------------------------- 签名与发送

def feishu_signature(secret: str, timestamp: Optional[int] = None) -> Tuple[str, str]:
    """飞书自定义机器人签名：``timestamp + "\\n" + secret`` → HMAC-SHA256 → Base64。

    与服务器 `weekly_audit._feishu_sign()` 的算法保持一致（同一机器人密钥通用）。
    """
    ts = str(int(time.time() if timestamp is None else timestamp))
    string_to_sign = '%s\n%s' % (ts, secret)
    digest = hmac.new(string_to_sign.encode('utf-8'), digestmod=hashlib.sha256).digest()
    return ts, base64.b64encode(digest).decode('ascii')


def send_webhook(url: str, payload: Dict[str, Any], secret: str = '',
                 timeout: float = 10.0, timestamp: Optional[int] = None) -> Dict[str, Any]:
    """POST 消息到飞书 webhook，返回 ``{'ok','status','body','error'}``。

    不抛网络异常：HTTP 错误、连接失败、飞书业务错误码都折叠为 ``ok=False``。
    """
    body = dict(payload)
    if secret:
        ts, sign = feishu_signature(secret, timestamp)
        body['timestamp'] = ts
        body['sign'] = sign
    data = json.dumps(body, ensure_ascii=False).encode('utf-8')
    request = urllib.request.Request(
        url, data=data,
        headers={'Content-Type': 'application/json; charset=utf-8'},
        method='POST',
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = getattr(response, 'status', 200)
            raw = response.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode('utf-8', 'replace')
        except Exception:  # noqa: BLE001 - 读取错误响应体失败不覆盖原始错误
            raw = ''
        return {'ok': False, 'status': exc.code, 'body': raw,
                'error': 'HTTP %s' % exc.code}
    except (urllib.error.URLError, OSError) as exc:
        return {'ok': False, 'status': 0, 'body': '', 'error': '网络错误：%s' % exc}

    result: Dict[str, Any] = {'ok': 200 <= status < 300, 'status': status,
                              'body': raw, 'error': ''}
    try:
        parsed = json.loads(raw)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        code = parsed.get('code')
        status_code = parsed.get('StatusCode')
        if code not in (None, 0):
            result['ok'] = False
            result['error'] = '飞书返回错误 code=%s msg=%s' % (code, parsed.get('msg'))
        elif status_code not in (None, 0):
            result['ok'] = False
            result['error'] = '飞书返回错误 StatusCode=%s' % status_code
    return result


# ---------------------------------------------------------------- 月报发现

def find_latest_month(report_dir: str) -> str:
    """在报告目录里找最新月份（按文件名 YYYY-MM 排序）。"""
    if not os.path.isdir(report_dir):
        return ''
    months: List[str] = []
    for name in os.listdir(report_dir):
        match = MONTH_RE.match(name)
        if match:
            months.append(match.group(1))
    return max(months) if months else ''


def report_paths(report_dir: str, month: str) -> Dict[str, str]:
    cn_server = os.path.join(report_dir, '服务器攻击月报-%s.json' % month)
    cn_local = os.path.join(report_dir, '电脑攻击月报-%s.json' % month)
    cn_server_pdf = os.path.join(report_dir, '服务器攻击月报-%s.pdf' % month)
    cn_local_pdf = os.path.join(report_dir, '电脑攻击月报-%s.pdf' % month)
    if os.path.exists(cn_server) or os.path.exists(cn_local):
        return {
            'server_json': cn_server,
            'local_json': cn_local,
            'docx': '',
            'pdf': cn_server_pdf if os.path.exists(cn_server_pdf) else cn_local_pdf,
        }
    base = 'attack-monthly-%s' % month
    return {
        'server_json': os.path.join(report_dir, base + '-server.json'),
        'local_json': os.path.join(report_dir, base + '-local.json'),
        'docx': os.path.join(report_dir, base + '.docx'),
        'pdf': os.path.join(report_dir, base + '.pdf'),
    }


def load_month_data(report_dir: str, month: str) -> Dict[str, Any]:
    """读取某月的 server/local JSON 与可用的 docx/pdf 路径。"""
    paths = report_paths(report_dir, month)
    server, server_error = read_json_report(paths['server_json'])
    local, local_error = read_json_report(paths['local_json'])
    files = {
        'docx': paths['docx'] if os.path.isfile(paths['docx']) else '',
        'pdf': paths['pdf'] if os.path.isfile(paths['pdf']) else '',
    }
    return {
        'server': server,
        'local': local,
        'files': files,
        'server_error': server_error,
        'local_error': local_error,
        'paths': paths,
    }


# ---------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='Push-FeishuMonthly',
        description='把攻击月报 JSON 组装成飞书摘要并推送（默认 dry-run，不联网）')
    parser.add_argument('--month', help='月份 YYYY-MM；默认自动选择报告目录里最新的月报')
    parser.add_argument('--report-dir', default=DEFAULT_REPORT_DIR,
                        help='月报目录（默认 %s）' % DEFAULT_REPORT_DIR)
    parser.add_argument('--format', choices=('post', 'text'), default='post',
                        help='消息格式：post 富文本（默认）或 text 纯文本')
    parser.add_argument('--config', help='webhook 配置（.env 或 JSON）；默认读环境变量与候选文件')
    parser.add_argument('--timeout', type=float, default=10.0,
                        help='发送超时秒数（默认 10）')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--dry-run', action='store_true',
                       help='只打印将要发送的 JSON，不联网（默认行为）')
    group.add_argument('--send', action='store_true',
                       help='真正 POST 到飞书 webhook（需要配置）')
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    month = args.month or find_latest_month(args.report_dir)
    if not month:
        print('[错误] 未找到月报：%s 下没有 attack-monthly-*-server.json' % args.report_dir,
              file=sys.stderr)
        return 1
    if not MONTH_ARG_RE.match(month):
        print('[错误] --month 格式应为 YYYY-MM：%s' % month, file=sys.stderr)
        return 1

    data = load_month_data(args.report_dir, month)
    if not data['server'] and not data['local']:
        print('[错误] 未找到月报 JSON：%s / %s'
              % (data['paths']['server_json'], data['paths']['local_json']),
              file=sys.stderr)
        return 1

    payload = build_message(
        month, data['server'], data['local'], data['files'],
        msg_format=args.format,
        server_error='' if data['server'] else data['server_error'],
        local_error='' if data['local'] else data['local_error'],
    )

    if not args.send:
        # dry-run：先提示配置状态（脱敏），再把将发送的 JSON 打到 stdout
        try:
            config = resolve_webhook_config(args.config)
            print('[配置] webhook 已配置：%s（来源：%s）'
                  % (mask_webhook(config['url']), config['source']), file=sys.stderr)
        except ConfigError as exc:
            print('[配置] %s' % exc, file=sys.stderr)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    try:
        config = resolve_webhook_config(args.config)
    except ConfigError as exc:
        print('[错误] %s' % exc, file=sys.stderr)
        return 1

    print('[发送] 月报 %s → %s（来源：%s）'
          % (month, mask_webhook(config['url']), config['source']), file=sys.stderr)
    result = send_webhook(config['url'], payload, secret=config.get('secret', ''),
                          timeout=args.timeout)
    if result['ok']:
        print('[成功] HTTP %s，飞书已接收 %s 攻击月报摘要'
              % (result['status'], month), file=sys.stderr)
        return 0
    print('[失败] HTTP %s：%s' % (result['status'], result['error'] or '未知错误'),
          file=sys.stderr)
    if result['body']:
        print('[响应] %s' % result['body'][:500], file=sys.stderr)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
