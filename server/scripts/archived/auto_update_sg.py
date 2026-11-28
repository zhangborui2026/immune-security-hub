#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
auto_update_sg.py
=================
本机动态公网 IP 变化时，自动把阿里云 ECS 安全组"指定端口"的入方向白名单
从"旧 IP"替换为"新 IP"，保持白名单机制（绝不写入 0.0.0.0/0）。

用法（由 Windows 任务计划每 10 分钟调用，也可手动运行）：
    python auto_update_sg.py              # 正常执行
    python auto_update_sg.py --dry-run    # 演练：只查询+打印，不改安全组

设计要点：
1. 白名单：只撤销"源 = 旧IP(/32)"且"协议TCP / 目标端口"的入方向规则，
   再新增"源 = 新IP/32"。其它 IP 的放行规则一律不动。
2. 幂等：新 IP 规则已存在则跳过新增；IP 未变化则直接退出（不调用阿里云 API）。
3. 容错：获取公网 IP 与 API 调用均带重试；失败写日志，且不更新 current_ip.txt。
4. 路径：所有文件路径都基于本脚本所在目录解析，与任务计划程序的 CWD 无关。
5. 仅支持 IPv4（当前上下文为公网 IPv4）。
"""

import json
import logging
import os
import re
import sys
import time

import requests
from aliyunsdkcore.client import AcsClient
from aliyunsdkecs.request.v20140526.AuthorizeSecurityGroupRequest import (
    AuthorizeSecurityGroupRequest,
)
from aliyunsdkecs.request.v20140526.DescribeSecurityGroupAttributeRequest import (
    DescribeSecurityGroupAttributeRequest,
)
from aliyunsdkecs.request.v20140526.RevokeSecurityGroupRequest import RevokeSecurityGroupRequest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_FILE   = os.path.join(SCRIPT_DIR, '.env')
IP_FILE    = os.path.join(SCRIPT_DIR, 'current_ip.txt')
LOG_DIR    = os.path.join(SCRIPT_DIR, 'logs')
LOG_FILE   = os.path.join(LOG_DIR, 'auto_sg.log')

IP_ENDPOINTS = [
    'https://ip.3322.net',
    'https://ifconfig.me/ip',
    'https://api.ipify.org',
]

IP_TIMEOUT  = 8
IP_RETRIES  = 3
API_RETRIES = 3
RETRY_DELAY = 3

DRY_RUN = '--dry-run' in sys.argv

IPV4_RE = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')


def setup_logger():
    os.makedirs(LOG_DIR, exist_ok=True)
    logger = logging.getLogger('auto_sg')
    logger.setLevel(logging.INFO)
    if logger.handlers:
        return logger
    fmt = logging.Formatter('%(asctime)s [%(levelname)s] %(message)s')
    fh = logging.FileHandler(LOG_FILE, encoding='utf-8')
    fh.setFormatter(fmt)
    logger.addHandler(fh)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    return logger

logger = setup_logger()


def load_env(path):
    env = {}
    if os.path.exists(path):
        with open(path, encoding='utf-8') as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                key, val = line.split('=', 1)
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                if key:
                    env[key] = val
    for k in list(env.keys()):
        if k in os.environ:
            env[k] = os.environ[k]
    return env


def get_config():
    env = load_env(ENV_FILE)
    required = [
        'ALIYUN_ACCESS_KEY_ID',
        'ALIYUN_ACCESS_KEY_SECRET',
        'ALIYUN_REGION_ID',
        'ALIYUN_SECURITY_GROUP_ID',
    ]
    missing = [k for k in required if not env.get(k)]
    if missing:
        raise ValueError(
            "缺少必要配置: " + ", ".join(missing) +
            "。请检查 " + ENV_FILE + "（可参考同目录 .env.example）。"
        )
    try:
        port = int(env.get('ALLOWED_PORT', '22'))
    except ValueError:
        raise ValueError("ALLOWED_PORT 必须是数字，当前值: " + repr(env.get('ALLOWED_PORT'))) from None
    if not (1 <= port <= 65535):
        raise ValueError("ALLOWED_PORT 超出范围: " + str(port))
    return {
        'access_key_id': env['ALIYUN_ACCESS_KEY_ID'],
        'access_key_secret': env['ALIYUN_ACCESS_KEY_SECRET'],
        'region_id': env['ALIYUN_REGION_ID'],
        'sg_id': env['ALIYUN_SECURITY_GROUP_ID'],
        'port': port,
    }


def _is_valid_ipv4(s):
    if not s or not IPV4_RE.match(s):
        return False
    return all(0 <= int(p) <= 255 for p in s.split('.'))


def get_public_ip():
    last_err = None
    for attempt in range(IP_RETRIES + 1):
        for url in IP_ENDPOINTS:
            try:
                r = requests.get(url, timeout=IP_TIMEOUT)
                r.raise_for_status()
                ip = r.text.strip()
                if _is_valid_ipv4(ip):
                    return ip
                last_err = url + " 返回了非 IPv4 内容: " + repr(ip[:50])
            except Exception as e:
                last_err = url + " 请求失败: " + str(e)
        if attempt < IP_RETRIES:
            time.sleep(RETRY_DELAY * (attempt + 1))
    raise RuntimeError("获取公网 IP 失败（已重试 " + str(IP_RETRIES) + " 次）: " + str(last_err))


def read_current_ip():
    if os.path.exists(IP_FILE):
        with open(IP_FILE, encoding='utf-8') as f:
            return f.read().strip()
    return None


def write_current_ip(ip):
    tmp = IP_FILE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(ip + '\n')
    os.replace(tmp, IP_FILE)


def _do_action(client, req, description):
    last_err = None
    for attempt in range(API_RETRIES + 1):
        try:
            raw = client.do_action_with_exception(req)
            text = raw.decode('utf-8') if isinstance(raw, bytes) else raw
            data = json.loads(text)
            logger.info("%s -> %s", description, json.dumps(data, ensure_ascii=False))
            return data
        except Exception as e:
            last_err = e
            logger.warning("%s 第 %d 次失败: %s", description, attempt + 1, e)
            if attempt < API_RETRIES:
                time.sleep(RETRY_DELAY * (attempt + 1))
    raise RuntimeError(description + " 最终失败（已重试 " + str(API_RETRIES) + " 次）: " + str(last_err))


def describe_ingress(client, sg_id):
    req = DescribeSecurityGroupAttributeRequest()
    req.set_accept_format('json')
    req.set_SecurityGroupId(sg_id)
    req.set_Direction('ingress')
    data = _do_action(client, req, 'DescribeSecurityGroupAttribute')
    perms = (data.get('Permissions') or {}).get('Permission', [])
    if isinstance(perms, dict):
        perms = [perms]
    return perms


def normalize_ip(cidr):
    return str(cidr).split('/')[0].strip()


def port_matches(port_range, port):
    if not port_range:
        return False
    pr = str(port_range).strip()
    try:
        if '/' in pr:
            lo, hi = pr.split('/', 1)
            return int(lo) <= port <= int(hi)
        if '-' in pr:
            lo, hi = pr.split('-', 1)
            return int(lo) <= port <= int(hi)
        return int(pr) == port
    except ValueError:
        return False


def find_rules_for_ip(rules, port, ip):
    target = normalize_ip(ip)
    out = []
    for r in rules:
        if (r.get('IpProtocol') or '').upper() != 'TCP':
            continue
        if not port_matches(r.get('PortRange'), port):
            continue
        if normalize_ip(r.get('SourceCidrIp') or '') == target:
            out.append(r)
    return out


def revoke_rule(client, sg_id, rule):
    req = RevokeSecurityGroupRequest()
    req.set_accept_format('json')
    req.set_SecurityGroupId(sg_id)
    req.set_IpProtocol(rule['IpProtocol'])
    req.set_PortRange(rule['PortRange'])
    req.set_SourceCidrIp(rule['SourceCidrIp'])
    if rule.get('NicType'):
        req.set_NicType(rule['NicType'])
    if rule.get('Policy'):
        req.set_Policy(rule['Policy'])
    if rule.get('Priority'):
        req.set_Priority(int(rule['Priority']))
    if rule.get('Direction'):
        req.set_Direction(rule['Direction'])
    _do_action(client, req, "RevokeSecurityGroup " + rule['SourceCidrIp'])


def authorize_rule(client, sg_id, port, ip, nic_type=None):
    req = AuthorizeSecurityGroupRequest()
    req.set_accept_format('json')
    req.set_SecurityGroupId(sg_id)
    req.set_IpProtocol('tcp')
    req.set_PortRange(str(port) + '/' + str(port))
    req.set_SourceCidrIp(ip + '/32')
    req.set_Policy('accept')
    req.set_Description('auto-update-sg: dynamic public ip whitelist')
    if nic_type:
        req.set_NicType(nic_type)
    _do_action(client, req, "AuthorizeSecurityGroup " + ip + "/32")


def main():
    if DRY_RUN:
        logger.info('=== DRY-RUN 模式：只查询与打印，不会修改安全组 ===')

    try:
        cfg = get_config()
    except ValueError as e:
        logger.error('配置错误：%s', e)
        return 1

    try:
        new_ip = get_public_ip()
    except Exception as e:
        logger.error('获取公网 IP 失败：%s', e)
        return 1

    old_ip = read_current_ip()

    if old_ip == new_ip:
        logger.info('公网 IP 未变化(%s)，直接退出（不调用阿里云 API）。', new_ip)
        return 0

    logger.info('检测到公网 IP 变化：%s -> %s（region=%s, sg=%s, port=%d）',
                old_ip or '(无记录)', new_ip, cfg['region_id'], cfg['sg_id'], cfg['port'])

    if new_ip == '0.0.0.0' or '/' in new_ip:  # noqa: S104 - 字符串比较，不是监听地址
        logger.error('异常公网 IP %r，已中止，不触碰安全组。', new_ip)
        return 1

    client = AcsClient(cfg['access_key_id'], cfg['access_key_secret'], cfg['region_id'])

    try:
        rules = describe_ingress(client, cfg['sg_id'])
    except Exception:
        logger.exception('查询安全组失败，脚本退出。')
        return 1

    old_rules = find_rules_for_ip(rules, cfg['port'], old_ip) if old_ip else []
    new_rules = find_rules_for_ip(rules, cfg['port'], new_ip)

    if DRY_RUN:
        logger.info('DRY-RUN 结果：待撤销的旧规则 %d 条，新 IP 规则已存在 %d 条。',
                    len(old_rules), len(new_rules))
        for r in old_rules:
            logger.info('DRY-RUN 将撤销: %s', json.dumps(r, ensure_ascii=False))
        logger.info('DRY-RUN 将新增: %s/32 (port %d)', new_ip, cfg['port'])
        return 0

    if not new_rules:
        nic_type = old_rules[0].get('NicType') if old_rules else None
        try:
            authorize_rule(client, cfg['sg_id'], cfg['port'], new_ip, nic_type=nic_type)
        except Exception:
            logger.exception('新增新 IP 白名单失败，脚本退出（current_ip.txt 未更新）。')
            return 1

    for r in old_rules:
        try:
            revoke_rule(client, cfg['sg_id'], r)
        except Exception:
            logger.exception('撤销旧 IP 白名单失败（%s），脚本退出。', r.get('SourceCidrIp'))
            return 1

    write_current_ip(new_ip)
    logger.info('更新完成：白名单已由 %s 替换为 %s/32（端口 %d）。',
                old_ip or '(无)', new_ip, cfg['port'])
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception:
        logger.exception('未捕获异常，脚本退出。')
        sys.exit(1)