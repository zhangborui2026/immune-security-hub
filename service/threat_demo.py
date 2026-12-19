# -*- coding: utf-8 -*-
"""内置示例数据：没有服务器/蜜罐日志的用户也能在桌面端试用威胁狩猎与资产审计。

全部为合成数据，使用 RFC 5737 文档地址与假口令，不包含真实攻击日志或私钥。
"""
from __future__ import annotations

from typing import Any, Dict, List


def _dicts():
    usernames = ['root', 'admin'] + ['user%02d' % i for i in range(1, 59)]
    passwords = ['pw%02d' % i for i in range(1, 61)]
    return usernames, passwords


def honeypot_events() -> List[Dict[str, Any]]:
    usernames, passwords = _dicts()
    events: List[Dict[str, Any]] = []
    # 两个轮换 IP 使用几乎相同的字典（缺少最后 2 个用户名/口令），应被聚为同一簇。
    for ip in ('198.51.100.10', '198.51.100.11'):
        for i, (user, pwd) in enumerate(zip(usernames[:-2], passwords[:-2], strict=False)):
            events.append({
                'src_host': ip,
                'dst_port': 2222,
                'logtype': 4002,
                'local_time_adjusted': '2026-12-13 10:%02d:00' % (i % 60),
                'logdata': {
                    'USERNAME': user,
                    'PASSWORD': pwd,
                    'REMOTEVERSION': 'SSH-2.0-Go',
                },
            })
        # 一条 SSH 连接事件，模拟会话计数。
        events.append({
            'src_host': ip,
            'dst_port': 2222,
            'logtype': 4000,
            'local_time_adjusted': '2026-12-13 09:59:00',
            'logdata': {'REMOTEVERSION': 'SSH-2.0-Go'},
        })
    # 少量不达阈值的噪声源。
    events.append({
        'src_host': '203.0.113.5',
        'dst_port': 22,
        'logtype': 4002,
        'local_time_adjusted': '2026-12-13 11:00:00',
        'logdata': {'USERNAME': 'guest', 'PASSWORD': 'guest', 'REMOTEVERSION': 'SSH-2.0-OpenSSH_8.9'},
    })
    return events


def honeypot_references() -> List[Dict[str, Any]]:
    usernames, passwords = _dicts()
    return [{
        'id': 'demo-ssh-go',
        'label': '示例 SSH-Go 字典簇（合成）',
        'remote_version': 'SSH-2.0-Go',
        'ports': ['2222'],
        'usernames': usernames,
        'passwords': passwords,
        'abuse_to': 'abuse@example.test',
        'case_reference': 'DEMO-2026-001',
    }]


def posture_texts() -> Dict[str, str]:
    return {
        'sshd': '\n'.join([
            'passwordauthentication yes',
            'permitrootlogin yes',
            'permitemptypasswords yes',
            'pubkeyauthentication no',
            'kbdinteractiveauthentication yes',
            'maxauthtries 10',
            'authenticationmethods password,publickey',
        ]),
        'authorized_keys': '\n'.join([
            'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP5Z/HUJHLYG2eZdvFkdS7g2vmq6NWCgc40xat880GQK your_email@example.com',
        ]),
        'listeners': '\n'.join([
            'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))',
            'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("twistd",pid=2,fd=4))',
            'LISTEN 0 128 0.0.0.0:3306 0.0.0.0:* users:(("mysqld",pid=9,fd=7))',
        ]),
    }
