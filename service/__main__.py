# -*- coding: utf-8 -*-
"""``python -m service`` 命令行：状态 / 前台运行 / 一次性自愈 / 看门狗。

面向排障与验收：不需要注册服务就能看清「布局、服务状态、心跳、配置摘要」。
退出码约定：0 = 一切正常，1 = 有异常项，2 = 用法/环境错误。
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Optional

from . import ENGINE_SERVICE_NAME, WATCHDOG_SERVICE_NAME
from .alerts import now_text
from .config import ConfigError, check_and_rollback, config_digest, load_config_file
from .engine import heartbeat_age_seconds, read_heartbeat
from .paths import Layout, resolve_layout
from .selfheal import ServiceHealer
from .version import version_string


def collect_status(layout: Layout) -> Dict[str, Any]:
    """汇总引擎/看门狗服务状态、心跳、配置摘要（只读）。

    :raises ConfigError: 配置不可用
    """
    healer = ServiceHealer()
    status: Dict[str, Any] = {
        'at': now_text(),
        'layout': layout.as_dict(),
        'services': {
            ENGINE_SERVICE_NAME: healer.query_state(ENGINE_SERVICE_NAME),
            WATCHDOG_SERVICE_NAME: healer.query_state(WATCHDOG_SERVICE_NAME),
        },
        'watchdog_disabled': layout.watchdog_disable_flag.exists(),
        'config': {},
        'heartbeat': {},
        'problems': [],
    }
    try:
        config = load_config_file(layout.config_path)
    except ConfigError as exc:
        status['problems'].append('配置不可用：%s' % exc)
    else:
        status['config'] = {
            'path': str(layout.config_path),
            'digest': config_digest(config),
            'log_level': config.log_level,
            'alert_file': str(layout.alert_path(config.alert_file)),
            'sysmon_config_path': config.sysmon_config_path,
            'sysmon_reapply': config.sysmon_reapply,
        }
    try:
        heartbeat = read_heartbeat(layout)
    except ValueError as exc:
        status['problems'].append('心跳不可读：%s' % exc)
    else:
        status['heartbeat'] = heartbeat or {'present': False}
        if heartbeat is not None:
            try:
                status['heartbeat_age_seconds'] = heartbeat_age_seconds(layout)
            except ValueError as exc:
                status['problems'].append('心跳时间非法：%s' % exc)
    if status['services'][ENGINE_SERVICE_NAME] != 'running':
        status['problems'].append('服务 %s 状态为 %s' %
                                  (ENGINE_SERVICE_NAME, status['services'][ENGINE_SERVICE_NAME]))
    return status


def _cmd_status(args: argparse.Namespace) -> int:
    """``status`` 子命令。"""
    layout = resolve_layout(args.repo, args.home)
    status = collect_status(layout)
    print(json.dumps(status, ensure_ascii=False, indent=2))
    return 0 if not status['problems'] else 1


def _cmd_heal(args: argparse.Namespace) -> int:
    """``heal`` 子命令：一次性自愈（幂等）。"""
    from .logging_util import build_logger
    layout = resolve_layout(args.repo, args.home)
    logger = build_logger('aegis.heal', layout.engine_log, 'INFO', console=True)
    healer = ServiceHealer(logger=logger)
    result: Dict[str, Any] = {'at': now_text(), 'dry_run': bool(args.dry_run), 'actions': []}
    heal = healer.ensure_running(ENGINE_SERVICE_NAME, dry_run=bool(args.dry_run))
    result['actions'].append(heal.to_dict())
    drift = check_and_rollback(layout, logger)
    result['config'] = drift.to_dict()
    result['services'] = {ENGINE_SERVICE_NAME: healer.query_state(ENGINE_SERVICE_NAME)}
    ok = heal.ok and not drift.error
    result['ok'] = ok
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if ok else 1


def _cmd_console(args: argparse.Namespace) -> int:
    """``console`` 子命令：前台运行引擎。"""
    from . import winservice
    return winservice.run_console()


def _cmd_watchdog(args: argparse.Namespace) -> int:
    """``watchdog`` 子命令：前台运行看门狗。"""
    from . import watchdog_service
    return watchdog_service.run_console()


def _cmd_version(args: argparse.Namespace) -> int:
    """``version`` 子命令。"""
    print(version_string(args.repo))
    return 0


def build_parser() -> argparse.ArgumentParser:
    """构造命令行解析器。"""
    parser = argparse.ArgumentParser(prog='python -m service',
                                     description='Aegis-Immune v2 引擎服务工具')
    parser.add_argument('--repo', default=None, help='仓库根（默认取本包父目录）')
    parser.add_argument('--home', default=None, help='数据目录（默认 %%ProgramData%%\\Aegis-Immune）')
    sub = parser.add_subparsers(dest='command', required=True)

    status = sub.add_parser('status', help='打印服务/心跳/配置状态（JSON）')
    status.set_defaults(func=_cmd_status)

    heal = sub.add_parser('heal', help='一次性自愈：拉起服务 + 配置回滚')
    heal.add_argument('--dry-run', action='store_true', help='只报告将执行的命令')
    heal.set_defaults(func=_cmd_heal)

    console = sub.add_parser('console', help='前台运行引擎（排障）')
    console.set_defaults(func=_cmd_console)

    watchdog = sub.add_parser('watchdog', help='前台运行看门狗')
    watchdog.set_defaults(func=_cmd_watchdog)

    version = sub.add_parser('version', help='打印版本')
    version.set_defaults(func=_cmd_version)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """命令行入口。"""
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except ConfigError as exc:
        print('配置错误：%s' % exc, file=sys.stderr)
        return 2
    except ValueError as exc:
        print('参数/环境错误：%s' % exc, file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
