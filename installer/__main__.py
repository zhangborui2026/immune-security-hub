# -*- coding: utf-8 -*-
"""``python -m installer`` 命令行：install / uninstall / verify / probe-session0 / status。

退出码：0 成功，1 失败/未完成，2 用法或环境错误。
所有子命令都把结构化结果打到 stdout（JSON 或 Markdown），便于直接贴进验收报告。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from service.paths import Layout, resolve_layout

from . import acceptance, probe_session0
from . import install as install_mod
from . import uninstall as uninstall_mod

#: 验收报告默认相对数据目录的路径（与 v1 ``C:\\Logs\\INSTALL-REPORT.md`` 对应）。
DEFAULT_REPORT_RELPATH = Path('logs') / 'INSTALL-REPORT.md'


def _resolve(args: argparse.Namespace) -> Layout:
    """按命令行参数推导安装布局。"""
    return resolve_layout(args.repo, args.home)


def _cmd_install(args: argparse.Namespace) -> int:
    """``install`` 子命令。"""
    layout = _resolve(args)
    result = install_mod.install(layout, python_exe=args.python, start=not args.no_start,
                                 sysmon_xml=args.sysmon_xml,
                                 include_image_load=args.include_image_load,
                                 force_host=args.force_host)
    report_path = layout.home / install_mod.DEFAULT_REPORT_RELPATH
    install_mod.write_install_report(result, report_path)
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    print('\n安装报告：%s' % report_path, file=sys.stderr)
    return 0 if result.ok else 1


def _cmd_uninstall(args: argparse.Namespace) -> int:
    """``uninstall`` 子命令。"""
    layout = _resolve(args)
    result = uninstall_mod.uninstall(
        layout, remove_data=args.remove_data, remove_sysmon=args.remove_sysmon,
        confirm_sysmon=args.confirm_remove_sysmon or '', dry_run=args.dry_run)
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    return 0 if result.ok else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    """``verify`` 子命令：8 项验收。"""
    layout = _resolve(args)
    report = acceptance.run_acceptance(layout, skip_tests=args.skip_tests)
    target = Path(args.report) if args.report else layout.home / DEFAULT_REPORT_RELPATH
    acceptance.write_report(report, target)
    print(report.to_markdown())
    print('报告：%s（同名 .json）' % target, file=sys.stderr)
    return 0 if report.verdict == 'PASS' else 1


def _cmd_probe(args: argparse.Namespace) -> int:
    """``probe-session0`` 子命令：SYSTEM 计划任务触发 R2。"""
    layout = _resolve(args)
    result = probe_session0.probe_session0(layout, timeout=args.timeout)
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    if result.found and isinstance(result.alert, dict):
        print('\n告警原文：', file=sys.stderr)
        print(json.dumps(result.alert, ensure_ascii=False), file=sys.stderr)
    return 0 if result.ok else 1


def _cmd_status(args: argparse.Namespace) -> int:
    """``status`` 子命令：复用 ``python -m service status`` 的实现。"""
    from service.__main__ import collect_status
    layout = _resolve(args)
    status = collect_status(layout)
    print(json.dumps(status, ensure_ascii=False, indent=2))
    return 0 if not status['problems'] else 1


def build_parser() -> argparse.ArgumentParser:
    """构造命令行解析器。"""
    parser = argparse.ArgumentParser(prog='python -m installer',
                                     description='Aegis-Immune v2 安装/卸载/验收工具')
    parser.add_argument('--repo', default=None, help='仓库根（默认取 service/ 父目录）')
    parser.add_argument('--home', default=None, help='数据目录（默认 %%ProgramData%%\\Aegis-Immune）')
    sub = parser.add_subparsers(dest='command', required=True)

    inst = sub.add_parser('install', help='构建宿主 + 注册服务 + 启动')
    inst.add_argument('--python', default=None, help='宿主使用的解释器（默认当前解释器）')
    inst.add_argument('--no-start', action='store_true', help='只注册，不启动')
    inst.add_argument('--sysmon-xml', default=None,
                      help='Sysmon 配置路径（只读，用于记录基线摘要）')
    inst.add_argument('--include-image-load', dest='include_image_load',
                      action='store_true', default=True,
                      help='启用 ImageLoad(7) 采集（默认开启；需 Sysmon 配置产出事件 7）')
    inst.add_argument('--no-image-load', dest='include_image_load',
                      action='store_false',
                      help='关闭 ImageLoad(7) 采集（会令 R7 不可达，仅用于降载排障）')
    inst.add_argument('--force-host', action='store_true', help='强制重建宿主目录')
    inst.set_defaults(func=_cmd_install)

    uninst = sub.add_parser('uninstall', help='停止并删除服务、清本体系计划任务、删残留目录')
    uninst.add_argument('--dry-run', action='store_true', help='只报告，不改系统')
    uninst.add_argument('--remove-data', action='store_true', help='同时删除数据目录（不可逆）')
    uninst.add_argument('--remove-sysmon', action='store_true',
                        help='尝试卸载 Sysmon（红线保护，默认永不执行）')
    uninst.add_argument('--confirm-remove-sysmon', default=None,
                        help='Sysmon 卸载确认令牌（REMOVE-SYSMON）')
    uninst.set_defaults(func=_cmd_uninstall)

    verify = sub.add_parser('verify', help='8 项安装验收（v1 Install-Aegis.ps1 的 Python 版）')
    verify.add_argument('--skip-tests', action='store_true', help='跳过回归测试（记为 SKIP）')
    verify.add_argument('--report', default=None, help='报告路径（默认 <home>/logs/INSTALL-REPORT.md）')
    verify.set_defaults(func=_cmd_verify)

    probe = sub.add_parser('probe-session0', help='SYSTEM 计划任务触发 R2，验证 Session 0 告警')
    probe.add_argument('--timeout', type=float, default=probe_session0.DEFAULT_TIMEOUT_SECONDS,
                       help='等待告警秒数（默认 %.0f）' % probe_session0.DEFAULT_TIMEOUT_SECONDS)
    probe.set_defaults(func=_cmd_probe)

    status = sub.add_parser('status', help='打印服务/心跳/配置状态（JSON）')
    status.set_defaults(func=_cmd_status)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """命令行入口。"""
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, OSError) as exc:
        print('错误：%s' % exc, file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
