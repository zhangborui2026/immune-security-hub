# -*- coding: utf-8 -*-
"""S8.0 · L2 契约集成层（``@pytest.mark.requires_admin``）。

只做**只读**验证：真实 Sysmon 通道、真实服务状态、真实注册表键。
不启动/停止/删除任何服务，不写注册表，不碰 ``C:\\Ops`` 业务数据。

本层只在提权 Windows 上运行：

    python -m pytest -m "requires_admin" -q --strict-markers

无特权环境用 ``-m "not requires_admin"`` 排除本层，保证 skipped = 0。
"""
from __future__ import annotations

import ctypes
import subprocess

import pytest

pytestmark = pytest.mark.requires_admin

#: L2 契约目标：Sysmon64（检测链硬依赖）+ 交付产品实际安装的两个 Aegis 服务。
#:
#: 历史说明（2026-11-28 收口修正）：本清单原为
#: ``('Sysmon64', 'AegisEngine', 'AegisWatchdog')``，其中 ``AegisWatchdog`` 是 S3
#: **开发期**的看门狗服务（宿主指向 worktree），**不在安装包里**（S6 明确「AegisWatchdog 不入包」），
#: 任务书也只要求 ``AegisEngine``。清理阶段删除该开发期服务后，这两条用例因 ``sc query`` 返回 1060
#: 而失败 —— 是**测试期望过时**，不是产品回归。
#: 现按交付面纠正为 ``AegisEngine`` + ``AegisConsole``（后者是 S11 引入、安装包实际注册的控制台服务），
#: 覆盖面不减：仍然是「检测链 + 引擎 + 界面数据通路」三条真实服务。
REQUIRED_SERVICES = ('Sysmon64', 'AegisEngine', 'AegisConsole')


def test_process_token_is_elevated() -> None:
    """L2 前提：当前进程确实在管理员令牌下（否则下面的契约测试没有意义）。"""
    assert ctypes.windll.shell32.IsUserAnAdmin() == 1


def test_sysmon_channel_has_records() -> None:
    """真实 Sysmon 通道可读，且 EventRecordID 水位非 0。"""
    from collector.sysmon import current_max_record_id

    max_record_id = current_max_record_id()
    assert isinstance(max_record_id, int)
    assert max_record_id > 0, 'Sysmon 运维通道没有记录（Sysmon64 未运行或通道被清空）'


def test_sysmon_incremental_read_parses_real_xml() -> None:
    """真实通道读 1–2 条事件并完成 XML → NormalizedEvent 规范化。"""
    from collector.sysmon import REQUIRED_EVENT_IDS, current_max_record_id, read_incremental

    boundary = current_max_record_id()
    if boundary <= 0:
        pytest.fail('Sysmon 通道无记录，无法做真实增量读取契约')
    records = read_incremental(boundary - 1, max_records=2)
    assert isinstance(records, list)
    assert len(records) <= 2
    for collected in records:
        assert collected.record_id > boundary - 1
        event = collected.event
        assert isinstance(event.event_id, int)
        assert event.event_id > 0
        # 规范化契约：CmdScan 是完整命令行（可为空串），展示字段不超过截断长度
        assert isinstance(event.cmd_scan, str)
        assert isinstance(event.command_line, str)
        assert event.event_id in REQUIRED_EVENT_IDS or event.event_id == 22


@pytest.mark.parametrize('service', REQUIRED_SERVICES)
def test_required_windows_service_is_running(service: str) -> None:
    """只读查询服务状态；绝不 start/stop/delete（S6 仍需这些服务在线）。"""
    completed = subprocess.run(
        ['sc.exe', 'query', service],
        capture_output=True, text=True, timeout=30, check=False)
    assert completed.returncode == 0, completed.stderr
    assert 'RUNNING' in completed.stdout, '%s 未运行：\n%s' % (service, completed.stdout)


def test_service_registry_keys_are_readable() -> None:
    """只读注册表：服务 ImagePath 必须存在且非空（不写任何键）。"""
    import winreg

    for service in REQUIRED_SERVICES:
        path = r'SYSTEM\CurrentControlSet\Services\%s' % service
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0,
                            winreg.KEY_READ) as key:
            image_path, _value_type = winreg.QueryValueEx(key, 'ImagePath')
        assert isinstance(image_path, str)
        assert image_path.strip(), '%s 的 ImagePath 为空' % service
