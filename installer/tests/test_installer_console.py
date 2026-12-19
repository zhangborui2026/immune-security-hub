# -*- coding: utf-8 -*-
"""installer.console 单元测试（S11）：令牌下发 / ACL 校验 / 服务编排。

全部依赖注入：假 ACL 后端、假服务后端、假 win32 服务操作。
**不注册任何真实服务、不写 ProgramData、不占用 8808。**
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from installer import console as mod
from service import CONSOLE_SERVICE_NAME
from service.console_config import (
    ConsoleConfigError,
    console_config_path,
    console_read_config_path,
)
from service.paths import Layout

#: 合规的管理令牌 ACL：SYSTEM/Administrators 完全控制，Users 无任何 ACE。
GOOD_ACL = [
    {'type': 0, 'mask': 0x1F01FF, 'sid': mod.SID_LOCAL_SYSTEM},
    {'type': 0, 'mask': 0x1F01FF, 'sid': mod.SID_ADMINISTRATORS},
]
#: 合规的只读令牌 ACL：SYSTEM/Administrators 完全控制，Users 只读。
READ_ACL = [
    {'type': 0, 'mask': 0x1F01FF, 'sid': mod.SID_LOCAL_SYSTEM},
    {'type': 0, 'mask': 0x1F01FF, 'sid': mod.SID_ADMINISTRATORS},
    {'type': 0, 'mask': 0x120089, 'sid': mod.SID_USERS},
]
#: 不合规 ACL：Users 带 FILE_WRITE_DATA。
WRITE_ACL = [
    {'type': 0, 'mask': 0x1F01FF, 'sid': mod.SID_LOCAL_SYSTEM},
    {'type': 0, 'mask': 0x1F01FF, 'sid': mod.SID_ADMINISTRATORS},
    {'type': 0, 'mask': 0x12008B, 'sid': mod.SID_USERS},
]


class FakeAclBackend:
    """记录 apply/apply_read 调用；describe 按令牌文件返回预设 ACE。"""

    def __init__(self, entries: Optional[List[Dict[str, Any]]] = None,
                 read_entries: Optional[List[Dict[str, Any]]] = None,
                 fail: bool = False, fail_read: bool = False) -> None:
        self.entries = list(GOOD_ACL if entries is None else entries)
        self.read_entries = list(READ_ACL if read_entries is None else read_entries)
        self.fail = fail
        self.fail_read = fail_read
        self.applied: List[str] = []
        self.read_applied: List[str] = []

    def apply(self, path: Path) -> None:
        if self.fail:
            raise mod.ConsoleSetupError('模拟管理令牌 ACL 失败')
        self.applied.append(str(path))

    def apply_read(self, path: Path) -> None:
        if self.fail_read:
            raise mod.ConsoleSetupError('模拟只读令牌 ACL 失败')
        self.read_applied.append(str(path))

    def describe(self, path: Path) -> List[Dict[str, Any]]:
        if str(path).replace('\\', '/').endswith('/console-read.json'):
            return list(self.read_entries)
        return list(self.entries)


class FakeBackend:
    """假服务后端：不碰 SCM。"""

    def __init__(self, states: Optional[Dict[str, str]] = None,
                 running_after_start: bool = True) -> None:
        self.states = dict(states or {})
        self.calls: List[tuple] = []
        self.running_after_start = running_after_start

    def exists(self, name: str) -> bool:
        return self.states.get(name, 'missing') != 'missing'

    def query_state(self, name: str) -> str:
        return self.states.get(name, 'missing')

    def set_recovery(self, name: str) -> None:
        self.calls.append(('recovery', name))

    def start(self, name: str) -> None:
        self.calls.append(('start', name))
        self.states[name] = 'running' if self.running_after_start else 'stopped'

    def delete(self, name: str) -> None:
        self.calls.append(('delete', name))
        self.states[name] = 'missing'


class FakeServiceOps:
    """假 InstallService/ChangeServiceConfig。"""

    def __init__(self, binary: str = '"C:\\Program Files\\Aegis-Immune\\resources\\engine\\AegisEngine.exe" --console-service') -> None:
        self.calls: List[tuple] = []
        self.binary = binary

    def configure(self, exe: Path, *, exists: bool) -> str:
        self.calls.append(('update' if exists else 'install', str(exe)))
        return 'updated' if exists else 'installed'

    def binary_path(self) -> str:
        return self.binary


def _layout(tmp_path: Path, monkeypatch: Any) -> Layout:
    monkeypatch.delenv('AEGIS_CONSOLE_TOKEN_FILE', raising=False)
    monkeypatch.setenv('AEGIS_OPS_ROOT', str(tmp_path / 'ops'))
    layout = Layout(repo_root=ROOT, home=tmp_path / 'home')
    layout.ensure_dirs()
    return layout


class TestAclPolicy:
    def test_good_admin_acl_passes(self):
        assert mod._acl_matches_policy(GOOD_ACL) is True

    def test_good_read_acl_passes(self):
        assert mod._acl_matches_read_policy(READ_ACL) is True

    def test_users_ace_on_admin_token_is_rejected(self):
        assert mod._acl_matches_policy(READ_ACL) is False
        assert mod._acl_matches_policy(WRITE_ACL) is False

    def test_users_write_on_read_token_is_rejected(self):
        assert mod._acl_matches_read_policy(WRITE_ACL) is False

    def test_generic_all_also_counts_as_full_control(self):
        admin = [
            {'type': 0, 'mask': 0x10000000, 'sid': mod.SID_LOCAL_SYSTEM},
            {'type': 0, 'mask': 0x10000000, 'sid': mod.SID_ADMINISTRATORS},
        ]
        assert mod._acl_matches_policy(admin) is True
        read = [*admin, {'type': 0, 'mask': 0x120089, 'sid': mod.SID_USERS}]
        assert mod._acl_matches_read_policy(read) is True

    def test_missing_ace_is_rejected(self):
        assert mod._acl_matches_policy([]) is False
        assert mod._acl_matches_policy(GOOD_ACL[:1]) is False
        assert mod._acl_matches_read_policy([]) is False
        assert mod._acl_matches_read_policy(GOOD_ACL) is False

    def test_describe_acl_is_compact_text(self):
        text = mod.describe_acl(READ_ACL)
        assert mod.SID_USERS in text and mod.SID_LOCAL_SYSTEM in text


class TestTokenFile:
    def test_generate_token_is_url_safe_and_long_enough(self):
        token = mod.generate_token()
        assert len(token) >= 24
        assert ' ' not in token and '\n' not in token

    def test_ensure_creates_file_and_acl(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        acl = FakeAclBackend()
        info = mod.ensure_console_config(layout, install_root=tmp_path,
                                         version='2.0.0', acl_backend=acl)
        target = console_config_path(layout)
        assert target.is_file()
        assert info['created'] is True
        assert len(info['token']) >= 24
        payload = json.loads(target.read_text(encoding='utf-8'))
        assert payload['token'] == info['token']
        assert payload['service'] == CONSOLE_SERVICE_NAME
        assert payload['host'] == '127.0.0.1'
        assert payload['port'] == 8808
        assert payload['api'] == 'AegisConsole/2.0'
        assert payload['ops_root'] == str(tmp_path / 'ops')
        # 临时文件写入的 payload 含令牌（服务要读），但安装报告/日志用的 to_dict 不含。
        # 每个令牌文件各调用两次：临时文件一次、替换后一次。
        assert len(acl.applied) >= 2
        assert len(acl.read_applied) >= 2

    def test_ensure_reuses_existing_token(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        first = mod.ensure_console_config(layout, install_root=tmp_path,
                                          acl_backend=FakeAclBackend())
        second = mod.ensure_console_config(layout, install_root=tmp_path,
                                           acl_backend=FakeAclBackend())
        assert first['token'] == second['token']
        assert second['created'] is False

    def test_force_rotates_token(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        first = mod.ensure_console_config(layout, install_root=tmp_path,
                                          acl_backend=FakeAclBackend())
        rotated = mod.ensure_console_config(layout, install_root=tmp_path,
                                            acl_backend=FakeAclBackend(), force=True)
        assert rotated['created'] is True
        assert rotated['token'] != first['token']

    def test_acl_failure_leaves_no_token_file(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        with pytest.raises(mod.ConsoleSetupError):
            mod.ensure_console_config(layout, install_root=tmp_path,
                                      acl_backend=FakeAclBackend(fail=True))
        # 失败时临时文件可能残留，但正式文件不应出现。
        assert not console_config_path(layout).exists()

    def test_non_compliant_acl_rejected(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        with pytest.raises(mod.ConsoleSetupError) as excinfo:
            mod.ensure_console_config(layout, install_root=tmp_path,
                                      acl_backend=FakeAclBackend(entries=READ_ACL))
        assert 'ACL' in str(excinfo.value)

    def test_non_compliant_read_acl_rejected(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        with pytest.raises(mod.ConsoleSetupError) as excinfo:
            mod.ensure_console_config(
                layout, install_root=tmp_path,
                acl_backend=FakeAclBackend(read_entries=WRITE_ACL))
        assert 'ACL' in str(excinfo.value)

    def test_read_acl_failure_leaves_no_read_token_file(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        with pytest.raises(mod.ConsoleSetupError):
            mod.ensure_console_config(
                layout, install_root=tmp_path,
                acl_backend=FakeAclBackend(fail_read=True))
        assert not console_read_config_path(layout).exists()

    def test_corrupt_existing_file_is_replaced(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        target = console_config_path(layout)
        target.write_text('{broken', encoding='utf-8')
        info = mod.ensure_console_config(layout, install_root=tmp_path,
                                         acl_backend=FakeAclBackend())
        assert info['created'] is True
        assert json.loads(target.read_text(encoding='utf-8'))['token'] == info['token']

    def test_missing_file_load_raises_config_error(self, tmp_path):
        with pytest.raises(ConsoleConfigError):
            mod.load_console_config(tmp_path / 'nope.json')


class TestServiceOrchestration:
    def _ops(self) -> FakeServiceOps:
        return FakeServiceOps()

    def test_install_registers_recovery_starts_and_verifies(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        backend = FakeBackend()
        ops = self._ops()
        result = mod.install_console(layout, exe=Path('C:/Aegis/AegisEngine.exe'),
                                     install_root=tmp_path, version='2.0.0',
                                     backend=backend, acl_backend=FakeAclBackend(),
                                     service_ops=ops)
        assert result.ok, result.errors
        assert ('install', 'C:\\Aegis\\AegisEngine.exe') in ops.calls
        assert ('recovery', CONSOLE_SERVICE_NAME) in backend.calls
        assert ('start', CONSOLE_SERVICE_NAME) in backend.calls
        assert result.service_state == 'running'
        assert result.binary_path_name.endswith('--console-service')
        names = [step['name'] for step in result.steps]
        assert names == ['token', 'service-register', 'service-recovery',
                         'service-start', 'verify']
        # 安装结果（会写入日志/报告）不得包含令牌本身。
        token = mod.load_console_config(console_config_path(layout)).token
        dumped = json.dumps(result.to_dict(), ensure_ascii=False)
        assert token not in dumped
        assert result.token_fingerprint in dumped
        assert result.token_fingerprint != token

    def test_install_updates_existing_service(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        backend = FakeBackend(states={CONSOLE_SERVICE_NAME: 'stopped'})
        ops = self._ops()
        result = mod.install_console(layout, exe=Path('C:/Aegis/AegisEngine.exe'),
                                     install_root=tmp_path, backend=backend,
                                     acl_backend=FakeAclBackend(), service_ops=ops)
        assert result.ok
        assert ops.calls[0][0] == 'update'

    def test_install_start_failure_reported(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        backend = FakeBackend(running_after_start=False)
        result = mod.install_console(layout, exe=Path('C:/Aegis/AegisEngine.exe'),
                                     install_root=tmp_path, backend=backend,
                                     acl_backend=FakeAclBackend(), service_ops=self._ops())
        assert result.ok is False
        assert result.service_state == 'stopped'
        assert any('service-start' in error for error in result.errors)

    def test_install_flags_worktree_binary_path(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        ops = FakeServiceOps(binary='"C:\\Ops-wt\\S3\\AegisEngine.exe" --console-service')
        result = mod.install_console(layout, exe=Path('C:/Aegis/AegisEngine.exe'),
                                     install_root=tmp_path, backend=FakeBackend(),
                                     acl_backend=FakeAclBackend(), service_ops=ops)
        assert result.ok is False
        assert any(step['name'] == 'verify-worktree' for step in result.steps)

    def test_install_token_failure_stops_before_scm(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        backend = FakeBackend()
        ops = self._ops()
        result = mod.install_console(layout, exe=Path('C:/Aegis/AegisEngine.exe'),
                                     install_root=tmp_path, backend=backend,
                                     acl_backend=FakeAclBackend(fail=True), service_ops=ops)
        assert result.ok is False
        assert backend.calls == []
        assert ops.calls == []

    def test_remove_absent_service_is_ok(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        result = mod.remove_console(layout, backend=FakeBackend())
        assert result.ok is True
        assert result.service_state == 'missing'

    def test_remove_deletes_and_verifies_missing(self, tmp_path, monkeypatch):
        layout = _layout(tmp_path, monkeypatch)
        backend = FakeBackend(states={CONSOLE_SERVICE_NAME: 'running'})
        result = mod.remove_console(layout, backend=backend)
        assert result.ok is True
        assert ('delete', CONSOLE_SERVICE_NAME) in backend.calls
        assert result.service_state == 'missing'
