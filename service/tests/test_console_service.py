# -*- coding: utf-8 -*-
"""service.console_config / service.console_service 单元测试（S11）。

这些用例**不注册服务、不占用 8808、不碰 C:\\Ops**：配置解析、令牌契约、
控制台模块加载与日志重定向、端口冲突的显式报错，全部用临时目录/临时端口验证。
"""
from __future__ import annotations

import json
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from service import CONSOLE_SERVICE_NAME  # noqa: E402
from service import console_config as cc  # noqa: E402
from service import console_service as cs  # noqa: E402
from service.paths import Layout  # noqa: E402


def _layout(tmp_path: Path) -> Layout:
    layout = Layout(repo_root=ROOT, home=tmp_path / 'home')
    layout.ensure_dirs()
    return layout


def _valid_payload(**overrides: Any) -> Dict[str, Any]:
    payload = {
        'schema': cc.CONSOLE_SCHEMA,
        'product': 'Aegis-Immune',
        'service': CONSOLE_SERVICE_NAME,
        'host': cc.CONSOLE_HOST,
        'port': cc.CONSOLE_PORT,
        'api': cc.CONSOLE_API,
        'token': 'T' * 43,
        'ops_root': r'C:\Ops',
        'data_dir': r'C:\ProgramData\Aegis-Immune\console-data',
    }
    payload.update(overrides)
    return payload


class TestConsoleConfig:
    def test_constants_are_loopback_and_fixed_port(self):
        assert cc.CONSOLE_HOST == '127.0.0.1'
        assert cc.CONSOLE_PORT == 8808
        assert cc.CONSOLE_API == 'AegisConsole/2.0'

    def test_from_dict_accepts_valid_payload(self):
        config = cc.ConsoleConfig.from_dict(_valid_payload())
        assert config.token == 'T' * 43
        assert (config.host, config.port) == (cc.CONSOLE_HOST, cc.CONSOLE_PORT)

    def test_missing_or_short_token_rejected(self):
        with pytest.raises(cc.ConsoleConfigError):
            cc.ConsoleConfig.from_dict(_valid_payload(token=''))
        with pytest.raises(cc.ConsoleConfigError):
            cc.ConsoleConfig.from_dict(_valid_payload(token='short'))

    def test_non_loopback_host_rejected(self):
        with pytest.raises(cc.ConsoleConfigError):
            cc.ConsoleConfig.from_dict(_valid_payload(host='0.0.0.0'))

    def test_other_port_rejected_not_silently_changed(self):
        with pytest.raises(cc.ConsoleConfigError) as excinfo:
            cc.ConsoleConfig.from_dict(_valid_payload(port=9999))
        assert '8808' in str(excinfo.value)

    def test_wrong_api_rejected(self):
        with pytest.raises(cc.ConsoleConfigError):
            cc.ConsoleConfig.from_dict(_valid_payload(api='AegisConsole/1.0'))

    def test_redacted_dict_has_no_token(self):
        config = cc.ConsoleConfig.from_dict(_valid_payload())
        redacted = config.redacted()
        assert 'token' not in redacted
        assert config.to_dict()['token'] == 'T' * 43

    def test_path_env_override(self, tmp_path, monkeypatch):
        monkeypatch.setenv(cc.CONSOLE_TOKEN_FILE_ENV, str(tmp_path / 'custom.json'))
        layout = _layout(tmp_path)
        assert cc.console_config_path(layout) == tmp_path / 'custom.json'

    def test_default_path_is_home_console_json(self, tmp_path, monkeypatch):
        monkeypatch.delenv(cc.CONSOLE_TOKEN_FILE_ENV, raising=False)
        layout = _layout(tmp_path)
        assert cc.console_config_path(layout) == layout.home / 'console.json'

    def test_load_missing_file_raises(self, tmp_path):
        with pytest.raises(cc.ConsoleConfigError):
            cc.load_console_config(tmp_path / 'nope.json')

    def test_load_corrupt_file_raises(self, tmp_path):
        target = tmp_path / 'console.json'
        target.write_text('{broken', encoding='utf-8')
        with pytest.raises(cc.ConsoleConfigError):
            cc.load_console_config(target)

    def test_default_ops_root_env_first(self, tmp_path, monkeypatch):
        monkeypatch.setenv(cc.CONSOLE_OPS_ROOT_ENV, str(tmp_path / 'ops'))
        assert cc.default_ops_root(tmp_path) == str(tmp_path / 'ops')


class TestConsoleService:
    def test_console_script_exists_in_repo(self):
        layout = Layout(repo_root=ROOT, home=Path('unused'))
        assert cs.console_script(layout).is_file()
        assert cs.web_dir(layout).name == 'web'

    def test_load_console_module_exposes_handler_and_token_global(self):
        layout = Layout(repo_root=ROOT, home=Path('unused'))
        module = cs.load_console_module(layout)
        assert hasattr(module, 'Handler')
        assert hasattr(module, 'TOKEN')
        assert hasattr(module, 'ThreadingHTTPServer')
        assert module.Handler.server_version.startswith('AegisConsole/2.')

    def test_load_console_module_missing_script_raises(self, tmp_path):
        layout = Layout(repo_root=tmp_path, home=tmp_path / 'home')
        with pytest.raises(cs.ConsoleStartError) as excinfo:
            cs.load_console_module(layout)
        assert 'console.py' in str(excinfo.value)

    def test_configure_module_injects_token_and_redirects_log(self, tmp_path, monkeypatch):
        monkeypatch.setenv(cc.CONSOLE_OPS_ROOT_ENV, str(tmp_path / 'ops'))
        layout = _layout(tmp_path)
        captured: Dict[str, Any] = {}

        class FakeModule:
            TOKEN: Any = None
            LOG_ALLOW: Dict[str, str] = {'console.log': 'old'}

            @staticmethod
            def init_paths(ops_root: str, data_dir: str) -> None:
                captured['ops_root'] = ops_root
                captured['data_dir'] = data_dir

        module = FakeModule()
        config = cc.ConsoleConfig(token='S' * 43, ops_root=str(tmp_path / 'ops'),
                                  data_dir=str(tmp_path / 'data'))
        log_path = cs.configure_console_module(module, layout, config)
        assert module.TOKEN == 'S' * 43
        assert captured['ops_root'] == str(tmp_path / 'ops')
        assert captured['data_dir'] == str(tmp_path / 'data')
        assert Path(module._console_log) == layout.logs_dir / 'console.log'
        assert module.LOG_ALLOW['console.log'] == str(layout.logs_dir / 'console.log')
        assert log_path == layout.logs_dir / 'console.log'

    def test_bind_server_reports_port_conflict(self, tmp_path, monkeypatch):
        monkeypatch.setenv(cc.CONSOLE_OPS_ROOT_ENV, str(tmp_path / 'ops'))
        layout = _layout(tmp_path)
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(('127.0.0.1', 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        try:
            module = SimpleNamespace(ThreadingHTTPServer=ThreadingHTTPServer,
                                     Handler=BaseHTTPRequestHandler,
                                     log=lambda *args: None)
            config = cc.ConsoleConfig(token='P' * 43,
                                      ops_root=str(tmp_path / 'ops'),
                                      data_dir=str(tmp_path / 'data'),
                                      port=port)

            class RecordingLogger:
                def __init__(self) -> None:
                    self.errors: list[str] = []

                def error(self, fmt: str, *args: Any) -> None:
                    self.errors.append(fmt % args)

            logger = RecordingLogger()
            with pytest.raises(cs.ConsoleStartError) as excinfo:
                cs.bind_server(module, layout, config, logger=logger)
            message = str(excinfo.value)
            assert str(port) in message
            assert '不会静默换端口' in message
            assert logger.errors and '不会静默换端口' in logger.errors[0]
            error_file = layout.state_dir / cs.CONSOLE_ERROR_NAME
            assert error_file.is_file()
            assert 'port-unavailable' in error_file.read_text(encoding='utf-8')
        finally:
            blocker.close()

    def test_resolve_config_reads_file(self, tmp_path, monkeypatch):
        monkeypatch.delenv(cc.CONSOLE_TOKEN_FILE_ENV, raising=False)
        monkeypatch.setenv(cc.CONSOLE_OPS_ROOT_ENV, str(tmp_path / 'ops'))
        layout = _layout(tmp_path)
        target = layout.home / 'console.json'
        target.write_text(json.dumps(_valid_payload(), ensure_ascii=False), encoding='utf-8')
        config = cs.resolve_console_config(layout)
        assert config.token == 'T' * 43
        assert config.ops_root == r'C:\Ops'
        assert config.source == 'file'

    def test_resolve_config_missing_file_raises(self, tmp_path, monkeypatch):
        monkeypatch.delenv(cc.CONSOLE_TOKEN_FILE_ENV, raising=False)
        monkeypatch.delenv('AEGIS_CONSOLE_TOKEN', raising=False)
        layout = _layout(tmp_path)
        with pytest.raises(cc.ConsoleConfigError):
            cs.resolve_console_config(layout)

    def test_service_description_mentions_console_and_loopback(self):
        assert '控制台' in cs.SERVICE_DESCRIPTION
        assert '127.0.0.1:8808' in cs.SERVICE_DESCRIPTION

    def test_service_class_metadata(self):
        assert cs.AegisConsoleService._svc_name_ == CONSOLE_SERVICE_NAME
        assert cs.AegisConsoleService._svc_name_ == 'AegisConsole'
