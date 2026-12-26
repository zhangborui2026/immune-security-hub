# -*- coding: utf-8 -*-
"""v2.0.5 自保护打包静态契约。

本机没有 NSIS/Node/WDK，无法在这里真正生成安装包；这些断言锁定
「看门狗必须入包、安装器必须注册它、卸载器必须清理它」的关键接线，
避免再次出现 v2.0.4 安装包里没有 AegisWatchdog 的缺口。
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding='utf-8')


def test_engine_package_builds_watchdog_host_and_signs_it():
    text = _text('tools/build-package.py')
    assert "shutil.copy2(exe, ENGINE_OUT / 'AegisWatchdog.exe')" in text
    assert "for name in ('AegisEngine.exe', 'AegisWatchdog.exe')" in text
    assert "AegisWatchdog.exe（独立看门狗宿主）" in text


def test_frozen_watchdog_dispatches_to_watchdog_service():
    text = _text('installer/nsis/engine_entry.py')
    assert "Path(sys.executable).name.lower() == 'aegiswatchdog.exe'" in text
    assert 'from service import watchdog_service' in text
    assert 'return int(watchdog_service.main(args))' in text


def test_nsis_service_install_registers_watchdog():
    text = _text('installer/nsis/engine_entry.py')
    assert 'watchdog_spec.name, watchdog_spec.display_name' in text
    assert 'watchdog_spec.class_string, watchdog_exe' in text
    assert 'watchdog-register' in text
    assert 'watchdog-start' in text
    assert 'watchdog-verify' in text
    assert 'for name in (watchdog_spec.name, engine_spec.name)' in text


def test_nsis_new_watchdog_is_rolled_back_on_install_failure():
    text = _text('installer/nsis/engine_entry.py')
    assert 'rollback_new_watchdog' in text
    assert 'watchdog-rollback' in text
    assert 'if wd_existed:' in text
    assert '本次新建的看门狗' in text


def test_v205_does_not_ship_kernel_selfprotect_driver():
    """v2.0.5 is user-mode only; kernel self-protection lives on a future branch."""
    assert not (ROOT / 'driver' / 'selfprotect').exists()
    installer_text = _text('installer/nsis/engine_entry.py')
    assert 'AegisSelfProtect' not in installer_text
    build_text = _text('tools/build-package.py')
    assert 'AegisSelfProtect' not in build_text


def test_nsis_hooks_stop_and_remove_watchdog():
    text = _text('installer/nsis/installer.nsh')
    assert '!define AEGIS_WATCHDOG_SERVICE_NAME "AegisWatchdog"' in text
    assert 'sc.exe stop ${AEGIS_WATCHDOG_SERVICE_NAME}' in text
    assert 'sc.exe delete ${AEGIS_WATCHDOG_SERVICE_NAME}' in text
    assert 'taskkill /F /IM AegisWatchdog.exe' in text


def test_recovery_delays_are_second_level():
    from installer import services
    assert services.RECOVERY_DELAYS_MS == (1000, 2000, 5000)


def test_v205_user_mode_response_loop_is_wired_end_to_end():
    engine = _text('service/engine.py')
    assert '_response.consider(alert, **response_context)' in engine
    service = _text('service/winservice.py')
    assert 'response_center=ResponseCenter' in service
    web = _text('web/console.py')
    assert '/api/response/pending' in web
    assert '/api/response/approve' in web
    assert 'confirm=true' in web
    desktop = _text('desktop/src/protocol.js')
    assert '/api/response/pending' in desktop
    assert '/api/response/approve' in desktop
    build = _text('tools/build-package.py')
    assert "'service.response_center'" in build
    assert "'service.response_actions'" in build
