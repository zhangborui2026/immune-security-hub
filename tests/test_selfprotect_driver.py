# -*- coding: utf-8 -*-
"""Static contract tests for the kernel self-protection driver (scheme 2).

The current machine has no WDK and no trusted kernel-signing certificate, so
the .sys cannot be compiled or loaded here. These tests lock the security
contracts and the signature gate so the source cannot silently become a
"load any file" helper.
"""
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
DRIVER_DIR = ROOT / 'driver' / 'selfprotect'


def _read(name: str) -> str:
    return (DRIVER_DIR / name).read_text(encoding='utf-8')


def test_driver_uses_obregister_callbacks_for_process_handles():
    source = _read('AegisSelfProtect.c')
    assert 'ObRegisterCallbacks' in source
    assert 'ObUnRegisterCallbacks' in source
    assert 'PsProcessType' in source
    assert 'OB_OPERATION_HANDLE_CREATE' in source
    assert 'OB_OPERATION_HANDLE_DUPLICATE' in source
    assert 'PROCESS_TERMINATE' in source
    assert 'PsGetProcessImageFileName' in source
    assert 'MmGetSystemRoutineAddress' in source
    assert 'OperationInformation->KernelHandle' in source


def test_driver_protects_installed_aegis_images():
    source = _read('AegisSelfProtect.c')
    for image in ('AegisEngine.exe', 'AegisWatchdog.exe', 'Aegis-Immune.exe'):
        assert '"%s"' % image in source


def test_driver_is_wdm_x64_and_builds_from_project():
    root = ET.parse(DRIVER_DIR / 'AegisSelfProtect.vcxproj').getroot()
    text = (DRIVER_DIR / 'AegisSelfProtect.vcxproj').read_text(encoding='utf-8')
    assert 'WDM' in text
    assert 'WindowsKernelModeDriver10.0' in text
    assert 'AegisSelfProtect.c' in text
    assert root.tag.endswith('Project')


def test_install_refuses_invalid_driver_signature_before_creating_service():
    script = _read('Manage-SelfProtectDriver.ps1')
    assert 'Get-AuthenticodeSignature' in script
    assert "if ($sig.Status -ne 'Valid')" in script
    assert 'Refusing to install' in script
    assert "'kernel'" in script
    assert "'create', $ServiceName" in script
    assert "Invoke-Sc @('delete', $ServiceName)" in script
    assert '-AllowUnsigned' not in script


def test_build_script_has_wdk_and_microsoft_signing_gate():
    script = _read('build.ps1')
    assert 'Windows Kits' in script
    assert 'MSBuild' in script
    assert 'Microsoft Partner Center attestation' in script
    assert 'bcdedit /set testsigning on' in script


def test_driver_docs_state_the_production_signing_boundary():
    readme = (DRIVER_DIR / 'README.md').read_text(encoding='utf-8')
    assert '未编译、未签名、未安装' in readme
    assert 'Microsoft' in readme and 'attestation' in readme
    assert 'Windows-driver-samples' in readme
    assert 'CASL' in readme
