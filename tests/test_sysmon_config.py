# -*- coding: utf-8 -*-
"""Sysmon 配置可达成性回归。

这几条断言守住一个真实事故：``onmatch="include"`` 配空过滤集时，
Sysmon 不产出任何事件，导致 R7/R17/R19 在部署环境中永久不可达。
配置可以调整范围，但不得再次出现「空 include」或删掉 ImageLoad/CreateRemoteThread/
ProcessTampering 的事件面。
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / 'tools' / 'sysmon' / 'aegis-sysmon.xml'

#: 必须有过滤条件的 include 事件面（空 include = 不采集）。
REQUIRED_INCLUDE = ('ImageLoad', 'CreateRemoteThread', 'ProcessTampering',
                    'ProcessAccess', 'FileCreate', 'RegistryEvent')


def _event_filtering():
    root = ET.parse(CONFIG).getroot()
    node = root.find('EventFiltering')
    assert node is not None, 'Sysmon XML 缺少 EventFiltering'
    return node


def test_event_tags_are_unique():
    names = [child.tag for child in _event_filtering() if isinstance(child.tag, str)]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    assert duplicates == [], 'Sysmon 事件标签重复：%r' % duplicates


def test_required_include_faces_have_filters():
    filtering = _event_filtering()
    for name in REQUIRED_INCLUDE:
        node = filtering.find(name)
        assert node is not None, '缺少 Sysmon 事件面：%s' % name
        assert node.get('onmatch') == 'include', '%s 必须为 include' % name
        assert len(list(node)) > 0, '%s 是空 include，不会产出任何事件' % name


def test_image_load_covers_r7_temp_and_download_paths():
    node = _event_filtering().find('ImageLoad')
    assert node is not None
    values = [child.text or '' for child in node]
    assert any('\\Temp\\' in value for value in values), values
    assert any('\\Downloads\\' in value for value in values), values


def test_image_load_covers_white_black_user_writable_paths():
    node = _event_filtering().find('ImageLoad')
    assert node is not None
    values = [child.text or '' for child in node]
    for marker in ('\\AppData\\', '\\ProgramData\\', '\\Users\\Public\\'):
        assert any(marker in value for value in values), (marker, values)


def test_create_remote_thread_and_tampering_have_broad_filters():
    filtering = _event_filtering()
    create_remote = filtering.find('CreateRemoteThread')
    tampering = filtering.find('ProcessTampering')
    assert create_remote is not None and len(list(create_remote)) > 0
    assert tampering is not None and len(list(tampering)) > 0
