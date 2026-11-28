# -*- coding: utf-8 -*-
"""Aegis-Immune v2 安装器包（S3）。

入口::

    python -m installer install          # 构建宿主 + 注册服务 + 启动
    python -m installer verify           # 8 项安装验收（Install-Aegis.ps1 的 Python 版）
    python -m installer probe-session0   # 用 SYSTEM 计划任务触发 R2，验证 Session 0 告警
    python -m installer uninstall        # 卸载（Sysmon 卸载受红线保护，默认不执行）
"""
from __future__ import annotations

__all__ = ['acceptance', 'install', 'probe_session0', 'runtime', 'services', 'tasks',
           'uninstall']
