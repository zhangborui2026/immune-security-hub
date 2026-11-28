# -*- coding: utf-8 -*-
"""项目版本读取（以 ``CHANGELOG.md`` 最新条目为准，与 git tag 解耦）。

与 ``tools/New-Sbom.ps1`` 的 ``Get-ProjectVersion`` 同一口径，避免 SBOM 里的
版本和 ``AegisEngine.exe --version`` 说法不一致。
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

#: CHANGELOG 里版本标题的正则（``## [v1.4.8] - 2026-11-21``）。
_VERSION_PATTERN = re.compile(r'##\s*\[?(v\d+\.\d+\.\d+)\]?')


def read_project_version(repo_root: Path | str) -> str:
    """读取仓库版本号；读不到返回 ``unknown``（不抛异常，调用方决定如何提示）。"""
    changelog = Path(repo_root) / 'CHANGELOG.md'
    try:
        text = changelog.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return 'unknown'
    match = _VERSION_PATTERN.search(text)
    return match.group(1) if match else 'unknown'


def version_string(repo_root: Optional[Path | str] = None) -> str:
    """返回 ``Aegis-Immune vX.Y.Z (v2/S3)`` 形式的一行版本串。"""
    from .paths import default_repo_root
    root = Path(repo_root) if repo_root is not None else default_repo_root()
    return 'Aegis-Immune %s (v2/S3 service)' % read_project_version(root)
