"""版本源对齐守卫：CHANGELOG / README / 安装包版本必须一致。

背景（v2 收口，2026-11-28）：
    v2 终树里存在**两个版本源**——`tools/New-Sbom.ps1` 从 `CHANGELOG.md` 最新条目取版本，
    而 `tools/build-package.py` 从 `desktop/package.json` 取版本。
    结果 SBOM 写 `v1.4.8`、安装包却是 `2.0.0`，两边静默漂移。

    本测试把三者钉在一起：任何一处单独改动都会立刻变红，
    而不是等到发版时才发现 SBOM 与安装包对不上。

为什么不管 git tag：
    `tools/Check-Version.ps1` 的第四条是「CHANGELOG 最新版本 == 最新 annotated tag」。
    tag 是**仓库全局**的，在 v2 尚未合入 main 之前就打出 `v2.0.0`，
    会让仍在 `v1.4.8` 的 main 上跑 Check-Version 直接失败。
    因此 tag 留给发版流程（`tools/Release.ps1`）在合并后创建，本测试只守「文件级」的版本源。
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

CHANGELOG = ROOT / 'CHANGELOG.md'
README = ROOT / 'README.md'
PACKAGE_JSON = ROOT / 'desktop' / 'package.json'

#: 与 `tools/New-Sbom.ps1::Get-ProjectVersion` 同一个正则，保证判定口径一致。
_VERSION_PATTERN = re.compile(r'##\s*\[?(v\d+\.\d+\.\d+)\]?')

#: README 顶部徽标行里的版本，形如 `<strong>当前 v2.0.0</strong>`。
_README_PATTERN = re.compile(r'当前\s*(v\d+\.\d+\.\d+)')


def _changelog_version() -> str:
    """返回 CHANGELOG 首个版本条目的版本号（含 `v` 前缀）。"""
    text = CHANGELOG.read_text(encoding='utf-8')
    match = _VERSION_PATTERN.search(text)
    assert match is not None, 'CHANGELOG 里找不到 `## [vX.Y.Z]` 形式的版本条目'
    return match.group(1)


def _package_version() -> str:
    """返回 `desktop/package.json` 的 version（不含 `v` 前缀）。"""
    data = json.loads(PACKAGE_JSON.read_text(encoding='utf-8'))
    version = str(data.get('version', '')).strip()
    assert version, 'desktop/package.json 缺少 version 字段'
    return version


def _readme_version() -> str:
    """返回 README 徽标行里的版本（含 `v` 前缀）。"""
    text = README.read_text(encoding='utf-8')
    match = _README_PATTERN.search(text)
    assert match is not None, 'README 里找不到 `当前 vX.Y.Z` 的版本表述'
    return match.group(1)


@pytest.mark.parametrize('case', ['changelog_vs_package', 'changelog_vs_readme'])
def test_version_sources_agree(case: str) -> None:
    """CHANGELOG / README / package.json 三处版本必须完全一致。

    :param case: 用例标识，决定比对哪一对版本源。
    """
    changelog = _changelog_version()
    if case == 'changelog_vs_package':
        package = 'v' + _package_version()
        assert changelog == package, (
            'CHANGELOG 版本(%s) 与 desktop/package.json(%s) 不一致；'
            'SBOM 取 CHANGELOG、安装包取 package.json，两者必须同源' % (changelog, package)
        )
    else:
        readme = _readme_version()
        assert changelog == readme, (
            'CHANGELOG 版本(%s) 与 README 徽标(%s) 不一致；'
            '`tools/Check-Version.ps1` 会判失败' % (changelog, readme)
        )


def test_version_source_files_exist() -> None:
    """三个版本源文件都必须存在，缺一个就等于版本对齐无从校验。"""
    for path in (CHANGELOG, README, PACKAGE_JSON):
        assert path.is_file(), '缺少版本源文件：%s' % path.relative_to(ROOT)
