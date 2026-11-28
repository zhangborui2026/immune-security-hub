# -*- coding: utf-8 -*-
"""安装布局：仓库根、数据目录、配置/状态/日志位置。

设计意图：把「代码在哪」与「运行数据在哪」分开。

* **代码**留在仓库工作副本（``repo_root``，即 ``service/`` 的父目录），安装器
  不会把代码复制到别处，升级只需切分支；
* **运行数据**（宿主可执行文件、配置、水位、告警、日志）放在
  ``%ProgramData%\\Aegis-Immune``（可用 ``AEGIS_HOME`` 覆盖），符合 Windows
  服务的数据目录惯例，且**不碰 v1 生产目录 ``C:\\Ops``**。

服务（LocalSystem）与安装器（管理员）都用同一套路径推导，避免「装到 A、
服务读 B」的经典错位。
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

#: 环境变量：数据目录覆盖（测试与多实例部署用）。
ENV_HOME = 'AEGIS_HOME'
#: 环境变量：仓库根覆盖（服务宿主不在仓库内时用）。
ENV_REPO_ROOT = 'AEGIS_REPO_ROOT'
#: 默认数据目录。
DEFAULT_HOME = Path(r'C:\ProgramData') / 'Aegis-Immune'

#: 服务宿主可执行文件名——必须是这个名字，``Stop-Process -Name AegisEngine`` 才能命中。
ENGINE_EXE_NAME = 'AegisEngine.exe'
#: 看门狗宿主可执行文件名（与引擎分开，避免 ``Stop-Process -Name AegisEngine``
#: 顺带杀掉看门狗，导致「崩溃恢复」与「服务被停→拉起」两件事混在一起）。
WATCHDOG_EXE_NAME = 'AegisWatchdog.exe'


def default_repo_root() -> Path:
    """返回当前包所在的仓库根（``service/`` 的父目录）。"""
    return Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Layout:
    """安装布局（不可变）。

    :param repo_root: 仓库工作副本根目录（存放 ``collector/``、``core/``、``service/``）
    :param home: 运行数据根目录（默认 ``%ProgramData%\\Aegis-Immune``）
    """

    repo_root: Path
    home: Path

    # ---------------------------------------------------------------- 目录
    @property
    def engine_dir(self) -> Path:
        """服务宿主目录（``AegisEngine.exe``、DLL、``._pth``）。"""
        return self.home / 'engine'

    @property
    def config_dir(self) -> Path:
        """配置文件目录。"""
        return self.home / 'config'

    @property
    def state_dir(self) -> Path:
        """运行状态目录（心跳、水位、禁用标记）。"""
        return self.home / 'state'

    @property
    def logs_dir(self) -> Path:
        """日志目录。"""
        return self.home / 'logs'

    # ---------------------------------------------------------------- 文件
    @property
    def engine_exe(self) -> Path:
        """引擎服务宿主可执行文件（进程名 ``AegisEngine``）。"""
        return self.engine_dir / ENGINE_EXE_NAME

    @property
    def watchdog_exe(self) -> Path:
        """看门狗服务宿主可执行文件（进程名 ``AegisWatchdog``）。"""
        return self.engine_dir / WATCHDOG_EXE_NAME

    @property
    def python_pth(self) -> Path:
        """宿主 ``._pth`` 文件（文件名与当前解释器版本绑定，如 ``python313._pth``）。"""
        return self.engine_dir / ('python%d%d._pth' % (sys.version_info.major,
                                                       sys.version_info.minor))

    @property
    def engine_entry(self) -> Path:
        """引擎服务入口脚本（SCM 启动参数）。"""
        return self.repo_root / 'service' / 'winservice.py'

    @property
    def watchdog_entry(self) -> Path:
        """看门狗服务入口脚本（SCM 启动参数）。"""
        return self.repo_root / 'service' / 'watchdog_service.py'

    @property
    def config_path(self) -> Path:
        """引擎配置。"""
        return self.config_dir / 'engine-config.json'

    @property
    def baseline_path(self) -> Path:
        """引擎配置基线（「配置被改 → 按基线回滚」的唯一依据）。"""
        return self.config_dir / 'engine-config.baseline.json'

    @property
    def heartbeat_path(self) -> Path:
        """引擎心跳（服务存活证据，验收与 UI 都读它）。"""
        return self.state_dir / 'heartbeat.json'

    @property
    def watermark_path(self) -> Path:
        """采集层增量水位。"""
        return self.state_dir / 'collector-watermark.json'

    @property
    def watchdog_disable_flag(self) -> Path:
        """看门狗禁用标记：存在时看门狗不拉起引擎（卸载流程使用）。"""
        return self.state_dir / 'watchdog.disabled'

    @property
    def engine_log(self) -> Path:
        """引擎运行日志。"""
        return self.logs_dir / 'engine.log'

    @property
    def watchdog_log(self) -> Path:
        """看门狗运行日志。"""
        return self.logs_dir / 'watchdog.log'

    @property
    def install_log(self) -> Path:
        """安装/卸载操作日志。"""
        return self.logs_dir / 'installer.log'

    def alert_path(self, configured: str = '') -> Path:
        """告警 JSONL 路径。

        :param configured: 配置里的 ``alert_file``（相对路径按 ``home`` 解析，
            绝对路径原样使用）；空串表示默认 ``logs/alerts.jsonl``
        """
        if not configured:
            return self.logs_dir / 'alerts.jsonl'
        candidate = Path(configured)
        return candidate if candidate.is_absolute() else self.home / candidate

    # ---------------------------------------------------------------- 操作
    def ensure_dirs(self) -> None:
        """创建运行所需目录（幂等）。"""
        for directory in (self.engine_dir, self.config_dir, self.state_dir, self.logs_dir):
            directory.mkdir(parents=True, exist_ok=True)

    def as_dict(self) -> dict:
        """输出便于日志/JSON 的路径表。"""
        return {
            'repo_root': str(self.repo_root),
            'home': str(self.home),
            'engine_dir': str(self.engine_dir),
            'config_path': str(self.config_path),
            'baseline_path': str(self.baseline_path),
            'heartbeat_path': str(self.heartbeat_path),
            'engine_log': str(self.engine_log),
        }


def resolve_layout(repo_root: Optional[Path | str] = None,
                   home: Optional[Path | str] = None) -> Layout:
    """推导安装布局。

    优先级：显式参数 > 环境变量 > 默认值。

    :param repo_root: 仓库根；``None`` 时读 ``AEGIS_REPO_ROOT``，否则用本包父目录
    :param home: 数据目录；``None`` 时读 ``AEGIS_HOME``，否则用 ``%ProgramData%``
    :raises ValueError: 显式传入的仓库根不含 ``service/`` 包
    """
    if repo_root is not None:
        root = Path(repo_root).expanduser().resolve()
    elif os.environ.get(ENV_REPO_ROOT):
        root = Path(os.environ[ENV_REPO_ROOT]).expanduser().resolve()
    else:
        root = default_repo_root()

    if not (root / 'service').is_dir():
        raise ValueError('仓库根不含 service/ 包：%s' % root)

    if home is not None:
        data_home = Path(home).expanduser().resolve()
    elif os.environ.get(ENV_HOME):
        data_home = Path(os.environ[ENV_HOME]).expanduser().resolve()
    else:
        data_home = DEFAULT_HOME
    return Layout(repo_root=root, home=data_home)
