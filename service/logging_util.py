# -*- coding: utf-8 -*-
"""日志装配（滚动文件 + 可选控制台）。

服务没有控制台，日志文件是唯一可观测出口，所以：

* 文件用 ``RotatingFileHandler``（防止把系统盘写满）；
* 级别来自配置（严格校验过的 ``log_level``）；
* **不吞异常**：日志目录不可创建时抛 ``OSError``，由服务启动路径报错退出并让
  SCM 记录事件，而不是「静默地没有日志」。
"""
from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional

#: 单个日志文件上限（字节）与保留份数。
MAX_LOG_BYTES = 2 * 1024 * 1024
LOG_BACKUP_COUNT = 3

#: 日志格式：时间 + 级别 + 模块 + 消息。
LOG_FORMAT = '%(asctime)s %(levelname)-7s %(name)s: %(message)s'


def build_logger(name: str, log_file: Path, level: str = 'INFO',
                 console: bool = False) -> logging.Logger:
    """构造（或复用）带滚动文件的 logger。

    :param name: logger 名（``aegis.engine`` / ``aegis.watchdog``）
    :param log_file: 日志文件路径
    :param level: 级别名（DEBUG/INFO/WARNING/ERROR/CRITICAL）
    :param console: 是否同时输出到 stderr（``--console`` 调试模式）
    :raises OSError: 日志目录/文件不可创建
    """
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    # 幂等：重复调用（服务重连、单测多次构造）不叠加 handler。
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    path = Path(log_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    file_handler = RotatingFileHandler(str(path), maxBytes=MAX_LOG_BYTES,
                                       backupCount=LOG_BACKUP_COUNT, encoding='utf-8')
    file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
    logger.addHandler(file_handler)

    if console:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(logging.Formatter(LOG_FORMAT))
        logger.addHandler(stream_handler)
    return logger


def get_optional_logger(name: str) -> Optional[logging.Logger]:
    """取一个已存在的 logger（未配置时返回 ``None``，供库函数降级到 stderr）。"""
    logger = logging.getLogger(name)
    return logger if logger.handlers else None
