# -*- coding: utf-8 -*-
"""``python -m collector`` 入口：等价 ``python -m collector.sysmon``。

用 package 入口可以避免 ``-m collector.sysmon`` 触发
``RuntimeWarning: 'collector.sysmon' found in sys.modules``。
"""
from __future__ import annotations

import sys

from .sysmon import main

if __name__ == '__main__':
    sys.exit(main())
