# -*- coding: utf-8 -*-
"""Aegis-Immune v2 引擎层（S3）：Windows 服务化 + 自愈 + 安装/卸载。

模块划分::

    service.paths          —— 安装布局（仓库根、ProgramData 数据目录、日志/状态路径）
    service.config         —— 引擎配置的严格加载与「按基线回滚」
    service.alerts         —— 告警记录与 JSONL 落盘（含 Session 0 标识）
    service.engine         —— 检测主循环：collector → core.rules_win → 告警
    service.selfheal       —— 自愈：服务被停→拉起、配置回滚、Sysmon 配置异常检测
    service.watchdog       —— 看门狗循环（AegisWatchdog 服务使用）
    service.host           —— 服务宿主引导（pywin32 DLL 目录、仓库根注入）
    service.winservice     —— AegisEngine 服务入口（SCM 宿主）
    service.watchdog_service —— AegisWatchdog 服务入口
    service.console_config —— 控制台令牌/配置文件契约（S11）
    service.console_service —— AegisConsole 服务入口（S11：宿主 web/console.py）
    installer.*            —— 安装 / 卸载 / 8 项安装验收

三条硬性设计约束（不接受再讨论，安装器与自愈逻辑一律照此实现）：

1. **引擎不是 Electron 的子进程。** 引擎由 SCM（服务控制管理器）以 LocalSystem
   启动，属于 Session 0 的独立进程。Electron 只是客户端：窗口关闭、用户注销、
   无人登录，引擎都继续运行并继续写告警。
2. **UI 不继承引擎权限。** Electron 以普通用户（中等完整性）运行，只能通过
   Token 鉴权的 HTTP 接口读取/操作引擎，绝不与引擎共享进程、令牌或句柄。
3. **权限只在安装时申请一次。** 服务注册（`sc create` 等价操作）是唯一需要
   管理员的步骤；此后开机自启由 SCM 负责，不弹 UAC，**也不用计划任务
   「最高权限」绕过**——本包不创建任何计划任务（只有安装验收的 R2 探针会
   临时创建一个 SYSTEM 任务并在用完后立即删除）。
"""
from __future__ import annotations

__all__ = [
           'CONSOLE_DISPLAY_NAME',
           'CONSOLE_SERVICE_NAME',
           'ENGINE_SERVICE_NAME',
           'SERVICE_DISPLAY_NAME',
           'WATCHDOG_DISPLAY_NAME',
           'WATCHDOG_SERVICE_NAME',
]

#: 引擎服务名（与验收命令 ``sc.exe query AegisEngine`` 对应）。
ENGINE_SERVICE_NAME = 'AegisEngine'
#: 看门狗服务名（负责「服务被停 → 拉起」，幂等）。
WATCHDOG_SERVICE_NAME = 'AegisWatchdog'
#: 控制台服务名（S11：宿主 ``web/console.py``，只监听 127.0.0.1:8808）。
CONSOLE_SERVICE_NAME = 'AegisConsole'
#: 服务显示名。
SERVICE_DISPLAY_NAME = 'Aegis-Immune Engine'
WATCHDOG_DISPLAY_NAME = 'Aegis-Immune Watchdog'
CONSOLE_DISPLAY_NAME = 'Aegis-Immune Console'
