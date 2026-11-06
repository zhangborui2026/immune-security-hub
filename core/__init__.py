"""Aegis-Immune 跨平台内核（纯标准库，零第三方依赖）。

设计目标：把与操作系统无关的能力收敛到这里——
  · models   统一数据模型（事件 / 告警 / 白名单）
  · policy   免疫耐受匹配（进程名 / 路径 / 前缀 / 命令行 / 禁区）
  · rules    规则引擎（吃标准事件，输出告警）
  · receipts AI-CAP 回执哈希链
  · store    jsonl / json 读写

各平台适配器（adapters/<os>/）只负责：把该系统的原始日志转成 Event、把动作翻译成该系统的命令。
"""

__version__ = '0.1.0'
SCHEMA_EVENT = 'aegis-event/v1'
SCHEMA_ALERT = 'aegis-alert/v1'
