#!/usr/bin/env python3
"""日志脱敏模块（P1）。

铁律：
1. 本地证据链 security_events.jsonl 永远保存原始数据，绝不就地脱敏；
2. 本模块只对「离开服务器的副本」生效（发往 DeepSeek 的内容、对外报告等）；
3. 自动封禁/溯源判定必须使用原始 IP，不得使用脱敏后的数据。

IP 脱敏保留前两段（/16 粒度），既隐藏主机身份，又保留「多 IP 同网段协同」
的分析价值，例如 203.0.113.45 -> 203.0.x.x。
"""
import re
from typing import Any

# 常见大模型 API Key（sk- 开头，兼容不同厂商的长度与连字符）
_API_KEY = re.compile(r"sk-[A-Za-z0-9\-_]{16,}")
# AWS Access Key ID
_AWS_AKID = re.compile(r"AKIA[0-9A-Z]{16}")
# Authorization: Bearer <token>
_BEARER = re.compile(r"(?i)(bearer\s+)([A-Za-z0-9\-_\.=]{16,})")
# 形如 aws_secret_access_key = xxxx 的键值对
_KV_SECRET = re.compile(
    r"(?i)(secret[_-]?access[_-]?key[\"'\s:=]{1,4})([A-Za-z0-9/+=]{20,})"
)
# 标准 IPv4
_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)


def _mask_ip(match: "re.Match[str]") -> str:
    parts = match.group(0).split(".")
    return f"{parts[0]}.{parts[1]}.x.x"


def sanitize_text(text: str) -> str:
    """对一段文本做脱敏，返回脱敏后的副本。"""
    text = _API_KEY.sub("sk-[REDACTED]", text)
    text = _AWS_AKID.sub("AKIA[REDACTED]", text)
    text = _BEARER.sub(lambda m: m.group(1) + "[REDACTED]", text)
    text = _KV_SECRET.sub(lambda m: m.group(1) + "[REDACTED]", text)
    text = _IPV4.sub(_mask_ip, text)
    return text


def sanitize_obj(obj: Any) -> Any:
    """递归脱敏 dict/list/str，返回全新对象，不修改入参。"""
    if isinstance(obj, str):
        return sanitize_text(obj)
    if isinstance(obj, list):
        return [sanitize_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {key: sanitize_obj(value) for key, value in obj.items()}
    return obj
