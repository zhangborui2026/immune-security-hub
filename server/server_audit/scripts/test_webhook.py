#!/usr/bin/env python3
"""发送一条 Webhook 测试消息，用于更换飞书/企微配置后自检。

用法（root 或 canary 均可，脚本自行读取 /opt/opencanary/.env）：
    /opt/opencanary/venv/bin/python /opt/opencanary/scripts/test_webhook.py
"""
import os
import sys
import time

sys.path.insert(0, "/opt/opencanary/scripts")

ENV_PATH = "/opt/opencanary/.env"
with open(ENV_PATH, encoding="utf-8") as fh:
    for raw_line in fh:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip())

import weekly_audit  # noqa: E402  必须在环境变量设置之后导入

print("WEBHOOK_TYPE =", weekly_audit.WEBHOOK_TYPE or "(未设置，默认企微格式)")
print("WEBHOOK_URL  =", weekly_audit.WEBHOOK_URL[:48] + "..." if weekly_audit.WEBHOOK_URL else "(未配置)")
print("WEBHOOK_SECRET =", "已配置" if weekly_audit.WEBHOOK_SECRET else "未配置（飞书开启签名校验时必填）")

message = f"【测试】Webhook 配置验证成功，发送时间 {time.strftime('%Y-%m-%d %H:%M:%S')}。"
ok = weekly_audit._notify_text(message)
print("发送结果:", "成功" if ok else "失败，请检查上方错误日志（常见原因：签名密钥错误、URL 已失效）")
sys.exit(0 if ok else 1)
