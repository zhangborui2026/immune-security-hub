# -*- coding: utf-8 -*-
"""AI Provider 抽象（v2.0.1）：DeepSeek 主，兼容 6 家。

安全约束：
* 默认离线；无 Key 时不发请求；
* Key 优先环境变量，其次 Windows DPAPI 加密文件；
* 只发送调用方给的消息，不在本模块拼系统 shell；
* 输出不做任何自动执行。
"""
from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

PROVIDERS: Dict[str, Dict[str, Any]] = {
    'deepseek': {
        'label': 'DeepSeek', 'style': 'openai', 'base': 'https://api.deepseek.com',
        'model': 'deepseek-chat', 'env': 'AEGIS_AI_DEEPSEEK_KEY',
    },
    'openai': {
        'label': 'OpenAI', 'style': 'openai', 'base': 'https://api.openai.com/v1',
        'model': 'gpt-4o-mini', 'env': 'AEGIS_AI_OPENAI_KEY',
    },
    'qwen': {
        'label': '阿里云百炼 Qwen', 'style': 'openai',
        'base': 'https://dashscope.aliyuncs.com/compatible-mode/v1',
        'model': 'qwen-plus', 'env': 'AEGIS_AI_QWEN_KEY',
    },
    'zhipu': {
        'label': '智谱 GLM', 'style': 'openai', 'base': 'https://open.bigmodel.cn/api/paas/v4',
        'model': 'glm-4-flash', 'env': 'AEGIS_AI_ZHIPU_KEY',
    },
    'anthropic': {
        'label': 'Anthropic Claude', 'style': 'anthropic', 'base': 'https://api.anthropic.com',
        'model': 'claude-3-5-sonnet-latest', 'env': 'AEGIS_AI_ANTHROPIC_KEY',
    },
    'gemini': {
        'label': 'Google Gemini', 'style': 'gemini',
        'base': 'https://generativelanguage.googleapis.com/v1beta',
        'model': 'gemini-1.5-flash', 'env': 'AEGIS_AI_GEMINI_KEY',
    },
}
DEFAULT_PROVIDER = 'deepseek'
KEY_FILE_NAME = 'ai-keys.json'


def key_file() -> Path:
    home = Path(os.environ.get('ProgramData', r'C:\ProgramData')) / 'Aegis-Immune'
    return home / KEY_FILE_NAME


def _protect(text: str) -> str:
    try:
        import win32crypt  # type: ignore[import-untyped]  # pywin32 无官方类型存根
        blob = win32crypt.CryptProtectData(text.encode('utf-8'), 'Aegis AI key', None, None, None, 0)
        return base64.b64encode(blob).decode('ascii')
    except Exception:
        return ''


def _unprotect(blob_b64: str) -> str:
    try:
        import win32crypt  # type: ignore[import-untyped]  # pywin32 无官方类型存根
        raw = base64.b64decode(blob_b64)
        _desc, data = win32crypt.CryptUnprotectData(raw, None, None, None, 0)
        return data.decode('utf-8')
    except Exception:
        return ''


def set_key(provider: str, key: str) -> bool:
    """保存 DPAPI 加密 Key（管理员/当前用户上下文）；失败返回 False。"""
    if provider not in PROVIDERS or not key:
        return False
    protected = _protect(key)
    if not protected:
        return False
    path = key_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {}
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding='utf-8'))
            except ValueError:
                data = {}
        data[provider] = protected
        tmp = path.with_suffix('.tmp')
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def get_key(provider: str) -> str:
    spec = PROVIDERS.get(provider)
    if not spec:
        return ''
    env = os.environ.get(str(spec['env'])) or ''
    if env:
        return env.strip()
    path = key_file()
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        blob = data.get(provider) or ''
        return _unprotect(blob).strip() if blob else ''
    except (OSError, ValueError):
        return ''


def configured() -> Dict[str, bool]:
    return {pid: bool(get_key(pid)) for pid in PROVIDERS}


def _post_json(url: str, headers: Dict[str, str], payload: Dict[str, Any], timeout: float) -> Dict[str, Any]:
    req = urllib.request.Request(url, data=json.dumps(payload, ensure_ascii=False).encode('utf-8'),
                                 headers=headers, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode('utf-8', 'replace'))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode('utf-8', 'replace')[:1000]
        raise RuntimeError('AI HTTP %s: %s' % (exc.code, detail)) from exc
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise RuntimeError('AI 请求失败：%s' % exc) from exc


def chat(provider: str, messages: List[Dict[str, str]], *, model: str = '',
         timeout: float = 60.0) -> str:
    """调用指定 Provider，返回纯文本；失败抛 RuntimeError。"""
    pid = provider if provider in PROVIDERS else DEFAULT_PROVIDER
    spec = PROVIDERS[pid]
    key = get_key(pid)
    if not key:
        raise RuntimeError('provider %s 未配置 API Key' % pid)
    model = model or str(spec['model'])
    style = spec['style']
    if style == 'openai':
        url = str(spec['base']).rstrip('/') + '/chat/completions'
        headers = {'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'}
        data = _post_json(url, headers, {'model': model, 'messages': messages, 'temperature': 0.1}, timeout)
        try:
            return str(data['choices'][0]['message']['content'])
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError('AI 响应格式异常') from exc
    if style == 'anthropic':
        url = str(spec['base']).rstrip('/') + '/v1/messages'
        headers = {'x-api-key': key, 'anthropic-version': '2023-06-01', 'Content-Type': 'application/json'}
        system = ' '.join(m['content'] for m in messages if m.get('role') == 'system')
        user = [m for m in messages if m.get('role') != 'system']
        data = _post_json(url, headers, {'model': model, 'max_tokens': 1200,
                                         'system': system, 'messages': user}, timeout)
        try:
            return ''.join(part.get('text', '') for part in data['content'])
        except (KeyError, TypeError) as exc:
            raise RuntimeError('AI 响应格式异常') from exc
    if style == 'gemini':
        url = ('%s/models/%s:generateContent?key=%s'
               % (str(spec['base']).rstrip('/'), model, key))
        contents = [{'role': 'user' if m.get('role') != 'assistant' else 'model',
                     'parts': [{'text': m.get('content', '')}]} for m in messages]
        data = _post_json(url, {'Content-Type': 'application/json'}, {'contents': contents}, timeout)
        try:
            return str(data['candidates'][0]['content']['parts'][0]['text'])
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError('AI 响应格式异常') from exc
    raise RuntimeError('未知 Provider 类型')
