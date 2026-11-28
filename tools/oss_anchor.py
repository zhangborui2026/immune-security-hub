#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P1-B：把 AI-CAP 链头摘要写入阿里云 OSS 对象锁（WORM）。

只读取环境变量中的凭据，不把 AK/SK 写到日志/仓库：
  AEGIS_OSS_ENDPOINT / AEGIS_OSS_BUCKET
  AEGIS_OSS_ACCESS_KEY_ID / AEGIS_OSS_ACCESS_KEY_SECRET
  AEGIS_OSS_RETAIN_DAYS (default 90)
"""
import datetime
import json
import os
import sys

try:
    import oss2
except Exception as exc:  # pragma: no cover
    print(json.dumps({'ok': False, 'error': 'oss2 missing: %s' % exc}, ensure_ascii=False))
    sys.exit(1)


def env(name: str, default: str = '') -> str:
    return (os.environ.get(name) or default).strip()


def main() -> int:
    endpoint = env('AEGIS_OSS_ENDPOINT')
    bucket_name = env('AEGIS_OSS_BUCKET')
    ak = env('AEGIS_OSS_ACCESS_KEY_ID')
    sk = env('AEGIS_OSS_ACCESS_KEY_SECRET')
    if not all((endpoint, bucket_name, ak, sk)):
        print(json.dumps({'ok': False, 'status': 'not_configured',
                          'error': 'missing AEGIS_OSS_* environment variables'}, ensure_ascii=False))
        return 2
    if len(sys.argv) < 2:
        print(json.dumps({'ok': False, 'error': 'payload file argument required'}, ensure_ascii=False))
        return 1
    try:
        with open(sys.argv[1], 'r', encoding='utf-8-sig') as f:
            payload = json.load(f)
    except Exception as exc:
        print(json.dumps({'ok': False, 'error': 'bad payload: %s' % exc}, ensure_ascii=False))
        return 1

    seq = str(payload.get('seq', 'unknown'))
    ts = str(payload.get('anchor_ts', ''))
    day = datetime.datetime.now(datetime.timezone.utc).strftime('%Y/%m/%d')
    key = 'aegis/anchor/%s/%s-%s.json' % (day, seq, datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    days = int(env('AEGIS_OSS_RETAIN_DAYS', '90') or '90')
    retain = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)).strftime('%Y-%m-%dT%H:%M:%SZ')
    headers = {
        'x-oss-object-lock-mode': 'COMPLIANCE',
        'x-oss-object-lock-retain-until-date': retain,
    }
    try:
        auth = oss2.Auth(ak, sk)
        bucket = oss2.Bucket(auth, endpoint, bucket_name)
        data = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode('utf-8')
        result = bucket.put_object(key, data, headers=headers)
        head = bucket.head_object(key)
        print(json.dumps({
            'ok': True,
            'status': 'uploaded',
            'key': key,
            'size': len(data),
            'etag': str(getattr(result, 'etag', '') or ''),
            'lock_mode': str(head.headers.get('x-oss-object-lock-mode', '')),
            'retain_until': str(head.headers.get('x-oss-object-lock-retain-until-date', '')),
        }, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(json.dumps({'ok': False, 'status': 'upload_failed', 'error': str(exc)}, ensure_ascii=False))
        return 1


if __name__ == '__main__':
    sys.exit(main())
