#!/usr/bin/env python3
"""证据链完整性校验：逐条重算 SHA-256，任何篡改/断序都会报错。

用法：
  python verify_chain.py                # 校验默认路径
  python verify_chain.py /path/to.jsonl # 校验指定文件
退出码 0=完整，1=发现问题。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from chain_log import CHAIN_FILE, verify_chain_file  # noqa: E402


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else CHAIN_FILE
    ok, last_seq, error = verify_chain_file(path)
    if ok:
        print(f"CHAIN_OK: {path}, {last_seq + 1} record(s) (seq 0..{last_seq})")
        return 0
    print(f"CHAIN_BROKEN: {path}: {error}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
