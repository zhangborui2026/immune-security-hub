#!/usr/bin/env python3
"""P4：从服务器 SFTP 拉取蜜罐日报到本地 G 盘。

用法：
  python pull_reports.py              # 拉取全部日报
  python pull_reports.py --days 7     # 仅拉取最近 7 天

拉取内容：
- /opt/opencanary/logs/reports/*.json  → G:\\04_个人文档\\比赛\\攻击日报\\
- /opt/opencanary/logs/reports/*.md    → 同上
- pending_approval.json                → G:\\04_个人文档\\比赛\\待审批\\（可选）
- audit_history.jsonl                  → G:\\04_个人文档\\比赛\\审计历史\\（可选）

依赖：paramiko（本地 Miniconda 已装）。
"""
import argparse
import os
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

import paramiko

HOST = os.environ.get("OEL_SSH_HOST", "10.66.66.1")  # 仅经 WireGuard 内网，不直连公网 22
PORT = 22
USER = "root"
KEY_PATH = os.environ.get(
    "OEL_SSH_KEY", str(Path.home() / ".ssh" / "id_ed25519")
)

REMOTE_REPORTS = "/opt/opencanary/logs/reports"
LOCAL_ROOT = os.environ.get(
    "OEL_REPORT_ROOT", str(Path.home() / "oel-reports")
)
LOCAL_REPORTS = os.path.join(LOCAL_ROOT, "攻击日报")


def connect():
    cli = paramiko.SSHClient()
    # 2026-10-23：拒绝未知主机密钥（旧实现 AutoAddPolicy() 不校验主机，存在中间人劫持风险）。
    # 首次使用前在本地执行一次，把 WG 内网主机密钥写入 known_hosts：
    #   ssh-keyscan -p 22 10.66.66.1 >> ~/.ssh/known_hosts   （Windows: %USERPROFILE%\.ssh\known_hosts）
    cli.load_system_host_keys()
    cli.set_missing_host_key_policy(paramiko.RejectPolicy())
    pkey = paramiko.Ed25519Key.from_private_key_file(KEY_PATH)
    cli.connect(
        HOST, port=PORT, username=USER, pkey=pkey,
        timeout=20, allow_agent=False, look_for_keys=False,
    )
    return cli


def pull_reports(days: int) -> int:
    """拉取日报。返回下载文件总数。"""
    cli = connect()
    sftp = cli.open_sftp()
    downloaded = 0
    try:
        os.makedirs(LOCAL_REPORTS, exist_ok=True)

        # 拉取日报
        files = sorted(sftp.listdir(REMOTE_REPORTS))
        cutoff = (date.today() - timedelta(days=days - 1)).isoformat()
        for name in files:
            if not (name.endswith(".json") or name.endswith(".md")):
                continue
            if days > 0 and name[:10] < cutoff:
                continue
            remote = f"{REMOTE_REPORTS}/{name}"
            local = os.path.join(LOCAL_REPORTS, name)
            # 幂等：文件已存在且大小相同则跳过
            try:
                remote_stat = sftp.stat(remote)
                if os.path.exists(local) and os.path.getsize(local) == remote_stat.st_size:
                    continue
            except FileNotFoundError:
                continue
            sftp.get(remote, local)
            downloaded += 1
            print(f"  ✓ {name}")

    finally:
        sftp.close()
        cli.close()
    return downloaded


def main() -> int:
    parser = argparse.ArgumentParser(description="SFTP 拉取蜜罐日报到 G 盘")
    parser.add_argument("--days", type=int, default=0, help="仅拉取最近 N 天（0=全部）")
    args = parser.parse_args()

    print(f"拉取日报到 {LOCAL_REPORTS}")
    try:
        downloaded = pull_reports(args.days)
    except Exception as exc:  # noqa: BLE001
        print(f"[错误] {exc}", file=sys.stderr)
        return 1
    print(f"完成，共拉取 {downloaded} 个文件")
    return 0


if __name__ == "__main__":
    sys.exit(main())
