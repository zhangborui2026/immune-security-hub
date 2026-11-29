# -*- coding: utf-8 -*-
"""F-01/F-02 回归：双令牌 ACL 策略 + 浏览器 DOM XSS 静态检查。"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from installer.console import (  # noqa: E402
    SID_ADMINISTRATORS,
    SID_LOCAL_SYSTEM,
    SID_USERS,
    _acl_matches_policy,
    _acl_matches_read_policy,
)

FULL = 0x1F01FF
READ = 0x120089  # FILE_GENERIC_READ（示例）
WRITE = 0x10000  # DELETE


def _entry(sid, mask):
    return {'sid': sid, 'mask': mask}


class TestConsoleTokenAcl(unittest.TestCase):
    def test_admin_policy_allows_no_users_ace(self):
        entries = [_entry(SID_LOCAL_SYSTEM, FULL), _entry(SID_ADMINISTRATORS, FULL)]
        self.assertTrue(_acl_matches_policy(entries))

    def test_admin_policy_rejects_users_read(self):
        entries = [_entry(SID_LOCAL_SYSTEM, FULL), _entry(SID_ADMINISTRATORS, FULL),
                   _entry(SID_USERS, READ)]
        self.assertFalse(_acl_matches_policy(entries))

    def test_read_policy_allows_users_read_only(self):
        entries = [_entry(SID_LOCAL_SYSTEM, FULL), _entry(SID_ADMINISTRATORS, FULL),
                   _entry(SID_USERS, READ)]
        self.assertTrue(_acl_matches_read_policy(entries))

    def test_read_policy_rejects_users_write(self):
        entries = [_entry(SID_LOCAL_SYSTEM, FULL), _entry(SID_ADMINISTRATORS, FULL),
                   _entry(SID_USERS, READ | WRITE)]
        self.assertFalse(_acl_matches_read_policy(entries))


class TestBrowserDomXss(unittest.TestCase):
    def test_process_rows_do_not_inline_onclick(self):
        with open(os.path.join(ROOT, 'web', 'console.py'), encoding='utf-8') as f:
            source = f.read()
        self.assertNotIn("onclick=\"killProc(", source)
        self.assertIn('class="danger kill-proc"', source)

    def test_esc_escapes_single_quote(self):
        with open(os.path.join(ROOT, 'web', 'console.py'), encoding='utf-8') as f:
            source = f.read()
        self.assertIn("'&#39;'", source)
        self.assertIn('/[&<>"\']/g', source)


if __name__ == '__main__':
    unittest.main(verbosity=2)
