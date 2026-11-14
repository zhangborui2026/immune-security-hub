# -*- coding: utf-8 -*-
"""tools/DailyReport.py 的单元测试（不依赖真实日志）。"""
import os
import sys
import tempfile
import unittest
from datetime import date, datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools import DailyReport as dr


class ParseTimestampTests(unittest.TestCase):
    def test_parse_iso_with_offset(self):
        ts = dr._parse_ts("2026-11-14T14:00:00+08:00")
        self.assertIsNotNone(ts)
        self.assertEqual(ts.year, 2026)

    def test_parse_naive(self):
        ts = dr._parse_ts("2026-11-14T14:00:00")
        self.assertIsNotNone(ts)

    def test_parse_invalid_returns_none(self):
        self.assertIsNone(dr._parse_ts("not-a-time"))
        self.assertIsNone(dr._parse_ts(None))


class CollectTests(unittest.TestCase):
    def test_collect_alerts_filters_window(self):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8")
        try:
            tmp.write('{"ts":"2026-11-14T10:00:00+08:00","level":"high","rule":"R3","image":"C:\\\\a.exe"}\n')
            tmp.write('{"ts":"2026-11-13T10:00:00+08:00","level":"high","rule":"R2","image":"C:\\\\b.exe"}\n')
            tmp.close()
            old = dr.ALERTS
            dr.ALERTS = tmp.name
            try:
                start = datetime(2026, 11, 14).astimezone()
                end = datetime(2026, 11, 15).astimezone()
                data = dr.collect_alerts(start, end)
                self.assertEqual(data["total"], 1)
                self.assertEqual(data["high"], 1)
                self.assertIn("R3", data["by_rule"])
            finally:
                dr.ALERTS = old
        finally:
            os.unlink(tmp.name)


class RenderTests(unittest.TestCase):
    def test_render_markdown_contains_sections(self):
        report = {
            "generated_at": "2026-11-14T14:00:00+08:00",
            "date": "2026-11-14",
            "window": {"start": "2026-11-14T00:00:00+08:00", "end": "2026-11-15T00:00:00+08:00"},
            "alerts": {"total": 3, "high": 1, "by_level": {"high": 1}, "by_rule": {"R3": 2}, "by_image": {"a.exe": 1}, "by_hour": {}},
            "respond": {"total": 1, "by_result": {"terminated": 1}, "by_rule": {"R19": 1}, "pending": 0, "recent": []},
            "hardening": {"available": True, "time": "2026-11-14", "verdict": "FAIL", "pass": 9, "fail": 1, "fail_items": ["BITLOCKER"]},
            "tolerance": {"available": True, "process_count": 47},
            "git_tolerance_changes": [],
            "server_honeypot": {"available": False},
        }
        md = dr.render_markdown(report)
        self.assertIn("电脑攻击日报", md)
        self.assertIn("本机检测", md)
        self.assertIn("自动查杀", md)
        self.assertIn("服务器蜜罐日报", md)
        self.assertIn("未获取", md)


if __name__ == "__main__":
    unittest.main()
