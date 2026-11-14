# -*- coding: utf-8 -*-
"""tools/DailyReport.py 的单元测试（不依赖真实日志）。"""
import json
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

class ServerParserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = dr.SERVER_REPORTS
        dr.SERVER_REPORTS = self.tmp

    def tearDown(self):
        dr.SERVER_REPORTS = self._old
        for root, dirs, files in os.walk(self.tmp, topdown=False):
            for f in files:
                os.unlink(os.path.join(root, f))
            for d in dirs:
                os.rmdir(os.path.join(root, d))
        os.rmdir(self.tmp)

    def _write(self, day: str, payload):
        d = os.path.join(self.tmp, day)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, day + ".json"), "w", encoding="utf-8") as fh:
            fh.write(payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False))

    def test_real_server_keys_parse_to_events_and_ports(self):
        self._write("2026-11-13", {
            "date": "2026-11-13", "generated_at_utc": "2026-11-13T17:05:20Z",
            "total_events": 18647, "unique_ips": 185,
            "top_ips": [{"ip": "1.2.3.4", "count": 100}],
            "by_port": {"2222": {"service": "ssh", "count": 18607}},
            "by_logtype": {"4000": {"label": "SSH 新连接", "count": 6455}},
        })
        data = dr.load_server_day(date(2026, 11, 13))
        self.assertTrue(data["available"])
        self.assertEqual(data["events"], 18647)
        self.assertEqual(data["ports"][0]["port"], "2222")
        self.assertEqual(data["ports"][0]["count"], 18607)

    def test_missing_day_is_missing_not_none(self):
        data = dr.load_server_day(date(2026, 11, 1))
        self.assertFalse(data["available"])
        self.assertEqual(data["status"], "missing")

    def test_missing_fields_are_reported(self):
        self._write("2026-11-12", {"date": "2026-11-12", "total_events": 1})
        data = dr.load_server_day(date(2026, 11, 12))
        self.assertEqual(data["status"], "error")
        for key in ("unique_ips", "top_ips", "by_port"):
            self.assertIn(key, data["missing"])

    def test_malformed_json_is_error(self):
        self._write("2026-11-11", "{not json")
        data = dr.load_server_day(date(2026, 11, 11))
        self.assertEqual(data["status"], "error")
        self.assertTrue(data["errors"])


class MonthlyAggregateTests(ServerParserTests):
    def test_monthly_sum_matches_daily(self):
        from tools import AttackMonthlyReport as am
        self._write("2026-11-13", {
            "date": "2026-11-13", "total_events": 100, "unique_ips": 10,
            "top_ips": [{"ip": "1.1.1.1", "count": 60}],
            "by_port": {"2222": {"service": "ssh", "count": 100}},
        })
        self._write("2026-11-14", {
            "date": "2026-11-14", "total_events": 200, "unique_ips": 20,
            "top_ips": [{"ip": "1.1.1.1", "count": 40}],
            "by_port": {"2222": {"service": "ssh", "count": 200}},
        })
        days = [date(2026, 11, 13), date(2026, 11, 14)]
        server = am.build_server_monthly(days)
        self.assertEqual(server["events_total"], 300)
        self.assertEqual(server["top_ips"][0]["ip"], "1.1.1.1")
        self.assertEqual(server["top_ips"][0]["count"], 100)
        self.assertEqual(server["ports"][0]["count"], 300)
        self.assertEqual(server["days_with_data"], 2)
