"""Unit tests for the LogSentry Week 2 detector.

Run from the project folder:
    python -m unittest discover -s tests -v
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from logsentry import find_alerts, format_alert, parse_line, parse_log


def make_entries(specs):
    """Build entries from (time, username, ip, status) tuples."""
    lines = [
        f"2026-12-14 {time} username={user} ip={ip} status={status}"
        for time, user, ip, status in specs
    ]
    entries, malformed = parse_log(lines)
    assert malformed == 0
    return entries


class TestParsing(unittest.TestCase):
    def test_parse_valid_line(self):
        entry = parse_line(
            "2026-12-14 09:15:22 username=sadiq ip=192.168.1.10 status=SUCCESS"
        )
        self.assertEqual(entry["username"], "sadiq")
        self.assertEqual(entry["ip"], "192.168.1.10")
        self.assertEqual(entry["status"], "SUCCESS")

    def test_malformed_line_returns_none(self):
        self.assertIsNone(parse_line("this is not a log line"))


class TestDetector(unittest.TestCase):
    def test_burst_triggers_alert(self):
        entries = make_entries([
            (f"09:1{i}:00", "admin", "203.0.113.77", "FAILED") for i in range(6)
        ])
        alerts = find_alerts(entries, threshold=5, window_minutes=10)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["username"], "admin")
        self.assertEqual(alerts[0]["count"], 6)

    def test_below_threshold_no_alert(self):
        entries = make_entries([
            (f"09:1{i}:00", "admin", "203.0.113.77", "FAILED") for i in range(4)
        ])
        self.assertEqual(find_alerts(entries, threshold=5, window_minutes=10), [])

    def test_spread_out_failures_no_alert(self):
        # 5 failures, but each 30 minutes apart: outside a 10-minute window.
        entries = make_entries([
            ("09:00:00", "dave", "192.168.1.70", "FAILED"),
            ("09:30:00", "dave", "192.168.1.70", "FAILED"),
            ("10:00:00", "dave", "192.168.1.70", "FAILED"),
            ("10:30:00", "dave", "192.168.1.70", "FAILED"),
            ("11:00:00", "dave", "192.168.1.70", "FAILED"),
        ])
        self.assertEqual(find_alerts(entries, threshold=5, window_minutes=10), [])

    def test_window_boundary_counts(self):
        # First and last failure exactly 10 minutes apart still count.
        entries = make_entries([
            ("09:00:00", "admin", "203.0.113.77", "FAILED"),
            ("09:02:00", "admin", "203.0.113.77", "FAILED"),
            ("09:04:00", "admin", "203.0.113.77", "FAILED"),
            ("09:06:00", "admin", "203.0.113.77", "FAILED"),
            ("09:10:00", "admin", "203.0.113.77", "FAILED"),
        ])
        alerts = find_alerts(entries, threshold=5, window_minutes=10)
        self.assertEqual(len(alerts), 1)

    def test_one_ip_many_users_alerts(self):
        users = ["root", "ubuntu", "test", "guest", "oracle", "deploy"]
        entries = make_entries([
            (f"09:2{i}:00", user, "198.51.100.23", "FAILED")
            for i, user in enumerate(users)
        ])
        alerts = find_alerts(entries, threshold=5, window_minutes=10)
        self.assertEqual(len(alerts), 1)
        self.assertIsNone(alerts[0]["username"])
        self.assertEqual(alerts[0]["ip"], "198.51.100.23")

    def test_successful_logins_ignored(self):
        entries = make_entries([
            (f"09:1{i}:00", "alice", "192.168.1.50", "SUCCESS") for i in range(8)
        ])
        self.assertEqual(find_alerts(entries, threshold=5, window_minutes=10), [])

    def test_threshold_is_configurable(self):
        entries = make_entries([
            (f"09:1{i}:00", "admin", "203.0.113.77", "FAILED") for i in range(3)
        ])
        self.assertEqual(find_alerts(entries, threshold=5, window_minutes=10), [])
        self.assertEqual(
            len(find_alerts(entries, threshold=3, window_minutes=10)), 1
        )

    def test_alert_format(self):
        entries = make_entries([
            (f"09:1{i}:00", "alice", "192.168.1.10", "FAILED") for i in range(8)
            if i < 8
        ][:8])
        # 8 failures inside 10 minutes: 09:10 to 09:17
        alerts = find_alerts(entries, threshold=5, window_minutes=10)
        text = format_alert(alerts[0])
        self.assertIn("ALERT:", text)
        self.assertIn("user=alice", text)
        self.assertIn("192.168.1.10", text)


if __name__ == "__main__":
    unittest.main()
