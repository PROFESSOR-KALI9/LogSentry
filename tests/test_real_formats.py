"""Unit tests for LogSentry Week 3: auth.log + web log parsing, reports.

Run from the project folder:
    python -m unittest discover -s tests -v
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from logsentry import (
    build_report,
    find_alerts,
    find_web_alerts,
    parse_any_log,
    parse_auth_log_line,
    parse_web_log_line,
    render_report_html,
    write_reports,
)

AUTH_FAIL = (
    "Dec 14 09:10:00 myserver sshd[1210]: Failed password for invalid "
    "user admin from 203.0.113.77 port 51234 ssh2"
)
AUTH_OK = (
    "Dec 14 09:15:22 myserver sshd[1235]: Accepted password for sadiq "
    "from 192.168.1.10 port 51240 ssh2"
)
WEB_401 = (
    '203.0.113.99 - - [14/Dec/2026:09:30:00 +0530] '
    '"POST /login HTTP/1.1" 401 128 "-" "curl/8.0"'
)
WEB_200 = (
    '192.168.1.50 - - [14/Dec/2026:08:56:01 +0530] '
    '"GET / HTTP/1.1" 200 2314 "-" "Mozilla/5.0"'
)


class TestAuthLogParsing(unittest.TestCase):
    def test_failed_ssh_login(self):
        entry = parse_auth_log_line(AUTH_FAIL, year=2026)
        self.assertEqual(entry["username"], "admin")
        self.assertEqual(entry["ip"], "203.0.113.77")
        self.assertEqual(entry["status"], "FAILED")
        self.assertEqual(entry["timestamp"], "2026-12-14 09:10:00")

    def test_accepted_ssh_login(self):
        entry = parse_auth_log_line(AUTH_OK, year=2026)
        self.assertEqual(entry["username"], "sadiq")
        self.assertEqual(entry["status"], "SUCCESS")

    def test_non_sshd_line_is_malformed(self):
        self.assertIsNone(parse_auth_log_line(
            "Dec 14 12:40:00 myserver cron[999]: session opened for user root"
        ))


class TestWebLogParsing(unittest.TestCase):
    def test_401_is_refused(self):
        entry = parse_web_log_line(WEB_401)
        self.assertEqual(entry["ip"], "203.0.113.99")
        self.assertEqual(entry["path"], "/login")
        self.assertEqual(entry["status_code"], 401)
        self.assertEqual(entry["status"], "FAILED")

    def test_200_is_success(self):
        entry = parse_web_log_line(WEB_200)
        self.assertEqual(entry["status_code"], 200)
        self.assertEqual(entry["status"], "SUCCESS")


class TestMixedLogsAndReports(unittest.TestCase):
    def test_malformed_lines_counted_not_fatal(self):
        entries, malformed = parse_any_log(
            [AUTH_FAIL, "garbage", WEB_200, "", AUTH_OK]
        )
        self.assertEqual(len(entries), 3)
        self.assertEqual(malformed, 1)

    def test_repeated_ssh_failures_alert(self):
        lines = [
            AUTH_FAIL.replace("09:10:00", f"09:1{i}:00") for i in range(6)
        ]
        entries, _ = parse_any_log(lines)
        alerts = find_alerts(entries, threshold=5, window_minutes=10)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["count"], 6)

    def test_repeated_401_alerts_but_404_does_not(self):
        lines = [
            WEB_401.replace("09:30:00", f"09:3{i}:00") for i in range(6)
        ] + [WEB_401.replace("401", "404").replace("09:30:00", "09:39:00")]
        entries, _ = parse_any_log(lines)
        alerts = find_web_alerts(entries, threshold=5, window_minutes=10)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["kind"], "web_401_403")
        self.assertEqual(alerts[0]["paths"], ["/login"])

    def test_report_json_and_html_written(self):
        entries, malformed = parse_any_log([AUTH_FAIL, WEB_401, "junk"])
        report = build_report(entries, malformed, [], ["sample_auth.log"])
        self.assertEqual(report["totals"]["malformed_lines"], 1)
        self.assertEqual(
            report["top_offending_ips"][0]["failed_or_refused"], 1
        )
        self.assertIn("LogSentry Alert Report", render_report_html(report))
        with tempfile.TemporaryDirectory() as tmp:
            json_path, html_path = write_reports(report, tmp)
            with open(json_path) as f:
                self.assertEqual(json.load(f)["totals"]["parsed_entries"], 2)
            self.assertTrue(os.path.getsize(html_path) > 0)


if __name__ == "__main__":
    unittest.main()
