"""Unit tests for Week 4 report fields: severity, evidence, timeline.

Run from the project folder:
    python -m unittest discover -s tests -v
"""

import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from logsentry import alert_evidence, alert_severity, build_report, parse_any_log


class TestSeverity(unittest.TestCase):
    def test_severity_bands(self):
        self.assertEqual(alert_severity(20), "critical")
        self.assertEqual(alert_severity(15), "critical")
        self.assertEqual(alert_severity(8), "high")
        self.assertEqual(alert_severity(5), "medium")
        self.assertEqual(alert_severity(3), "low")


class TestEvidence(unittest.TestCase):
    def _alert(self, **overrides):
        alert = {
            "kind": "failed_logins",
            "username": "admin",
            "ip": "203.0.113.77",
            "count": 8,
            "window_minutes": 10,
            "first_time": datetime(2026, 12, 14, 9, 10, 0),
            "last_time": datetime(2026, 12, 14, 9, 14, 19),
        }
        alert.update(overrides)
        return alert

    def test_login_evidence(self):
        text = alert_evidence(self._alert())
        self.assertIn("8 failed logins", text)
        self.assertIn("user=admin", text)
        self.assertIn("203.0.113.77", text)
        self.assertIn("2026-12-14 09:10:00", text)

    def test_spray_evidence(self):
        text = alert_evidence(self._alert(username=None, count=6))
        self.assertIn("multiple usernames", text)

    def test_web_evidence(self):
        text = alert_evidence(self._alert(
            kind="web_401_403", username=None, ip="203.0.113.99",
            count=7, paths=["/admin", "/login"],
        ))
        self.assertIn("401/403", text)
        self.assertIn("/admin", text)


class TestReportDashboardFields(unittest.TestCase):
    def test_alerts_have_severity_and_evidence(self):
        entries, malformed = parse_any_log([
            "Dec 14 09:10:00 myserver sshd[1]: Failed password for "
            "invalid user admin from 203.0.113.77 port 51234 ssh2",
            "Dec 14 09:12:00 myserver sshd[2]: Accepted password for "
            "sadiq from 192.168.1.10 port 51240 ssh2",
        ])
        alert = {
            "kind": "failed_logins", "username": "admin",
            "ip": "203.0.113.77", "count": 8, "window_minutes": 10,
            "first_time": datetime(2026, 12, 14, 9, 10, 0),
            "last_time": datetime(2026, 12, 14, 9, 14, 19),
        }
        report = build_report(entries, malformed, [alert], ["sample_auth.log"])
        self.assertEqual(report["alerts"][0]["severity"], "high")
        self.assertIn("evidence", report["alerts"][0])

    def test_timeline_includes_successful(self):
        entries, malformed = parse_any_log([
            "Dec 14 09:10:00 myserver sshd[1]: Failed password for "
            "invalid user admin from 203.0.113.77 port 51234 ssh2",
            "Dec 14 09:12:00 myserver sshd[2]: Accepted password for "
            "sadiq from 192.168.1.10 port 51240 ssh2",
            "Dec 14 10:12:00 myserver sshd[3]: Accepted password for "
            "eve from 192.168.1.80 port 51241 ssh2",
        ])
        report = build_report(entries, malformed, [], ["sample_auth.log"])
        by_hour = {row["hour"]: row for row in report["timeline_by_hour"]}
        self.assertEqual(by_hour["2026-12-14 09:00"]["failed_or_refused"], 1)
        self.assertEqual(by_hour["2026-12-14 09:00"]["successful"], 1)
        self.assertEqual(by_hour["2026-12-14 09:00"]["total"], 2)
        # An hour with only successes still appears on the chart.
        self.assertEqual(by_hour["2026-12-14 10:00"]["successful"], 1)
        self.assertEqual(by_hour["2026-12-14 10:00"]["failed_or_refused"], 0)


if __name__ == "__main__":
    unittest.main()
