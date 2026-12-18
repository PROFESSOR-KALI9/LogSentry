"""
LogSentry - authentication log parser and brute-force detector.

Week 1: reads an authentication log, extracts timestamp, username, IP
address and login status from each line, and prints a summary.

Week 2: detects repeated failed logins. FAILED events are grouped by IP
address and by username, and a sliding time window flags any group with
at least `--threshold` failures inside `--window` minutes.

Week 3: parses real log formats too — Linux `auth.log` (sshd) lines and
Apache/Nginx web access logs — detects repeated SSH failures and repeated
HTTP 401/403 responses from one IP, handles malformed lines gracefully,
and can write `report.json` + `report.html` alert reports.

Week 4: alerts in the report carry a severity rating and an evidence
summary, and the hourly timeline includes successful logins too, so the
single-page `dashboard.html` can visualise the whole run from
`report.json`. See `INCIDENT.md` for the incident write-up.

Usage:
    python logsentry.py test_bruteforce.log --threshold 5 --window 10
    python logsentry.py sample_auth.log sample_web.log --report-dir .
"""

import argparse
import html
import json
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# Expected log format:
# 2026-12-01 09:15:22 username=sadiq ip=192.168.1.10 status=SUCCESS
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>\w+) "
    r"ip=(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def parse_line(line):
    """Parse one log line. Return a dict, or None if it is malformed."""
    match = LOG_PATTERN.match(line.strip())
    if match is None:
        return None
    entry = match.groupdict()
    entry["time"] = datetime.strptime(entry["timestamp"], TIMESTAMP_FORMAT)
    return entry


def parse_log(lines):
    """Parse many lines. Return (entries, malformed_count)."""
    entries = []
    malformed = 0
    for line in lines:
        if not line.strip():
            continue
        entry = parse_line(line)
        if entry is None:
            malformed += 1
        else:
            entries.append(entry)
    return entries, malformed


def find_alerts(entries, threshold=5, window_minutes=10):
    """
    Detect repeated failed logins with a sliding time window.

    FAILED events are grouped two ways: by (username, ip) and by ip alone
    (one IP attacking many usernames). For each group, every event starts a
    window of `window_minutes`; if the window holds at least `threshold`
    failures, one alert is raised for that burst.

    Returns a list of alert dicts with keys:
    username (None for IP-only alerts), ip, count, window_minutes,
    first_time, last_time.
    """
    failures = sorted(
        (e for e in entries if e["status"] == "FAILED"),
        key=lambda e: e["time"],
    )

    by_user_ip = defaultdict(list)
    by_ip = defaultdict(list)
    for event in failures:
        by_user_ip[(event["username"], event["ip"])].append(event)
        by_ip[event["ip"]].append(event)

    alerts = []
    window = timedelta(minutes=window_minutes)

    def scan(group_events, username, ip):
        """Slide a window over one group's events, alert once per burst."""
        i = 0
        while i < len(group_events):
            start = group_events[i]["time"]
            j = i
            while j < len(group_events) and group_events[j]["time"] - start <= window:
                j += 1
            count = j - i
            if count >= threshold:
                alerts.append({
                    "username": username,
                    "ip": ip,
                    "count": count,
                    "window_minutes": window_minutes,
                    "first_time": group_events[i]["time"],
                    "last_time": group_events[j - 1]["time"],
                })
                i = j  # skip past this burst so it alerts only once
            else:
                i += 1

    for (username, ip), events in sorted(by_user_ip.items()):
        scan(events, username, ip)

    # IP-only alerts catch one IP trying many usernames. Skip IPs already
    # covered by a user+IP alert with the same count to avoid duplicates.
    covered = {(a["ip"], a["count"]) for a in alerts}
    for ip, events in sorted(by_ip.items()):
        before = len(alerts)
        scan(events, None, ip)
        alerts[before:] = [
            a for a in alerts[before:] if (a["ip"], a["count"]) not in covered
        ]

    alerts.sort(key=lambda a: (a["first_time"], a["ip"]))
    return alerts


def format_alert(alert):
    """Format one alert as a clear, readable line."""
    when = alert["first_time"].strftime("%Y-%m-%d %H:%M:%S")
    if alert["username"]:
        who = f"user={alert['username']} from {alert['ip']}"
    else:
        who = f"multiple users from {alert['ip']}"
    return (
        f"ALERT: {alert['count']} failed logins for {who} "
        f"within {alert['window_minutes']} minutes (starting {when})"
    )


# ---------------------------------------------------------------------------
# Week 3: real log formats (Linux auth.log / sshd, Apache-Nginx access log)
# ---------------------------------------------------------------------------

# Dec 14 09:10:00 myserver sshd[1234]: Failed password for invalid user admin
#     from 203.0.113.77 port 51234 ssh2
# Dec 14 09:15:22 myserver sshd[1235]: Accepted password for sadiq
#     from 192.168.1.10 port 51240 ssh2
AUTH_LOG_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<clock>\d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<username>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)

# 203.0.113.77 - - [14/Dec/2026:09:20:00 +0530] "POST /login HTTP/1.1" 401 512
WEB_LOG_PATTERN = re.compile(
    r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) \S+ \S+ "
    r"\[(?P<timestamp>\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}) [^\]]+\] "
    r'"(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" (?P<status_code>\d{3})\b'
)


def parse_auth_log_line(line, year=2026):
    """Parse one Linux auth.log sshd line. Return a dict, or None.

    auth.log timestamps have no year, so the caller supplies it.
    """
    match = AUTH_LOG_PATTERN.match(line.strip())
    if match is None:
        return None
    parts = match.groupdict()
    try:
        when = datetime.strptime(
            f"{year} {parts['month']} {parts['day']} {parts['clock']}",
            "%Y %b %d %H:%M:%S",
        )
    except ValueError:
        return None
    return {
        "time": when,
        "timestamp": when.strftime(TIMESTAMP_FORMAT),
        "username": parts["username"],
        "ip": parts["ip"],
        "status": "FAILED" if parts["result"] == "Failed" else "SUCCESS",
        "source": "auth.log",
        "path": None,
        "status_code": None,
    }


def parse_web_log_line(line):
    """Parse one Apache/Nginx combined access-log line, or return None."""
    match = WEB_LOG_PATTERN.match(line.strip())
    if match is None:
        return None
    parts = match.groupdict()
    try:
        when = datetime.strptime(parts["timestamp"], "%d/%b/%Y:%H:%M:%S")
    except ValueError:
        return None
    code = int(parts["status_code"])
    return {
        "time": when,
        "timestamp": when.strftime(TIMESTAMP_FORMAT),
        "username": None,
        "ip": parts["ip"],
        # 401/403 mean the request was refused: the web equivalent of a
        # failed login, so the same detector can flag bursts of them.
        "status": "FAILED" if code in (401, 403) else "SUCCESS",
        "source": "web",
        "path": parts["path"],
        "status_code": code,
    }


def parse_any_line(line, year=2026):
    """Try every supported format. Return an entry dict, or None."""
    entry = parse_line(line)
    if entry is not None:
        entry.update(source="simple", path=None, status_code=None)
        return entry
    return parse_auth_log_line(line, year=year) or parse_web_log_line(line)


def parse_any_log(lines, year=2026):
    """Parse mixed-format lines. Malformed lines are counted, never fatal."""
    entries, malformed = [], 0
    for line in lines:
        if not line.strip():
            continue
        entry = parse_any_line(line, year=year)
        if entry is None:
            malformed += 1
        else:
            entries.append(entry)
    return entries, malformed


def find_web_alerts(entries, threshold=5, window_minutes=10):
    """Flag IPs with repeated HTTP 401/403 responses in a sliding window."""
    refused = [
        e for e in entries
        if e.get("source") == "web" and e.get("status_code") in (401, 403)
    ]
    # Reuse the Week 2 sliding-window detector: one synthetic user per IP
    # makes it alert once per burst, keyed by IP.
    synthetic = [dict(e, username="-") for e in refused]
    alerts = find_alerts(synthetic, threshold=threshold,
                         window_minutes=window_minutes)
    for alert in alerts:
        alert["username"] = None
        alert["kind"] = "web_401_403"
        alert["paths"] = sorted({
            e["path"] for e in refused
            if e["ip"] == alert["ip"]
            and alert["first_time"] <= e["time"] <= alert["last_time"]
        })
    return alerts


def alert_severity(count):
    """Rate an alert by burst size: bigger burst, higher severity."""
    if count >= 15:
        return "critical"
    if count >= 8:
        return "high"
    if count >= 5:
        return "medium"
    return "low"


def alert_evidence(alert):
    """One-line evidence summary behind an alert, for report/dashboard."""
    first = alert["first_time"].strftime(TIMESTAMP_FORMAT)
    last = alert["last_time"].strftime(TIMESTAMP_FORMAT)
    if alert.get("kind") == "web_401_403":
        paths = ", ".join(alert.get("paths", [])) or "unknown paths"
        what = f"{alert['count']} refused (401/403) web requests"
        return (f"{what} from {alert['ip']} to {paths} "
                f"between {first} and {last}")
    if alert["username"]:
        who = f"user={alert['username']} from {alert['ip']}"
    else:
        who = f"multiple usernames from {alert['ip']}"
    return (f"{alert['count']} failed logins for {who} "
            f"between {first} and {last}")


def build_report(entries, malformed, alerts, files):
    """Build the report dict written to report.json / report.html."""
    failures = [e for e in entries if e["status"] == "FAILED"]
    top_ips = Counter(e["ip"] for e in failures).most_common(10)
    failed_by_hour = Counter(
        e["time"].strftime("%Y-%m-%d %H:00") for e in failures
    )
    success_by_hour = Counter(
        e["time"].strftime("%Y-%m-%d %H:00")
        for e in entries if e["status"] == "SUCCESS"
    )
    hours = sorted(set(failed_by_hour) | set(success_by_hour))
    return {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "files": files,
        "totals": {
            "parsed_entries": len(entries),
            "successful": sum(1 for e in entries if e["status"] == "SUCCESS"),
            "failed_or_refused": len(failures),
            "malformed_lines": malformed,
            "unique_ips": len({e["ip"] for e in entries}),
            "alerts": len(alerts),
        },
        "alerts": [
            {
                "kind": a.get("kind", "failed_logins"),
                "severity": alert_severity(a["count"]),
                "username": a["username"],
                "ip": a["ip"],
                "count": a["count"],
                "window_minutes": a["window_minutes"],
                "first_seen": a["first_time"].strftime(TIMESTAMP_FORMAT),
                "last_seen": a["last_time"].strftime(TIMESTAMP_FORMAT),
                "paths": a.get("paths", []),
                "evidence": alert_evidence(a),
            }
            for a in alerts
        ],
        "top_offending_ips": [
            {"ip": ip, "failed_or_refused": count} for ip, count in top_ips
        ],
        "timeline_by_hour": [
            {
                "hour": hour,
                "failed_or_refused": failed_by_hour.get(hour, 0),
                "successful": success_by_hour.get(hour, 0),
                "total": failed_by_hour.get(hour, 0)
                         + success_by_hour.get(hour, 0),
            }
            for hour in hours
        ],
    }


def render_report_html(report):
    """Render the report dict as a small standalone HTML page."""
    esc = html.escape
    totals = report["totals"]
    alert_rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>"
        "<td>{}</td><td>{}</td></tr>".format(
            esc(a["kind"]), esc(a.get("severity", "-")),
            esc(a["username"] or "-"), esc(a["ip"]),
            a["count"], esc(a["first_seen"]), esc(a.get("evidence", "")),
        )
        for a in report["alerts"]
    ) or '<tr><td colspan="7">No alerts</td></tr>'
    ip_rows = "".join(
        f"<tr><td>{esc(r['ip'])}</td><td>{r['failed_or_refused']}</td></tr>"
        for r in report["top_offending_ips"]
    )
    timeline_rows = "".join(
        f"<tr><td>{esc(r['hour'])}</td><td>{r['failed_or_refused']}</td></tr>"
        for r in report["timeline_by_hour"]
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>LogSentry Alert Report</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#111}}
table{{border-collapse:collapse;margin:1rem 0}}td,th{{border:1px solid #ccc;
padding:.4rem .8rem;text-align:left}}h1{{font-size:1.4rem}}</style></head>
<body><h1>LogSentry Alert Report</h1>
<p>Generated {esc(report['generated_at'])} from
{esc(', '.join(report['files']))}</p>
<p>Parsed entries: {totals['parsed_entries']} ·
Failed/refused: {totals['failed_or_refused']} ·
Malformed lines skipped: {totals['malformed_lines']} ·
Alerts: {totals['alerts']}</p>
<h2>Alerts</h2><table><tr><th>Kind</th><th>Severity</th><th>User</th>
<th>IP</th><th>Count</th><th>First seen</th><th>Evidence</th></tr>
{alert_rows}</table>
<h2>Top offending IPs</h2><table><tr><th>IP</th>
<th>Failed/refused</th></tr>{ip_rows}</table>
<h2>Timeline (failed/refused per hour)</h2><table><tr><th>Hour</th>
<th>Count</th></tr>{timeline_rows}</table>
</body></html>
"""


def write_reports(report, directory):
    """Write report.json and report.html into directory; return the paths."""
    os.makedirs(directory, exist_ok=True)
    json_path = os.path.join(directory, "report.json")
    html_path = os.path.join(directory, "report.html")
    with open(json_path, "w") as f:
        json.dump(report, f, indent=2)
    with open(html_path, "w") as f:
        f.write(render_report_html(report))
    return json_path, html_path


def main():
    parser = argparse.ArgumentParser(
        description="Parse logs (simple, auth.log, web) and detect "
                    "repeated failed logins / refused requests."
    )
    parser.add_argument("logfiles", nargs="+",
                        help="log file(s), e.g. sample_auth.log sample_web.log")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failures needed to raise an alert (default: 5)")
    parser.add_argument("--window", type=int, default=10,
                        help="sliding time window in minutes (default: 10)")
    parser.add_argument("--year", type=int, default=2026,
                        help="year for auth.log lines, which omit it "
                             "(default: 2026)")
    parser.add_argument("--report-dir",
                        help="also write report.json and report.html here")
    args = parser.parse_args()

    entries, malformed, total_lines = [], 0, 0
    for path in args.logfiles:
        with open(path, "r", errors="replace") as f:
            lines = f.readlines()
        total_lines += len([l for l in lines if l.strip()])
        parsed, bad = parse_any_log(lines, year=args.year)
        entries.extend(parsed)
        malformed += bad

    success_count = sum(1 for e in entries if e["status"] == "SUCCESS")
    failed_count = sum(1 for e in entries if e["status"] == "FAILED")
    unique_ips = {e["ip"] for e in entries}

    print("========== LogSentry Summary ==========")
    print(f"Log file(s):         {', '.join(args.logfiles)}")
    print(f"Total lines:         {total_lines}")
    print(f"Parsed entries:      {len(entries)}")
    print(f"Successful logins:   {success_count}")
    print(f"Failed/refused:      {failed_count}")
    print(f"Unique IP addresses: {len(unique_ips)}")
    print(f"Malformed lines:     {malformed}")
    print("=======================================")
    print()

    # SSH/simple failed logins use the Week 2 detector; web 401/403 bursts
    # get their own alert kind so the report can tell them apart.
    login_entries = [e for e in entries if e.get("source") != "web"]
    alerts = find_alerts(login_entries, threshold=args.threshold,
                         window_minutes=args.window)
    for alert in alerts:
        alert.setdefault("kind", "failed_logins")
    alerts += find_web_alerts(entries, threshold=args.threshold,
                              window_minutes=args.window)
    alerts.sort(key=lambda a: (a["first_time"], a["ip"]))

    print(f"Detection rule: >= {args.threshold} failures "
          f"within {args.window} minutes")
    if alerts:
        print(f"{len(alerts)} alert(s) raised:")
        for alert in alerts:
            if alert.get("kind") == "web_401_403":
                when = alert["first_time"].strftime(TIMESTAMP_FORMAT)
                print(f"  ALERT: {alert['count']} refused (401/403) web "
                      f"requests from {alert['ip']} within "
                      f"{alert['window_minutes']} minutes (starting {when})")
            else:
                print("  " + format_alert(alert))
    else:
        print("No alerts. No brute-force pattern detected.")

    if args.report_dir:
        report = build_report(entries, malformed, alerts, args.logfiles)
        json_path, html_path = write_reports(report, args.report_dir)
        print(f"\nReports written: {json_path}, {html_path}")


if __name__ == "__main__":
    main()
