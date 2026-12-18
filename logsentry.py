"""
LogSentry - authentication log parser and brute-force detector.

Week 1: reads an authentication log, extracts timestamp, username, IP
address and login status from each line, and prints a summary.

Week 2: detects repeated failed logins. FAILED events are grouped by IP
address and by username, and a sliding time window flags any group with
at least `--threshold` failures inside `--window` minutes.

Usage:
    python logsentry.py sample_auth.log
    python logsentry.py test_bruteforce.log --threshold 5 --window 10
"""

import argparse
import re
from collections import defaultdict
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


def main():
    parser = argparse.ArgumentParser(
        description="Parse an authentication log and detect repeated failed logins."
    )
    parser.add_argument("logfile", help="path to the log file, e.g. sample_auth.log")
    parser.add_argument(
        "--threshold", type=int, default=5,
        help="failed logins needed to raise an alert (default: 5)",
    )
    parser.add_argument(
        "--window", type=int, default=10,
        help="sliding time window in minutes (default: 10)",
    )
    args = parser.parse_args()

    with open(args.logfile, "r") as f:
        lines = f.readlines()

    entries, malformed_count = parse_log(lines)
    success_count = sum(1 for e in entries if e["status"] == "SUCCESS")
    failed_count = sum(1 for e in entries if e["status"] == "FAILED")
    unique_ips = {e["ip"] for e in entries}

    print("========== LogSentry Summary ==========")
    print(f"Log file:            {args.logfile}")
    print(f"Total lines:         {len([l for l in lines if l.strip()])}")
    print(f"Parsed entries:      {len(entries)}")
    print(f"Successful logins:   {success_count}")
    print(f"Failed logins:       {failed_count}")
    print(f"Unique IP addresses: {len(unique_ips)}")
    print(f"Malformed lines:     {malformed_count}")
    print("=======================================")
    print()

    alerts = find_alerts(entries, threshold=args.threshold, window_minutes=args.window)
    print(
        f"Detection rule: >= {args.threshold} failed logins "
        f"within {args.window} minutes"
    )
    if alerts:
        print(f"{len(alerts)} alert(s) raised:")
        for alert in alerts:
            print("  " + format_alert(alert))
    else:
        print("No alerts. No brute-force pattern detected.")


if __name__ == "__main__":
    main()
