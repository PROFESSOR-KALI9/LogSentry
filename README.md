# LogSentry

A Python tool that parses authentication logs and detects suspicious login
activity — repeated failed logins that can indicate a brute-force attack.

Built week by week during my remote cybersecurity internship at SkillMe
(the "LogSentinel" project):

- **Week 1 — Log Parsing Basics** ✅ approved
- **Week 2 — Detecting Repeated Failed Logins** ✅
- Week 3 — Real Log Formats and Alert Reports
- Week 4 — Dashboard and Incident Summary

## Week 2: Detecting Repeated Failed Logins

This week LogSentry got its first real detection rule.

### What it does

- Groups `FAILED` login events **by username + IP** and **by IP alone**
  (one IP trying many usernames is also suspicious)
- Uses a **sliding time window** instead of counting the whole file —
  for example, 5 failures within 10 minutes
- **Threshold and window are configurable** from the command line
- Prints clear alerts, one per burst:

```
ALERT: 8 failed logins for user=admin from 203.0.113.77 within 10 minutes (starting 2026-12-14 09:10:00)
ALERT: 6 failed logins for multiple users from 198.51.100.23 within 10 minutes (starting 2026-12-14 09:20:00)
```

- Ships with `test_bruteforce.log`, a test log containing a brute-force
  burst, a username-spraying attack, normal logins, spread-out failures
  that should *not* alert, and malformed lines
- Includes **unit tests** for the counting and window logic

### How to run

```bash
python logsentry.py test_bruteforce.log
python logsentry.py test_bruteforce.log --threshold 3 --window 5
python logsentry.py sample_auth.log
```

(On some systems, use `python3` instead of `python`.)

### Example output

```
========== LogSentry Summary ==========
Log file:            test_bruteforce.log
Total lines:         29
Parsed entries:      27
Successful logins:   6
Failed logins:       21
Unique IP addresses: 8
Malformed lines:     2
=======================================

Detection rule: >= 5 failed logins within 10 minutes
2 alert(s) raised:
  ALERT: 8 failed logins for user=admin from 203.0.113.77 within 10 minutes (starting 2026-12-14 09:10:00)
  ALERT: 6 failed logins for multiple users from 198.51.100.23 within 10 minutes (starting 2026-12-14 09:20:00)
```

### Run the tests

```bash
python -m unittest discover -s tests -v
```

10 tests cover parsing, burst detection, below-threshold and spread-out
failures, the window boundary, one-IP-many-users detection, configurable
thresholds, and alert formatting.

## Week 1: Log Parsing Basics

The foundation: `logsentry.py` reads a sample authentication log line by
line and extracts the timestamp, username, IP address and login status
(`SUCCESS` / `FAILED`) using a regular expression with named groups.
Malformed lines are skipped and counted instead of crashing the program,
and a summary of successful, failed and malformed entries is printed.

Log format:

```
2026-12-01 09:15:22 username=sadiq ip=192.168.1.10 status=SUCCESS
```

`sample_auth.log` has 55 lines: 50 valid entries and 5 deliberately
malformed lines.

## Technologies used

- Python 3 (standard library only — `re`, `argparse`, `collections`,
  `datetime`, `unittest`)
- No external dependencies

## What I learned

- Why a sliding time window matters: counting failures over a whole file
  flags normal users who mistype a password a few times a day, while a
  window catches bursts that look like brute force
- Grouping by IP alone catches username-spraying, not just attacks on one
  account
- Writing unit tests for detection logic, including boundary cases
  (exactly at the threshold, exactly at the window edge)

## Legal and ethical note

All logs in this repository are fictional and generated only for learning.
Usernames are made up and IP addresses are private (`192.168.1.x`) or from
the documentation ranges reserved for examples (`198.51.100.x`,
`203.0.113.x`). No real credentials or real system logs are used.

Scanning or attacking systems you do not own or have written permission to
test is illegal. This project only analyses generated sample logs.
