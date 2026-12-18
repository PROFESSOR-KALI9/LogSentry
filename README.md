# LogSentry

A Python tool that parses authentication logs and detects suspicious login
activity — repeated failed logins that can indicate a brute-force attack.

Built week by week during my remote cybersecurity internship at SkillMe
(the "LogSentinel" project):

- **Week 1 — Log Parsing Basics** ✅ approved
- **Week 2 — Detecting Repeated Failed Logins** ✅
- **Week 3 — Real Log Formats and Alert Reports** ✅
- **Week 4 — Dashboard and Incident Summary** ✅

## Run the whole tool

```bash
# 1. Analyse the sample logs and write report.json + report.html
python logsentry.py sample_auth.log sample_web.log --report-dir .

# 2. Serve the folder and open the dashboard
python -m http.server 8000
# then visit http://localhost:8000/dashboard.html

# 3. Run all 25 unit tests
python -m unittest discover -s tests -v
```

(On some systems, use `python3` instead of `python`. Only the Python 3
standard library is used — no installs needed. The dashboard must be
served over HTTP because browsers block `fetch()` on `file://` pages;
opening `dashboard.html` directly shows instructions instead of data.)

Useful options: `--threshold 5` (failures needed to alert),
`--window 10` (sliding window in minutes), `--year 2026` (auth.log lines
omit the year), `--report-dir .` (where to write the reports).

## Screenshots

**Week 4 — Dashboard** (`dashboard.html` reading `report.json`):

![Week 4 dashboard demo](week4-demo.png)

**Week 3 — Real log formats + alert reports:**

![Week 3 demo](week3-demo.png)

**Week 2 — Sliding-window brute-force detector:**

![Week 2 demo](week2-demo.png)

## Week 4: Dashboard and Incident Summary

The final week turns the reports into something a human can read at a
glance:

- **`dashboard.html`** — a single-page dashboard (plain HTML/CSS/JS, no
  libraries) that loads `report.json` and shows total events,
  successful vs failed/refused logins, alerts raised, unique IPs, a
  stacked bar chart of login activity by hour, top offending IPs, and
  every alert with its severity, time window and evidence.
- **Severity ratings** — each alert in `report.json`/`report.html` now
  carries a severity from its burst size (≥15 critical, ≥8 high,
  ≥5 medium) and a one-line evidence summary. The hourly timeline also
  includes successful logins so the chart shows both sides.
- **[`INCIDENT.md`](INCIDENT.md)** — an incident summary of what happened
  in the sample logs on 14 Dec 2026 (three attacks in 25 minutes, none
  successful), the impact, and the defences that would stop them:
  account lockout, MFA, rate limiting, SSH hardening and monitoring.
- 6 new unit tests for severity, evidence and the dashboard timeline —
  **25 tests total, all passing**.

## Week 3: Real Log Formats and Alert Reports

LogSentry now reads the log formats real servers actually produce, not just
the Week 1 sample format:

- **Linux `auth.log` (sshd)** — `Failed password for invalid user admin from
  203.0.113.77 ...` and `Accepted password for sadiq from ...` lines.
  auth.log timestamps have no year, so `--year` supplies it (default 2026).
- **Apache/Nginx access log** — `203.0.113.99 - - [14/Dec/2026:09:30:00
  +0530] "POST /login HTTP/1.1" 401 ...` lines. Repeated **401/403**
  responses from one IP are flagged with the same sliding-window rule as
  failed SSH logins; normal 200/404 traffic does not alert.
- **Malformed lines are skipped and counted**, never crash the tool —
  real logs are messy.
- **`report.json` and `report.html`** summarise the run: totals, every
  alert, top offending IPs and an hourly timeline of failures.

### How to run

```bash
python logsentry.py sample_auth.log sample_web.log --report-dir .
```

Example output:

```
========== LogSentry Summary ==========
Log file(s):         sample_auth.log, sample_web.log
Total lines:         45
Parsed entries:      42
Successful logins:   14
Failed/refused:      28
Unique IP addresses: 10
Malformed lines:     3
=======================================

Detection rule: >= 5 failures within 10 minutes
3 alert(s) raised:
  ALERT: 8 failed logins for user=admin from 203.0.113.77 within 10 minutes (starting 2026-12-14 09:10:00)
  ALERT: 6 failed logins for multiple users from 198.51.100.23 within 10 minutes (starting 2026-12-14 09:20:00)
  ALERT: 7 refused (401/403) web requests from 203.0.113.99 within 10 minutes (starting 2026-12-14 09:30:00)

Reports written: ./report.json, ./report.html
```

`sample_auth.log` and `sample_web.log` contain an SSH brute-force burst, a
username-spraying attack, a web 401/403 burst, normal traffic, spread-out
failures that should *not* alert, and malformed lines. 19 unit tests cover
both parsers, the web detector and report generation:

```bash
python -m unittest discover -s tests -v
```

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
  `datetime`, `json`, `html`, `unittest`)
- No external dependencies

## What I learned

- Why a sliding time window matters: counting failures over a whole file
  flags normal users who mistype a password a few times a day, while a
  window catches bursts that look like brute force
- Grouping by IP alone catches username-spraying, not just attacks on one
  account
- Writing unit tests for detection logic, including boundary cases
  (exactly at the threshold, exactly at the window edge)
- Real log formats are messy: auth.log omits the year, web logs bury the
  status code mid-line, and malformed lines must be counted, not fatal
- One detection rule can cover SSH failures and web 401/403 bursts if both
  are normalised into the same event shape first
- A report nobody can read helps nobody: severity, evidence and a simple
  dashboard turn raw alerts into a decision, and writing the incident
  summary forces you to separate "attack happened" from "attack worked"

## Legal and ethical note

All logs in this repository are fictional and generated only for learning.
Usernames are made up and IP addresses are private (`192.168.1.x`) or from
the documentation ranges reserved for examples (`198.51.100.x`,
`203.0.113.x`). No real credentials or real system logs are used.

Scanning or attacking systems you do not own or have written permission to
test is illegal. This project only analyses generated sample logs.
