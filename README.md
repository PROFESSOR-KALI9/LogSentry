# LogSentry

A beginner Python project that reads and parses an authentication log file.

## Project Description

LogSentry is my Week 1 cybersecurity internship project for SkillMe on the topic **"Reading and Parsing Log Files"**. It reads a sample authentication log line by line and pulls out the important details from each login attempt.

## What the Project Does

- Takes the log file path from the command line
- Opens the log file safely and reads it line by line
- Prints each line
- Uses a regular expression with named groups to extract:
  - timestamp
  - username
  - IP address
  - login status (`SUCCESS` or `FAILED`)
- Stores each successfully parsed line as a dictionary in a list
- Skips malformed lines instead of crashing
- Prints a summary with the total lines, successful logins, failed logins and malformed lines

This project only parses logs and counts successful and failed authentication attempts. It does not detect attacks.

## Technologies Used

- Python 3
- `re` module (regular expressions)
- `argparse` module (command-line arguments)

Only the Python standard library is used. There are no external dependencies.

## Log Format

Each valid line in `sample_auth.log` follows this format:

```
2026-12-01 09:15:22 username=sadiq ip=192.168.1.10 status=SUCCESS
```

The sample file has 55 lines: 50 valid entries and 5 deliberately malformed lines that show how the script skips invalid entries.

## How to Run

1. Make sure Python 3 is installed.
2. Open a terminal in the `LogSentry` folder.
3. Run the script and pass the log file path.

### Example Command

```
python logsentry.py sample_auth.log
```

(On some systems, use `python3` instead of `python`.)

To see help:

```
python logsentry.py -h
```

## Example Output

```
2026-12-01 08:00:32 username=bob ip=192.168.1.34 status=FAILED
2026-12-01 08:00:42 username=alice ip=192.168.1.50 status=SUCCESS
...
2026-12-01 08:02:51 username=alice status=SUCCESS
  -> Skipped: malformed line
...
2026-12-01 08:24:42 username=edward ip=192.168.1.101 status=SUCCESS

========== LogSentry Summary ==========
Log file:            sample_auth.log
Total lines:         55
Parsed entries:      50
Successful logins:   32
Failed logins:       18
Malformed lines:     5
=======================================
```

## What I Learned

- How to open and read a file safely line by line using `with open(...)`
- How to write a regular expression with named groups to extract fields from text
- How to store structured data as dictionaries in a list
- How to handle malformed input without the program crashing
- How to use `argparse` to accept a file path from the command line
- Why authentication logs matter in cybersecurity for reviewing login activity

## Legal and Ethical Note

All logs in `sample_auth.log` are fictional. They were generated only for learning. The usernames are made up, the IP addresses are private addresses (`192.168.1.x`), and no real credentials, real public IP addresses or real system logs are used.

Scanning or attacking systems you do not own or have written permission to test is illegal, and this project uses only generated sample logs.
