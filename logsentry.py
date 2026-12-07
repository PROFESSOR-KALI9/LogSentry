"""
LogSentry - a simple authentication log parser.

Reads an authentication log file line by line, extracts the timestamp,
username, IP address and login status from each line, and prints a summary
of successful, failed and malformed entries.

Usage:
    python logsentry.py sample_auth.log
"""

import argparse
import re

# Expected log format:
# 2026-12-01 09:15:22 username=sadiq ip=192.168.1.10 status=SUCCESS
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>\w+) "
    r"ip=(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def main():
    # Read the log file path from the command line
    parser = argparse.ArgumentParser(description="Parse an authentication log file.")
    parser.add_argument("logfile", help="path to the log file, e.g. sample_auth.log")
    args = parser.parse_args()

    parsed_entries = []   # every successfully parsed line, stored as a dictionary
    total_lines = 0
    success_count = 0
    failed_count = 0
    malformed_count = 0

    with open(args.logfile, "r") as f:
        for line in f:
            line = line.strip()
            total_lines += 1
            print(line)

            match = LOG_PATTERN.match(line)

            # Skip lines that do not match the expected format
            if match is None:
                malformed_count += 1
                print("  -> Skipped: malformed line")
                continue

            entry = match.groupdict()
            parsed_entries.append(entry)

            if entry["status"] == "SUCCESS":
                success_count += 1
            else:
                failed_count += 1

    # Print the summary
    print()
    print("========== LogSentry Summary ==========")
    print(f"Log file:            {args.logfile}")
    print(f"Total lines:         {total_lines}")
    print(f"Parsed entries:      {len(parsed_entries)}")
    print(f"Successful logins:   {success_count}")
    print(f"Failed logins:       {failed_count}")
    print(f"Malformed lines:     {malformed_count}")
    print("=======================================")


if __name__ == "__main__":
    main()
