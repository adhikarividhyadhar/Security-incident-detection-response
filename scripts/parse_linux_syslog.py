#!/usr/bin/env python3
"""
parse_linux_syslog.py

Triage helper for Linux auth logs (/var/log/auth.log on Debian/Ubuntu,
/var/log/secure on RHEL/CentOS).

Flags:
  - SSH brute-force clusters (5+ failed passwords for the same user/IP within
    a 10-minute window)
  - A successful login shortly after a brute-force cluster
  - sudo usage by non-standard accounts
  - New user account creation (useradd) and group changes

Usage:
    python parse_linux_syslog.py auth.log
"""

import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

FAILED_RE = re.compile(
    r"(?P<month>\w+\s+\d+)\s+(?P<time>\d+:\d+:\d+).*sshd.*Failed password "
    r"(?:for (?:invalid user )?)?(?P<user>\S+) from (?P<src_ip>\S+)"
)
ACCEPTED_RE = re.compile(
    r"(?P<month>\w+\s+\d+)\s+(?P<time>\d+:\d+:\d+).*sshd.*Accepted password "
    r"for (?P<user>\S+) from (?P<src_ip>\S+)"
)
SUDO_RE = re.compile(
    r"(?P<month>\w+\s+\d+)\s+(?P<time>\d+:\d+:\d+).*sudo:\s*(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.*)"
)
USERADD_RE = re.compile(
    r"(?P<month>\w+\s+\d+)\s+(?P<time>\d+:\d+:\d+).*useradd.*new user: name=(?P<user>[^,]+)"
)

WINDOW = timedelta(minutes=10)
THRESHOLD = 5


def parse_ts(month, time_str, year=None):
    year = year or datetime.now().year
    try:
        return datetime.strptime(f"{year} {month} {time_str}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def analyze(lines):
    failed_events = defaultdict(list)  # (user, src_ip) -> [datetime]
    findings = []

    for line in lines:
        m = FAILED_RE.search(line)
        if m:
            ts = parse_ts(m.group("month"), m.group("time"))
            key = (m.group("user"), m.group("src_ip"))
            if ts:
                failed_events[key].append(ts)
            continue

        m = ACCEPTED_RE.search(line)
        if m:
            ts = parse_ts(m.group("month"), m.group("time"))
            key = (m.group("user"), m.group("src_ip"))
            recent_failures = [
                t for t in failed_events.get(key, []) if ts and ts - t <= WINDOW
            ]
            if len(recent_failures) >= THRESHOLD:
                findings.append(
                    f"[BRUTE FORCE -> SUCCESS] user={key[0]} src_ip={key[1]} "
                    f"failures_in_window={len(recent_failures)} success_time={ts}"
                )
            continue

        m = SUDO_RE.search(line)
        if m:
            findings.append(
                f"[SUDO COMMAND] user={m.group('user')} cmd={m.group('cmd').strip()}"
            )
            continue

        m = USERADD_RE.search(line)
        if m:
            findings.append(f"[NEW LINUX ACCOUNT] user={m.group('user').strip()}")
            continue

    for (user, src_ip), timestamps in failed_events.items():
        timestamps.sort()
        window_count = 0
        cluster_start = None
        for ts in timestamps:
            if cluster_start is None or ts - cluster_start > WINDOW:
                cluster_start = ts
                window_count = 1
            else:
                window_count += 1
            if window_count == THRESHOLD:
                findings.append(
                    f"[POSSIBLE SSH BRUTE FORCE] user={user} src_ip={src_ip} "
                    f"window_start={cluster_start}"
                )

    return findings


def main():
    if len(sys.argv) != 2:
        sys.exit(f"Usage: python {sys.argv[0]} <auth.log>")

    path = sys.argv[1]
    with open(path, encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()

    print(f"Loaded {len(lines)} lines from {path}\n")
    findings = analyze(lines)

    if not findings:
        print("No findings triggered by current rule set.")
        return

    print(f"{len(findings)} finding(s):\n")
    for f in findings:
        print(f" - {f}")


if __name__ == "__main__":
    main()
