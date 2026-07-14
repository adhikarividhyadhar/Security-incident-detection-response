#!/usr/bin/env python3
"""
parse_windows_event_logs.py

Triage helper for Windows Security / Sysmon event exports.

Accepts either:
  - A CSV export (e.g., from Event Viewer "Save all events as... CSV")
  - A raw .evtx file (requires `pip install python-evtx`)

Flags:
  - EventID 4625 clusters: possible brute-force activity
  - EventID 4624 immediately following a 4625 cluster: possible successful
    brute force
  - EventID 4688/1 (process creation) with suspicious parent/child pairs
  - EventID 4720/4732: new account / admin group changes

Usage:
    python parse_windows_event_logs.py events.csv
    python parse_windows_event_logs.py events.evtx
"""

import csv
import sys
from collections import defaultdict
from datetime import datetime

SUSPICIOUS_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SUSPICIOUS_CHILDREN = {
    "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe",
}

FAILED_LOGON = "4625"
SUCCESS_LOGON = "4624"
PROCESS_CREATE = {"4688", "1"}  # 4688 = Windows native, 1 = Sysmon
NEW_ACCOUNT = "4720"
ADMIN_GROUP_CHANGE = "4732"


def load_csv(path):
    rows = []
    with open(path, newline="", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(row)
    return rows


def load_evtx(path):
    try:
        from Evtx.Evtx import Evtx
        import xml.etree.ElementTree as ET
    except ImportError:
        sys.exit("Reading .evtx requires: pip install python-evtx")

    rows = []
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    with Evtx(path) as log:
        for record in log.records():
            root = ET.fromstring(record.xml())
            system = root.find("e:System", ns)
            event_id_el = system.find("e:EventID", ns)
            time_el = system.find("e:TimeCreated", ns)
            row = {
                "EventID": event_id_el.text if event_id_el is not None else "",
                "TimeCreated": time_el.get("SystemTime") if time_el is not None else "",
            }
            for data in root.findall(".//e:Data", ns):
                name = data.get("Name")
                if name:
                    row[name] = data.text or ""
            rows.append(row)
    return rows


def get(row, *keys, default=""):
    for k in keys:
        if k in row and row[k]:
            return row[k]
    return default


def analyze(rows):
    failed_logons = defaultdict(list)  # (user, src_ip) -> [timestamps]
    findings = []

    for row in rows:
        event_id = get(row, "EventID", "Event ID", "Id")

        if event_id == FAILED_LOGON:
            user = get(row, "TargetUserName", "Account Name", "user")
            src_ip = get(row, "IpAddress", "Source Network Address", "src_ip")
            ts = get(row, "TimeCreated", "Date and Time", "TimeGenerated")
            failed_logons[(user, src_ip)].append(ts)

        elif event_id == SUCCESS_LOGON:
            user = get(row, "TargetUserName", "Account Name", "user")
            src_ip = get(row, "IpAddress", "Source Network Address", "src_ip")
            if (user, src_ip) in failed_logons and len(failed_logons[(user, src_ip)]) >= 5:
                findings.append(
                    f"[BRUTE FORCE -> SUCCESS] user={user} src_ip={src_ip} "
                    f"failures={len(failed_logons[(user, src_ip)])}"
                )

        elif event_id in PROCESS_CREATE:
            parent = get(row, "ParentImage", "Parent Process Name").lower()
            child = get(row, "Image", "New Process Name").lower()
            if any(parent.endswith(p) for p in SUSPICIOUS_PARENTS) and any(
                child.endswith(c) for c in SUSPICIOUS_CHILDREN
            ):
                cmdline = get(row, "CommandLine", "Process Command Line")
                findings.append(
                    f"[SUSPICIOUS PROCESS CHAIN] parent={parent} child={child} "
                    f"cmdline={cmdline}"
                )

        elif event_id == NEW_ACCOUNT:
            account = get(row, "TargetUserName", "New Account Name")
            findings.append(f"[NEW ACCOUNT CREATED] account={account}")

        elif event_id == ADMIN_GROUP_CHANGE:
            group = get(row, "GroupName", "Group Name")
            member = get(row, "MemberName", "Member Name")
            findings.append(f"[ADMIN GROUP CHANGE] group={group} member={member}")

    # Flag any account/src_ip pair with 5+ failures even without an observed success
    for (user, src_ip), timestamps in failed_logons.items():
        if len(timestamps) >= 5:
            findings.append(
                f"[POSSIBLE BRUTE FORCE] user={user} src_ip={src_ip} "
                f"failures={len(timestamps)}"
            )

    return findings


def main():
    if len(sys.argv) != 2:
        sys.exit(f"Usage: python {sys.argv[0]} <events.csv|events.evtx>")

    path = sys.argv[1]
    rows = load_evtx(path) if path.lower().endswith(".evtx") else load_csv(path)

    print(f"Loaded {len(rows)} events from {path}\n")
    findings = analyze(rows)

    if not findings:
        print("No findings triggered by current rule set.")
        return

    print(f"{len(findings)} finding(s):\n")
    for f in findings:
        print(f" - {f}")


if __name__ == "__main__":
    main()
