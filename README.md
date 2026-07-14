# Security Incident Detection and Response

A hands-on SOC/blue-team project demonstrating end-to-end detection and response
against phishing, malware, and unauthorized access attempts using **Splunk**,
**Sysmon**, **Windows Event Logs**, and **Linux Syslog**.

## Overview

This repository packages the detection content, log-parsing tooling, and incident
response process built while investigating and remediating simulated security
incidents in a lab SIEM environment (Jan 2021).

Scope of work:

- Investigated phishing attempts, malware execution, and unauthorized access
  requests using Splunk as the primary SIEM.
- Performed root-cause analysis for each incident class and documented
  repeatable incident response procedures.
- Analyzed packet captures in Wireshark to identify suspicious network
  behavior (C2 beaconing, unusual ports/protocols, DNS tunneling indicators).
- Produced post-incident documentation and remediation playbooks for future
  responders.

## Repository Structure

```
security-incident-detection-response/
├── README.md
├── sysmon/
│   └── sysmon-config.xml            # Event collection config for endpoint telemetry
├── splunk_detections/
│   ├── phishing_detection.spl
│   ├── malware_detection.spl
│   ├── unauthorized_access_detection.spl
│   └── detections_index.md          # Notes on each detection: logic, data source, tuning
├── scripts/
│   ├── parse_windows_event_logs.py  # Parses Security/Sysmon .evtx or exported CSV
│   ├── parse_linux_syslog.py        # Parses /var/log/auth.log and syslog for anomalies
│   └── pcap_analyzer.py             # Summarizes suspicious traffic from .pcap files
├── playbooks/
│   ├── phishing_ir_playbook.md
│   ├── malware_ir_playbook.md
│   └── unauthorized_access_ir_playbook.md
├── reports/
│   └── post_incident_report_template.md
└── sample_data/
    ├── windows_events_sample.csv
    └── linux_auth_sample.log
```

## Tooling

| Tool | Purpose |
|---|---|
| Splunk | Log aggregation, correlation searches, alerting |
| Sysmon | High-fidelity endpoint telemetry (process, network, registry, file events) |
| Windows Event Logs | Native auth, logon, and account management events |
| Linux Syslog / auth.log | SSH, sudo, and cron auth activity on Linux hosts |
| Wireshark | Packet-level analysis of suspicious network flows |
| Python | Log parsing / triage automation (works without a live Splunk instance) |

## Detection Coverage

- **Phishing**: Office apps spawning `cmd.exe`/`powershell.exe`/`mshta.exe`,
  suspicious attachment execution from mail-client temp directories, macro
  execution followed by outbound network connections.
- **Malware**: Living-off-the-land binaries (LOLBins), unusual parent-child
  process chains, unsigned binaries executing from user-writable paths,
  beaconing-pattern DNS/network activity.
- **Unauthorized Access**: Repeated failed logons followed by a success
  (brute force), impossible-travel logons, off-hours privileged account use,
  new local admin account creation.

## Incident Response Process

Each playbook in `playbooks/` follows the standard IR lifecycle:
**Preparation → Identification → Containment → Eradication → Recovery →
Lessons Learned**, with Splunk queries and log sources mapped to each phase.

## Running the Scripts

```bash
pip install pandas python-evtx pyshark

python scripts/parse_windows_event_logs.py sample_data/windows_events_sample.csv
python scripts/parse_linux_syslog.py sample_data/linux_auth_sample.log
python scripts/pcap_analyzer.py capture.pcap
```

## Disclaimer

All sample data in `sample_data/` is synthetic and generated for
demonstration purposes only. No real user data, credentials, or production
logs are included in this repository.
