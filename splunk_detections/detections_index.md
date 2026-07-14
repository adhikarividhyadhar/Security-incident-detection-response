# Detection Index

Quick reference for every SPL detection in this folder: what it catches, the
data it needs, and tuning notes.

## phishing_detection.spl

| Detection | Data Source | Notes |
|---|---|---|
| Office app spawns shell/script engine | Sysmon EventCode=1 | Baseline exclusions needed for legit macros (e.g., mail-merge tools) |
| Attachment executed from temp dir | Sysmon EventCode=1 + 11 | Tune `TargetFilename` paths to match browser/mail client temp locations in your environment |
| Outbound connection after macro exec | Sysmon EventCode=1 + 3 | 60s window is a starting point; widen if payloads sleep before beaconing |
| Mass-click campaign | Proxy/email gateway | Threshold of 5 distinct users is tunable to org size |

## malware_detection.spl

| Detection | Data Source | Notes |
|---|---|---|
| LOLBin abuse | Sysmon EventCode=1 | Extend the binary/argument list as new LOLBins are published (see LOLBAS project) |
| Unsigned binary in user-writable path | Sysmon EventCode=1/7 | Requires signature enrichment; pair with hash reputation lookup |
| Unusual parent-child chain | Sysmon EventCode=1 | High-fidelity signal for injection/credential access precursors |
| Beaconing pattern | Sysmon EventCode=3 / netflow | Jitter threshold of 5s is conservative; adjust per observed C2 frameworks |
| AV alert correlation | AV product index + Sysmon | Use to auto-scope an AV hit into a full process tree |

## unauthorized_access_detection.spl

| Detection | Data Source | Notes |
|---|---|---|
| Brute force → success (Windows) | EventCode 4625/4624 | 10-minute bucket, 5-failure threshold; tune per account lockout policy |
| Brute force → success (Linux) | auth.log / linux_secure | Regex assumes standard OpenSSH log format |
| Impossible travel | EventCode 4624 + GeoIP | Requires `iplocation` app; false positives common with VPN egress |
| Off-hours privileged logon | EventCode 4624 + admin lookup | Maintain `admin_accounts.csv` lookup table |
| New admin account created | EventCode 4720/4732 | High-signal, low-volume; suitable for real-time alerting |

## General Tuning Guidance

1. Start every new detection in "notable event" (log-only) mode for 1-2 weeks
   to baseline normal activity before enabling active alerting.
2. Maintain an allowlist lookup for known-good automation accounts and
   scheduled tasks to reduce false positives on the unauthorized-access rules.
3. Review and update LOLBin and beaconing signatures quarterly as adversary
   tradecraft evolves.
