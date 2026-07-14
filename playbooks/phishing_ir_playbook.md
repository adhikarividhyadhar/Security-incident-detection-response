# Incident Response Playbook: Phishing

## Preparation
- Mail gateway logging enabled and forwarded to Splunk (index=email).
- Sysmon deployed on all endpoints with process creation, file creation, and
  network connection logging enabled (see `sysmon/sysmon-config.xml`).
- User awareness: report-phishing button configured in mail client.

## Identification
1. Triage the reported email / alert from `splunk_detections/phishing_detection.spl`.
2. Confirm indicators: sender domain, attachment hash, embedded URL, macro
   presence.
3. Search Splunk for the same sender/URL/attachment hash across all mailboxes
   to scope the blast radius:
   `index=email (sender=<addr> OR url=<url> OR attachment_hash=<hash>)`
4. Check Sysmon for any host where the attachment/link was opened
   (`index=sysmon ParentImage=*winword.exe OR ParentImage=*outlook.exe`).

## Containment
1. Block sender domain/IP and malicious URL at the mail gateway / proxy.
2. Isolate any endpoint where macro execution or a suspicious child process
   was confirmed (EDR network isolation or VLAN quarantine).
3. Force password reset for any user who entered credentials on a phishing
   page.
4. Purge the message from all mailboxes (mail admin console).

## Eradication
1. Remove any dropped payloads, scheduled tasks, or registry Run keys created
   by the malicious document (cross-reference `splunk_detections/malware_detection.spl`).
2. Revoke and reissue any credentials or session tokens exposed.
3. Patch/update the exploited application if the phishing vector relied on a
   software vulnerability (e.g., outdated Office macro handling).

## Recovery
1. Re-enable network access for isolated hosts after confirming clean scans.
2. Monitor affected accounts and hosts for 14 days for recurrence
   (elevated logging / watchlist in Splunk).

## Lessons Learned
1. Document the initial delivery vector and why it bypassed existing
   controls.
2. Update mail filtering rules / attachment sandboxing based on findings.
3. File a post-incident report using `reports/post_incident_report_template.md`.
4. Feed new IOCs into detection content and threat intel feeds.
