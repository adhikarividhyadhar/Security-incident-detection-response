# Incident Response Playbook: Unauthorized Access

## Preparation
- Windows Security log (4624/4625/4720/4732) and Linux auth.log forwarded to
  Splunk.
- GeoIP lookup app installed for impossible-travel detection.
- Admin account lookup table (`admin_accounts.csv`) maintained and current.

## Identification
1. Triage the alert from `unauthorized_access_detection.spl`
   (brute force, impossible travel, off-hours privileged logon, or new admin
   account).
2. Confirm the account owner did not perform the activity (verify with the
   user directly, out-of-band).
3. Determine source IP reputation and geolocation.
4. Check for lateral movement: `index=wineventlog EventCode=4624 user=<user>`
   across all hosts in the suspected window.

## Containment
1. Disable the affected account immediately.
2. Force-terminate any active sessions for the account.
3. Block the source IP at perimeter firewall/VPN if external.
4. If a new unauthorized admin account was created, disable and remove it
   from privileged groups immediately.

## Eradication
1. Reset credentials for the affected account and any accounts that share a
   password pattern or were accessed from the same source.
2. Review and revoke any OAuth tokens, API keys, or SSH keys tied to the
   account.
3. Confirm no persistence (scheduled tasks, new SSH authorized_keys entries,
   registry Run keys) was established during the access window.

## Recovery
1. Re-enable the account only after credential reset and MFA re-enrollment.
2. Monitor the account and source IP range for 30 days.

## Lessons Learned
1. Determine root cause: credential stuffing, password reuse, phishing,
   insider threat, or misconfigured access control.
2. Tighten account lockout policy / enforce MFA if not already required.
3. File a post-incident report using
   `reports/post_incident_report_template.md`.
4. Update the admin account lookup and detection thresholds as needed.
