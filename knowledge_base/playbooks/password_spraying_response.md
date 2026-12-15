# Playbook: Password Spraying Response

Document type: Incident response playbook (internal reference, SOCAssist knowledge base)
Related ATT&CK techniques: T1110.003 Password Spraying, T1110 Brute Force, T1078 Valid Accounts

## What password spraying looks like

Password spraying is a brute-force variant where an adversary tries one or a few commonly used passwords against many different accounts, avoiding the per-account lockout thresholds that classic brute force triggers. In authentication logs it appears as:

- One source IP (or a small set) producing failures against many distinct usernames.
- Few attempts per account (often 1–3) within a short window.
- A mix of valid usernames and non-existent ones (Wazuh rule 5710 "Attempt to login using a non-existent user"), indicating the attacker is using a username list.
- Attempts spread across several hosts that share the same authentication backend.

## Triage

1. Identify the source(s) and list every targeted account. Separate valid accounts from invalid ones; valid accounts in the list suggest the attacker has reconnaissance data (for example from a directory, email addresses or a breach).
2. Determine the number of attempts per account and the overall time window.
3. Check for **any successful authentication** for the targeted accounts from the spraying source, and for successes from other unusual sources in the following hours.
4. Check whether service accounts (backup, CI/CD, database) were targeted; these often have weak or non-expiring passwords and no MFA.

## Escalation criteria

- Any successful login for a sprayed account from the attacking source: treat as a suspected account compromise and follow the compromised account playbook.
- Spraying against an identity provider, VPN or email gateway rather than an individual server.
- Repeated spraying campaigns from rotating IPs.

## Containment and remediation

- Block the source IPs; consider geo/ASN-based restrictions if the service does not need global exposure.
- Force password resets for targeted accounts that use weak or old passwords, prioritising privileged and service accounts.
- Enforce MFA for all remote-access services.
- Implement smart lockout / rate limiting keyed on source IP rather than only per account.
- Remove or disable unused default accounts (test, guest, support) that appear in spray lists.

## Common false positives

- A misconfigured application or script cycling through multiple stored credentials.
- Vulnerability scanners performing authenticated checks with a list of credentials (verify against the scanning schedule and scanner IP allow-list).
