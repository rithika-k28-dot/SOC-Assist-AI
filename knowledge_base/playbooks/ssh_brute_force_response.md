# Playbook: SSH Brute-Force Attack Response

Document type: Incident response playbook (internal reference, SOCAssist knowledge base)
Related ATT&CK techniques: T1110 Brute Force, T1110.001 Password Guessing, T1021.004 Remote Services: SSH

## Scope

Use this playbook when a single source repeatedly fails SSH authentication against one or a few accounts on a Linux host, typically surfaced by Wazuh rules 5716 (sshd: authentication failed), 5710 (non-existent user), 5720 (multiple authentication failures) or 5712 (brute force with non-existent users).

## Triage (Tier 1)

1. Confirm the source IP, target host, targeted accounts and the time window of the failures.
2. Count failures per account and per minute. A burst of many failures within a few minutes from one source against one account is consistent with automated password guessing; a handful of failures followed by success from an internal workstation is usually user error.
3. Check whether the source is internal (RFC 1918) or external. External sources hitting an internet-exposed SSH service are common background noise, but still require checking for success.
4. Search for any **successful** authentication (Wazuh rule 5715 "sshd: authentication success" or 40112 "Multiple authentication failures followed by a success") from the same source IP or for the targeted accounts. This is the single most important question.
5. Check whether the same source targeted other hosts in the environment.

## Escalation criteria

Escalate to Tier 2 immediately if any of the following is true:

- A successful login occurred from the attacking source, or for a targeted account shortly after the failures.
- A privileged account (root, admin, service accounts with sudo) was targeted and the host allows password authentication.
- The source is also observed scanning or attacking other internal hosts.
- File-integrity alerts (for example changes to `~/.ssh/authorized_keys`, `/etc/passwd`, `/etc/sudoers`) appear on the target after the activity.

## Containment

- Block the source IP at the perimeter firewall or security group. Consider Wazuh active response (firewall-drop) for automated blocking of repeat offenders.
- Enable or tune fail2ban / sshd `MaxAuthTries` and `LoginGraceTime`.
- If no success was observed and the host is hardened, closing as "true positive – no impact" after blocking is acceptable.

## Hardening recommendations

- Disable password authentication (`PasswordAuthentication no`) and require key-based authentication.
- Disable direct root login (`PermitRootLogin no`).
- Restrict SSH exposure to a bastion host or VPN; avoid exposing port 22 to the internet.
- Enforce MFA for interactive SSH access where possible.
- Monitor for new authorized keys and new local users.

## Evidence to record

Source IP, target hosts, targeted accounts, failure counts and time window, whether any success occurred, firewall actions taken, and threat-intelligence reputation for the source (noting the provider and lookup date).
