# Playbook: Suspected Account Compromise After Brute Force

Document type: Incident response playbook (internal reference, SOCAssist knowledge base)
Related ATT&CK techniques: T1078 Valid Accounts, T1110 Brute Force, T1021.004 Remote Services: SSH, T1098.004 SSH Authorized Keys, T1548.003 Sudo and Sudo Caching

## Trigger

A successful authentication follows repeated failed attempts from the same source IP or against the same account (for example Wazuh rule 40112 "Multiple authentication failures followed by a success"). This is a **suspected** compromise until verified: legitimate users also mistype passwords several times before succeeding.

## Verification questions (do these first)

1. Is the source IP internal and associated with the account owner's normal workstation or VPN pool? Or is it external / unusual?
2. Does the number and rate of failures look human (a few attempts over minutes) or automated (dozens of attempts in seconds)?
3. Can the account owner confirm the login (time, source, purpose)? Use an out-of-band channel.
4. What happened **after** the login? Review the session: commands executed, sudo usage (Wazuh rule 5402 "Successful sudo to ROOT executed"), new processes, outbound connections, file changes.
5. Were persistence mechanisms added? Check `~/.ssh/authorized_keys` changes (Wazuh syscheck rule 550 "Integrity checksum changed"), new cron jobs, new local users, modified systemd units.

## If compromise is likely

- Isolate the host from the network (keep it powered on to preserve volatile evidence) or restrict it to an investigation VLAN.
- Disable the account and revoke its sessions and SSH keys; reset credentials for the account and any credentials stored on the host.
- Block the source IP at the perimeter.
- Collect evidence: auth logs, shell history, process list, network connections, file-integrity changes, memory image if feasible.
- Hunt for the same source IP and the compromised account across all other hosts (lateral movement via SSH, T1021.004).
- Escalate to Tier 2 / incident response and notify the SOC manager.

## If the login is verified as legitimate

Document the verification (who confirmed, how, when), close the case as benign true positive, and recommend MFA / key-based authentication to prevent future false alarms.

## Information commonly missing at triage

- Session activity after the successful login.
- Confirmation from the account owner.
- Network flow data showing what the source did before and after.
- Whether the password used was shared with other systems.
