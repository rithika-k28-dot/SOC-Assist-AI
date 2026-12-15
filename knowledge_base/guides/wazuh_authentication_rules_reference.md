# Wazuh Authentication Rules Reference

Document type: Tooling reference (internal summary of the default Wazuh ruleset, SOCAssist knowledge base)

Wazuh assigns each alert a rule ID, a level from 0 to 15, groups, and optional MITRE ATT&CK technique tags. SOCAssist maps rule levels to severity as: 0–3 low, 4–7 medium, 8–11 high, 12+ critical.

## SSH (sshd) rules

| Rule | Level | Description | Notes |
| --- | --- | --- | --- |
| 5710 | 5 | sshd: Attempt to login using a non-existent user | Groups include `invalid_login`, `authentication_failed`. |
| 5716 | 5 | sshd: authentication failed. | Wrong password for an existing account. |
| 5715 | 3 | sshd: authentication success. | Successful login. |
| 5712 | 10 | sshd: brute force trying to get access to the system. Non existent user. | Composite rule: repeated 5710 from the same source. |
| 5720 | 10 | sshd: Multiple authentication failures. | Composite rule: repeated 5716 from the same source. |

## Generic authentication correlation

| Rule | Level | Description |
| --- | --- | --- |
| 40112 | 12 | Multiple authentication failures followed by a success. |
| 5503 | 5 | PAM: User login failed. |
| 5551 | 10 | PAM: Multiple failed logins in a small period of time. |
| 5402 | 3 | Successful sudo to ROOT executed. |

## Windows rules (eventchannel)

| Rule | Level | Description |
| --- | --- | --- |
| 60122 | 5 | Logon failure – unknown user or bad password (Event 4625). |
| 60106 | 3 | Windows logon success (Event 4624). |
| 60204 | 10 | Multiple Windows logon failures. |

## File integrity monitoring

Rule 550 "Integrity checksum changed" fires when a monitored file is modified. Changes to `authorized_keys`, `/etc/passwd`, `/etc/shadow` or `/etc/sudoers` shortly after a suspicious login are strong indicators of persistence.

## Where alerts are stored

Alerts are written by the Wazuh manager to `/var/ossec/logs/alerts/alerts.json` and shipped by Filebeat to the Wazuh indexer in daily `wazuh-alerts-4.x-YYYY.MM.DD` indices. SOCAssist queries the indexer with the `wazuh-alerts-*` pattern, filtering on `rule.groups` for authentication groups. The Wazuh server API (port 55000) is used to verify the manager and list agents.

## Active response

Wazuh can automatically block a source IP with the `firewall-drop` active response when rules such as 5712 or 5720 fire. Use timeouts so blocks expire, and allow-list management networks.
