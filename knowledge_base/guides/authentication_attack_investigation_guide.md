# Authentication Attack Investigation Guide

Document type: Investigation guide (internal reference, SOCAssist knowledge base)

## Distinguishing observation, suspicion and confirmation

SOC reporting must separate three levels of certainty:

- **Observed failed logins** – facts from logs: N failures for account X from IP Y at time T. On their own, a few failures are normal user behaviour.
- **Suspected attack** – a pattern that crosses a detection threshold: many failures for one account in a short window (brute force), one source trying many accounts (password spraying), attempts against non-existent accounts (enumeration), or success after repeated failures (possible compromise).
- **Confirmed compromise** – only after verification: the account owner denies the login, malicious post-login activity is found, or persistence is discovered. Detection logic and AI assistants must never label a compromise as confirmed on log patterns alone.

## Grouping authentication events

Group events by:

- **Source IP** – reveals scanners, brute-force sources and spraying sources.
- **Target account** – reveals accounts under attack from several sources (distributed brute force) and accounts with success after failures.
- **Target system** – reveals which hosts are exposed and how widely an attacker is probing.
- **Time window** – use a sliding window (for example 10 minutes) to measure burst rate; automated tools generate many attempts per minute.

## Recommended default thresholds

| Pattern | Typical threshold |
| --- | --- |
| Brute force (same IP + account) | 5 or more failures in 10 minutes |
| Password spraying (same IP) | 4 or more distinct accounts in 10 minutes |
| Account enumeration | 3 or more attempts for non-existent users |
| Success after failures | 3 or more failures before a success within 60 minutes |

Tune thresholds to the environment: internet-facing SSH sees constant low-level brute force, while internal systems should see almost none.

## SSH-specific indicators

- `Failed password for <user> from <ip> port <port> ssh2` – wrong password for an existing account.
- `Failed password for invalid user <user>` / `Invalid user <user> from <ip>` – non-existent account.
- `Accepted password for <user>` vs `Accepted publickey for <user>` – password successes after a brute-force burst are far more suspicious than key-based logins.
- Attempts against `root`, `admin`, `ubuntu`, `oracle`, `postgres`, `test`, `guest` indicate generic wordlists.

## Windows-specific indicators

- Event ID 4625 (logon failure) with status 0xC000006D / sub-status 0xC000006A (bad password) or 0xC0000064 (unknown user).
- Event ID 4624 (successful logon) – check logon type 3 (network) and 10 (remote interactive).
- Event ID 4740 (account locked out) often follows brute force.

## Report checklist

1. Executive summary in plain language with the current certainty level.
2. Timeline of authentication events with sources, accounts and systems.
3. Detections with the thresholds used.
4. ATT&CK techniques with the specific evidence that supports each mapping.
5. Threat intelligence results with provider names, and clearly state when a provider was not queried.
6. Risk score and the factors behind it.
7. Recommended investigation steps, remediation actions and missing information.
