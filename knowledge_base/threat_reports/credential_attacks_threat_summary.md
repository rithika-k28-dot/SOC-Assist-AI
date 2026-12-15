# Threat Summary: Credential Attacks Against Remote Access Services

Document type: Threat intelligence summary (internal reference authored for the SOCAssist knowledge base; summarises publicly documented attacker behaviour and contains no indicators from real incidents)

## Overview

Automated credential attacks against SSH, RDP, VPN and web login portals are one of the most common sources of authentication alerts. They are carried out by botnets, commodity scanning tools and initial-access brokers who sell working credentials. Internet-exposed SSH services commonly receive brute-force attempts within minutes of being exposed.

## Common attacker behaviours

- **Wordlist brute force** against default and common accounts (root, admin, ubuntu, pi, oracle, postgres, test, guest), aligned with ATT&CK T1110.001 Password Guessing.
- **Password spraying** using a small set of seasonal or common passwords across many accounts to avoid lockouts (T1110.003).
- **Credential stuffing** using username/password pairs leaked from other breaches (T1110.004).
- **Low-and-slow** attempts spread across many source IPs to evade per-IP thresholds.

## Post-compromise activity typically seen on Linux hosts

After a successful SSH login, commodity attackers frequently:

- Add their own SSH public key to `authorized_keys` for persistence (T1098.004).
- Escalate privileges with sudo if the account permits it (T1548.003).
- Download and run cryptocurrency miners or botnet agents.
- Use the host to scan and brute-force other systems (lateral movement, T1021.004).
- Clear or tamper with shell history and logs.

## Defensive priorities

1. Remove password authentication from internet-facing SSH; use keys and MFA.
2. Restrict management services to VPN or bastion hosts.
3. Alert on success-after-failure patterns and on new authorized keys.
4. Block known-abusive sources using reputation feeds, but do not rely on reputation alone: a clean reputation does not mean a source is benign.
5. Treat any successful login from a source that was brute-forcing as a priority incident until verified.

## Using threat intelligence correctly

Reputation services (for example AbuseIPDB, VirusTotal, AlienVault OTX, Shodan) provide context, not proof. Record the provider, the lookup time and the exact result. Absence of reports is not evidence of benign intent, and shared infrastructure (cloud, VPN, Tor exit nodes) can carry reports unrelated to the current activity.
