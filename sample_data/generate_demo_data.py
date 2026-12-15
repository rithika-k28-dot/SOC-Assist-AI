"""Generate SIMULATED demo data for SOCAssist AI.

All attacker addresses use the RFC 5737 documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24) so no real host is ever implicated. Internal
addresses use RFC 1918 space. Alerts follow the Wazuh 4.x alert JSON format and
reuse the rule IDs / descriptions / MITRE tags of the default Wazuh ruleset.

Run:  python sample_data/generate_demo_data.py
Outputs: demo_wazuh_alerts.json, demo_threat_intel.json, sample_auth.log
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

random.seed(1337)
OUT = Path(__file__).parent
BASE = datetime(2026, 1, 15, 8, 0, 0, tzinfo=timezone.utc)

AGENTS = {
    "web-prod-01": {"id": "001", "name": "web-prod-01", "ip": "10.10.1.21"},
    "db-prod-02": {"id": "002", "name": "db-prod-02", "ip": "10.10.2.15"},
    "bastion-01": {"id": "003", "name": "bastion-01", "ip": "10.10.0.5"},
    "win-dc-01": {"id": "004", "name": "win-dc-01", "ip": "10.10.3.10"},
}

RULES = {
    "5716": (5, "sshd: authentication failed.", ["syslog", "sshd", "authentication_failed"], ["T1110.001", "T1021.004"]),
    "5710": (5, "sshd: Attempt to login using a non-existent user", ["syslog", "sshd", "authentication_failed", "invalid_login"], ["T1110.001", "T1021.004"]),
    "5715": (3, "sshd: authentication success.", ["syslog", "sshd", "authentication_success"], ["T1078", "T1021"]),
    "5720": (10, "sshd: Multiple authentication failures.", ["syslog", "sshd", "authentication_failures"], ["T1110"]),
    "5712": (10, "sshd: brute force trying to get access to the system. Non existent user.", ["syslog", "sshd", "authentication_failures"], ["T1110"]),
    "40112": (12, "Multiple authentication failures followed by a success.", ["syslog", "attack", "authentication_success"], ["T1078", "T1110"]),
    "60122": (5, "Logon failure - Unknown user or bad password.", ["windows", "windows_security", "win_authentication_failed"], ["T1078"]),
    "60106": (3, "Windows Logon Success.", ["windows", "windows_security", "authentication_success"], ["T1078"]),
    "5402": (3, "Successful sudo to ROOT executed.", ["syslog", "sudo"], ["T1548.003"]),
    "550": (7, "Integrity checksum changed.", ["ossec", "syscheck", "syscheck_entry_modified", "syscheck_file"], ["T1565.001"]),
}

alerts: list[dict] = []
seq = 0


def ts(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}+0000"


def syslog_time(t: datetime) -> str:
    return t.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1) if t.day < 10 else t.strftime("%b %d %H:%M:%S")


def sshd_alert(t: datetime, rule: str, host: str, line: str, srcip: str | None, user: str | None, port: int | None) -> dict:
    global seq
    seq += 1
    level, desc, groups, mitre = RULES[rule]
    pid = random.randint(1000, 65000)
    full = f"{syslog_time(t)} {host} sshd[{pid}]: {line}"
    data = {}
    if srcip:
        data["srcip"] = srcip
    if port:
        data["srcport"] = str(port)
    if user:
        data["dstuser"] = user
    return {
        "timestamp": ts(t),
        "rule": {"level": level, "description": desc, "id": rule, "firedtimes": 1, "mail": level >= 12,
                 "groups": groups, "mitre": {"id": mitre}},
        "agent": AGENTS[host],
        "manager": {"name": "wazuh-manager"},
        "id": f"{int(t.timestamp())}.{100000 + seq}",
        "full_log": full,
        "predecoder": {"program_name": "sshd", "timestamp": syslog_time(t), "hostname": host},
        "decoder": {"parent": "sshd", "name": "sshd"},
        "data": data,
        "location": "/var/log/auth.log",
    }


def ssh_fail(t, host, ip, user, invalid=False, rule=None):
    port = random.randint(30000, 65000)
    if invalid:
        line = f"Failed password for invalid user {user} from {ip} port {port} ssh2"
        return sshd_alert(t, rule or "5710", host, line, ip, user, port)
    line = f"Failed password for {user} from {ip} port {port} ssh2"
    return sshd_alert(t, rule or "5716", host, line, ip, user, port)


def ssh_ok(t, host, ip, user, method="password", rule="5715"):
    port = random.randint(30000, 65000)
    line = f"Accepted {method} for {user} from {ip} port {port} ssh2"
    return sshd_alert(t, rule, host, line, ip, user, port)


def win_alert(t, rule, user, ip, event_id):
    global seq
    seq += 1
    level, desc, groups, mitre = RULES[rule]
    return {
        "timestamp": ts(t),
        "rule": {"level": level, "description": desc, "id": rule, "groups": groups, "mitre": {"id": mitre}},
        "agent": AGENTS["win-dc-01"],
        "manager": {"name": "wazuh-manager"},
        "id": f"{int(t.timestamp())}.{100000 + seq}",
        "full_log": "",
        "decoder": {"name": "windows_eventchannel"},
        "data": {"win": {
            "system": {"eventID": str(event_id), "providerName": "Microsoft-Windows-Security-Auditing",
                       "computer": "win-dc-01.corp.example"},
            "eventdata": {"targetUserName": user, "ipAddress": ip, "logonType": "3",
                          "workstationName": "WS-0142", "status": "0xc000006d" if event_id == 4625 else "0x0"}}},
        "location": "EventChannel",
    }


# --- Scenario 1: normal failed logins (user error) -------------------------
t = BASE + timedelta(minutes=5)
alerts.append(ssh_fail(t, "web-prod-01", "10.10.5.23", "alice"))
alerts.append(ssh_fail(t + timedelta(seconds=14), "web-prod-01", "10.10.5.23", "alice"))
alerts.append(ssh_ok(t + timedelta(seconds=31), "web-prod-01", "10.10.5.23", "alice"))
alerts.append(ssh_fail(BASE + timedelta(minutes=48), "bastion-01", "10.10.5.40", "bob"))
alerts.append(ssh_ok(BASE + timedelta(minutes=48, seconds=20), "bastion-01", "10.10.5.40", "bob", method="publickey"))
for i in range(3):  # Windows typo'd password (below threshold)
    alerts.append(win_alert(BASE + timedelta(hours=1, minutes=10, seconds=20 * i), "60122", "jsmith", "10.10.5.88", 4625))
alerts.append(win_alert(BASE + timedelta(hours=1, minutes=11, seconds=30), "60106", "jsmith", "10.10.5.88", 4624))

# --- Scenario 2: repeated SSH failures (brute force against root) ----------
t = BASE + timedelta(hours=2)
ip = "203.0.113.45"
for i in range(42):
    t += timedelta(seconds=random.randint(6, 14))
    rule = "5720" if i in (8, 20, 33) else None
    alerts.append(ssh_fail(t, "bastion-01", ip, "root", rule=rule))
for i, u in enumerate(["admin", "ubuntu", "pi"]):
    t += timedelta(seconds=9)
    alerts.append(ssh_fail(t, "bastion-01", ip, u, invalid=u == "pi", rule="5712" if u == "pi" else None))

# --- Scenario 3: password spraying ------------------------------------------
t = BASE + timedelta(hours=3, minutes=30)
ip = "198.51.100.77"
accounts = [("alice", False), ("bob", False), ("carol", False), ("dave", False), ("svc_backup", False),
            ("jenkins", False), ("deploy", False), ("admin", False), ("oracle", True), ("postgres", False),
            ("test", True), ("guest", True), ("ubuntu", False), ("support", True), ("hr_admin", False)]
for rnd in range(2):
    for user, invalid in accounts:
        if rnd == 1 and random.random() < 0.4:
            continue
        t += timedelta(seconds=random.randint(8, 20))
        host = "web-prod-01" if len(user) % 2 == 0 else "db-prod-02"
        alerts.append(ssh_fail(t, host, ip, user, invalid=invalid))

# --- Scenario 4: failed logins followed by successful authentication --------
t = BASE + timedelta(hours=5, minutes=15)
ip = "192.0.2.150"
for i in range(12):
    t += timedelta(seconds=random.randint(10, 25))
    alerts.append(ssh_fail(t, "web-prod-01", ip, "deploy", rule="5720" if i == 7 else None))
t += timedelta(seconds=40)
alerts.append(ssh_ok(t, "web-prod-01", ip, "deploy", rule="40112"))
t += timedelta(minutes=2)
global_seq_alert = {
    "timestamp": ts(t), "rule": {"level": 3, "description": RULES["5402"][1], "id": "5402",
                                 "groups": RULES["5402"][2], "mitre": {"id": RULES["5402"][3]}},
    "agent": AGENTS["web-prod-01"], "manager": {"name": "wazuh-manager"}, "id": f"{int(t.timestamp())}.{199001}",
    "full_log": f"{syslog_time(t)} web-prod-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash",
    "predecoder": {"program_name": "sudo", "hostname": "web-prod-01"}, "decoder": {"name": "sudo"},
    "data": {"srcuser": "deploy", "dstuser": "root", "tty": "pts/0", "pwd": "/home/deploy", "command": "/bin/bash"},
    "location": "/var/log/auth.log",
}
alerts.append(global_seq_alert)
t += timedelta(minutes=3)
alerts.append({
    "timestamp": ts(t), "rule": {"level": 7, "description": RULES["550"][1], "id": "550",
                                 "groups": RULES["550"][2], "mitre": {"id": RULES["550"][3]}},
    "agent": AGENTS["web-prod-01"], "manager": {"name": "wazuh-manager"}, "id": f"{int(t.timestamp())}.{199002}",
    "full_log": "File '/home/deploy/.ssh/authorized_keys' modified\nMode: scheduled\nOld md5sum was: 'd41d8cd98f00b204e9800998ecf8427e'\nNew md5sum is : '5f4dcc3b5aa765d61d8327deb882cf99'",
    "syscheck": {"path": "/home/deploy/.ssh/authorized_keys", "event": "modified"},
    "location": "syscheck",
})

alerts.sort(key=lambda a: a["timestamp"])
(OUT / "demo_wazuh_alerts.json").write_text(json.dumps(alerts, indent=1), encoding="utf-8")

SIM = "Simulated for demo; not a real lookup."
intel = {
    "ip:203.0.113.45": {
        "AbuseIPDB": {"verdict": "malicious", "score": 100, "summary": f"Abuse confidence 100%, 1,204 reports (SSH brute-force). {SIM}",
                      "data": {"abuseConfidenceScore": 100, "totalReports": 1204, "usageType": "Data Center/Web Hosting/Transit"}},
        "VirusTotal": {"verdict": "malicious", "score": 9, "summary": f"9/94 engines flag as malicious. {SIM}",
                       "data": {"last_analysis_stats": {"malicious": 9, "suspicious": 2, "harmless": 60, "undetected": 23}}},
        "Shodan": {"verdict": "unknown", "summary": f"Open ports [22, 80]; hosting provider. {SIM}", "data": {"ports": [22, 80]}},
        "AlienVault OTX": {"verdict": "suspicious", "score": 6, "summary": f"Referenced in 6 pulses (SSH scanners). {SIM}",
                           "data": {"pulse_count": 6}},
    },
    "ip:198.51.100.77": {
        "AbuseIPDB": {"verdict": "malicious", "score": 87, "summary": f"Abuse confidence 87%, 312 reports (brute-force, password spraying). {SIM}",
                      "data": {"abuseConfidenceScore": 87, "totalReports": 312}},
        "VirusTotal": {"verdict": "suspicious", "score": 2, "summary": f"2/94 engines flag as malicious. {SIM}",
                       "data": {"last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 64, "undetected": 27}}},
        "AlienVault OTX": {"verdict": "suspicious", "score": 3, "summary": f"Referenced in 3 pulses. {SIM}", "data": {"pulse_count": 3}},
    },
    "ip:192.0.2.150": {
        "AbuseIPDB": {"verdict": "suspicious", "score": 41, "summary": f"Abuse confidence 41%, 27 reports. {SIM}",
                      "data": {"abuseConfidenceScore": 41, "totalReports": 27}},
        "VirusTotal": {"verdict": "benign", "score": 0, "summary": f"0/94 engines flag as malicious. {SIM}",
                       "data": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 24}}},
    },
}
(OUT / "demo_threat_intel.json").write_text(json.dumps(intel, indent=1), encoding="utf-8")

# A raw auth.log for the "upload logs" feature (simulated)
lines = []
t = BASE + timedelta(days=1, hours=1)
for i in range(9):
    t += timedelta(seconds=7)
    lines.append(f"{syslog_time(t)} db-prod-02 sshd[{4100 + i}]: Failed password for postgres from 203.0.113.99 port {40000 + i} ssh2")
t += timedelta(seconds=5)
lines.append(f"{syslog_time(t)} db-prod-02 sshd[4120]: Invalid user oracle from 203.0.113.99 port 40111")
t += timedelta(seconds=30)
lines.append(f"{syslog_time(t)} db-prod-02 sshd[4130]: Accepted publickey for dbadmin from 10.10.5.12 port 51022 ssh2")
(OUT / "sample_auth.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {len(alerts)} alerts, {len(intel)} intel entries, {len(lines)} auth.log lines")
