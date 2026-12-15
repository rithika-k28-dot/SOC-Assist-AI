"""Alert ingestion: normalise Wazuh alerts / raw auth logs and persist them.

Supported inputs
* Wazuh alert JSON objects (from the indexer, ``alerts.json`` or a JSON array).
* NDJSON (one Wazuh alert per line, as written to /var/ossec/logs/alerts/alerts.json).
* Plain-text syslog / auth.log lines (sshd, PAM) – converted into alert records.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import Alert, AuthenticationEvent

# ---------------------------------------------------------------------------
# Raw log parsing
# ---------------------------------------------------------------------------
IP = r"(?P<ip>[0-9a-fA-F:.]+)"
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("failure", re.compile(rf"Failed (?P<method>password|publickey|keyboard-interactive/pam|none) for invalid user (?P<user>\S*) from {IP}(?: port (?P<port>\d+))?")),
    ("failure", re.compile(rf"Failed (?P<method>password|publickey|keyboard-interactive/pam|none) for (?P<user>\S+) from {IP}(?: port (?P<port>\d+))?")),
    ("success", re.compile(rf"Accepted (?P<method>password|publickey|keyboard-interactive/pam|gssapi-with-mic) for (?P<user>\S+) from {IP}(?: port (?P<port>\d+))?")),
    ("invalid_user", re.compile(rf"[Ii]nvalid user (?P<user>\S*) from {IP}(?: port (?P<port>\d+))?")),
    ("failure", re.compile(rf"authentication failure;.*?rhost={IP}(?:\s+user=(?P<user>\S+))?")),
    ("failure", re.compile(rf"Connection closed by authenticating user (?P<user>\S+) {IP}(?: port (?P<port>\d+))?")),
    ("failure", re.compile(rf"Disconnected from authenticating user (?P<user>\S+) {IP}(?: port (?P<port>\d+))?")),
]
SYSLOG_RE = re.compile(
    r"^(?:(?P<iso>\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)|(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}))\s+(?P<host>\S+)\s+(?P<prog>[\w\-/.]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

# Wazuh-like rule metadata for lines parsed from raw logs (no Wazuh rule engine involved).
SYNTH_RULES = {
    "failure": ("5716", 5, "sshd: authentication failed.", ["syslog", "sshd", "authentication_failed"]),
    "invalid_user": ("5710", 5, "sshd: Attempt to login using a non-existent user",
                     ["syslog", "sshd", "authentication_failed", "invalid_login"]),
    "success": ("5715", 3, "sshd: authentication success.", ["syslog", "sshd", "authentication_success"]),
}


def parse_auth_line(line: str) -> dict[str, Any] | None:
    for outcome, pat in PATTERNS:
        m = pat.search(line)
        if m:
            gd = m.groupdict()
            if outcome == "failure" and "invalid user" in line.lower():
                outcome = "invalid_user"
            return {
                "outcome": outcome,
                "user": gd.get("user") or None,
                "ip": gd.get("ip"),
                "port": int(gd["port"]) if gd.get("port") else None,
                "method": gd.get("method"),
            }
    return None


def severity_from_level(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 4:
        return "medium"
    return "low"


def parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not value:
        return datetime.now(timezone.utc)
    s = str(value).strip().replace("Z", "+00:00")
    # Wazuh uses +0000 (no colon)
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return datetime.now(timezone.utc)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _get(d: dict[str, Any], path: str) -> Any:
    cur: Any = d
    for p in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


@dataclass
class NormalizedAlert:
    fields: dict[str, Any]
    auth_event: dict[str, Any] | None


def normalize_wazuh_alert(doc: dict[str, Any], source: str, simulated: bool = False) -> NormalizedAlert:
    rule = doc.get("rule", {}) or {}
    groups = [str(g) for g in (rule.get("groups") or [])]
    level = int(rule.get("level") or 0)
    data = doc.get("data", {}) or {}
    full_log = doc.get("full_log") or ""
    win = _get(data, "win.eventdata") or {}

    src_ip = data.get("srcip") or win.get("ipAddress") or None
    if src_ip == "-":
        src_ip = None
    dst_user = data.get("dstuser") or win.get("targetUserName") or None
    src_user = data.get("srcuser") or None

    agent = doc.get("agent", {}) or {}
    target_system = agent.get("name") or _get(doc, "predecoder.hostname") or doc.get("manager", {}).get("name")
    ts = parse_timestamp(doc.get("timestamp") or doc.get("@timestamp"))

    ext_id = str(doc.get("id") or doc.get("_id") or hashlib.sha1(
        f"{ts.isoformat()}|{full_log}|{rule.get('id')}".encode()).hexdigest())

    parsed = parse_auth_line(full_log) if full_log else None
    gl = {g.lower() for g in groups}
    outcome: str | None = None
    if "authentication_success" in gl:
        outcome = "success"
    elif "invalid_login" in gl or "non-existent user" in (rule.get("description") or "").lower():
        outcome = "invalid_user"
    elif gl & {"authentication_failed", "authentication_failures", "win_authentication_failed"}:
        outcome = "failure"
    if parsed:
        outcome = outcome or parsed["outcome"]
        src_ip = src_ip or parsed["ip"]
        dst_user = dst_user or parsed["user"]
    event_id = str(_get(data, "win.system.eventID") or "")
    if event_id == "4625":
        outcome = "failure"
    elif event_id == "4624" and outcome is None:
        outcome = "success"

    is_auth = outcome is not None or bool(gl & {"sshd", "pam", "authentication"})
    program = _get(doc, "predecoder.program_name") or _get(doc, "decoder.name") or (
        "windows" if win else "unknown")
    service = "sshd" if ("sshd" in gl or program == "sshd") else ("windows" if win else str(program))

    mitre_ids = list((rule.get("mitre") or {}).get("id") or [])
    fields = dict(
        external_id=ext_id[:128],
        source=source,
        rule_id=str(rule.get("id")) if rule.get("id") is not None else None,
        rule_description=rule.get("description") or "",
        rule_level=level,
        rule_groups=groups,
        mitre_ids=mitre_ids,
        severity=severity_from_level(level),
        agent_name=agent.get("name"),
        agent_ip=agent.get("ip"),
        src_ip=src_ip,
        src_user=src_user,
        dst_user=dst_user,
        full_log=full_log,
        raw=doc,
        event_time=ts,
        is_auth_related=is_auth,
        is_simulated=simulated or bool(doc.get("_simulated")),
    )
    auth_event = None
    # sshd logs a PAM line and a "Failed password" line for one attempt; count only the latter.
    if outcome and "pam_unix(sshd:auth)" not in full_log:
        auth_event = dict(
            event_time=ts,
            outcome=outcome,
            src_ip=src_ip,
            src_port=(parsed or {}).get("port") or (int(data["srcport"]) if str(data.get("srcport", "")).isdigit() else None),
            username=dst_user or src_user,
            target_system=target_system,
            service=service,
            auth_method=(parsed or {}).get("method") or win.get("logonType"),
            message=full_log or rule.get("description") or "",
            is_simulated=fields["is_simulated"],
        )
    return NormalizedAlert(fields, auth_event)


def syslog_line_to_alert(line: str, default_host: str = "uploaded-host") -> dict[str, Any] | None:
    """Convert one raw auth.log line into a Wazuh-shaped alert document."""
    parsed = parse_auth_line(line)
    if not parsed:
        return None
    m = SYSLOG_RE.match(line.strip())
    host = default_host
    ts = datetime.now(timezone.utc)
    if m:
        host = m.group("host")
        if m.group("iso"):
            ts = parse_timestamp(m.group("iso"))
        else:
            now = datetime.now(timezone.utc)
            hh, mm, ss = (int(x) for x in m.group("time").split(":"))
            ts = datetime(now.year, MONTHS.get(m.group("mon"), now.month), int(m.group("day")), hh, mm, ss,
                          tzinfo=timezone.utc)
            if ts > now + timedelta(days=1):
                ts = ts.replace(year=now.year - 1)
    rid, level, desc, groups = SYNTH_RULES[parsed["outcome"]]
    return {
        "timestamp": ts.isoformat(),
        "rule": {"id": rid, "level": level, "description": desc + " (parsed from raw log; no Wazuh rule evaluation)",
                 "groups": groups},
        "agent": {"name": host},
        "predecoder": {"hostname": host, "program_name": "sshd"},
        "decoder": {"name": "sshd"},
        "data": {"srcip": parsed["ip"], "dstuser": parsed["user"], "srcport": str(parsed["port"] or "")},
        "full_log": line.strip(),
        "location": "upload",
    }


def parse_upload(content: bytes, filename: str) -> list[dict[str, Any]]:
    text = content.decode("utf-8", errors="replace").strip()
    if not text:
        return []
    docs: list[dict[str, Any]] = []
    if text[0] in "[{":
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                obj = obj.get("alerts") or obj.get("hits", {}).get("hits") or [obj]
            for o in obj:
                if isinstance(o, dict):
                    docs.append(o.get("_source", o) if "_source" in o else o)
            return docs
        except json.JSONDecodeError:
            pass  # maybe NDJSON
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                docs.append(json.loads(line))
                continue
            except json.JSONDecodeError:
                pass
        alert = syslog_line_to_alert(line)
        if alert:
            docs.append(alert)
    return docs


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------
def store_alerts(db: Session, docs: list[dict[str, Any]], source: str, simulated: bool = False) -> dict[str, int]:
    return store_alerts_ex(db, docs, source, simulated)[0]


def store_alerts_ex(db: Session, docs: list[dict[str, Any]], source: str,
                    simulated: bool = False) -> tuple[dict[str, int], list[Alert]]:
    """Persist alerts and return (counts, new alerts). Safe against concurrent duplicate delivery."""
    created = skipped = auth = 0
    seen: set[str] = set()
    new_alerts: list[Alert] = []
    for doc in docs:
        n = normalize_wazuh_alert(doc, source=source, simulated=simulated)
        key = n.fields["external_id"]
        if key in seen or db.query(Alert.id).filter_by(source=source, external_id=key).first():
            skipped += 1
            continue
        seen.add(key)
        alert = Alert(**n.fields)
        if n.auth_event:
            alert.auth_events.append(AuthenticationEvent(**n.auth_event))
            auth += 1
        try:
            with db.begin_nested():
                db.add(alert)
        except IntegrityError:  # the same alert arrived through the webhook and the poller at once
            skipped += 1
            continue
        created += 1
        new_alerts.append(alert)
    db.commit()
    return {"received": len(docs), "created": created, "duplicates": skipped, "auth_events": auth}, new_alerts
