"""Indicator of Compromise extraction from alerts and authentication events."""
from __future__ import annotations

import ipaddress
import re
from typing import Any

HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>]+", re.I)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|co|uk|de|in|us|online|site)\b", re.I)
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def ip_kind(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "invalid"
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"):
        if ip in ipaddress.ip_network(net):
            return "documentation"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return "private"
    if ip.is_reserved or ip.is_multicast or ip.is_link_local:
        return "reserved"
    return "public"


def extract_iocs(alerts: list[dict[str, Any]], auth_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return a de-duplicated list of {type, value, context, occurrences}."""
    found: dict[tuple[str, str], dict[str, Any]] = {}

    def add(t: str, v: str | None, ctx: str) -> None:
        if not v or v in ("-", "<unknown>"):
            return
        v = v.strip()
        key = (t, v.lower() if t in ("domain", "email", "hash") else v)
        if key in found:
            found[key]["occurrences"] += 1
            if ctx not in found[key]["contexts"]:
                found[key]["contexts"].append(ctx)
        else:
            found[key] = {"type": t, "value": v, "contexts": [ctx], "occurrences": 1}

    for e in auth_events:
        if e.get("src_ip"):
            add("ip", e["src_ip"], f"source IP of {e['outcome']} authentication")
        if e.get("username"):
            add("user", e["username"], f"targeted account ({e['outcome']})")
        if e.get("target_system"):
            add("host", e["target_system"], "target system")

    for a in alerts:
        if a.get("src_ip"):
            add("ip", a["src_ip"], "alert source IP")
        if a.get("agent_ip") and a["agent_ip"] not in ("any", "127.0.0.1"):
            add("ip", a["agent_ip"], "Wazuh agent (target) IP")
        if a.get("agent_name"):
            add("host", a["agent_name"], "Wazuh agent")
        for u in (a.get("dst_user"), a.get("src_user")):
            add("user", u, "alert account field")
        text = a.get("full_log") or ""
        for m in URL_RE.findall(text):
            add("url", m.rstrip(".,;)"), "found in log text")
        for m in HASH_RE.findall(text):
            add("hash", m, "found in log text")
        for m in EMAIL_RE.findall(text):
            add("email", m, "found in log text")
        for m in DOMAIN_RE.findall(text):
            if not IPV4_RE.fullmatch(m):
                add("domain", m, "found in log text")
        for m in IPV4_RE.findall(text):
            if ip_kind(m) != "invalid":
                add("ip", m, "found in log text")

    out = []
    for ioc in found.values():
        ioc["context"] = "; ".join(ioc.pop("contexts"))[:500]
        if ioc["type"] == "ip":
            ioc["ip_kind"] = ip_kind(ioc["value"])
        out.append(ioc)
    order = {"ip": 0, "user": 1, "host": 2, "domain": 3, "url": 4, "hash": 5, "email": 6}
    return sorted(out, key=lambda i: (order.get(i["type"], 9), -i["occurrences"]))
