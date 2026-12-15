"""Context correlation: combine alerts, authentication analysis, threat intel,
ATT&CK mappings, retrieved knowledge and past cases into an evidence set and
an evidence graph. Every evidence item gets a stable ID (E1, E2, ...) that the
LLM must cite; knowledge chunks are cited as KB1, KB2, ...
"""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models import Case, Indicator


def find_related_cases(db: Session, case_id: uuid.UUID, iocs: list[dict[str, Any]],
                       simulated: bool = False) -> list[dict[str, Any]]:
    """Past cases sharing indicators. Real cases are never linked to simulated ones."""
    values = [i["value"] for i in iocs if i["type"] in ("ip", "user") and i.get("ip_kind") != "private"]
    if not values:
        return []
    rows = (db.query(Indicator, Case).join(Case, Indicator.case_id == Case.id)
            .filter(Indicator.value.in_(values), Indicator.case_id != case_id, Case.is_simulated.is_(simulated)).all())
    related: dict[str, dict[str, Any]] = {}
    for ind, case in rows:
        r = related.setdefault(str(case.id), {
            "case_id": str(case.id), "case_number": case.case_number, "title": case.title,
            "status": case.status, "disposition": case.disposition, "severity": case.severity,
            "created_at": case.created_at.isoformat(), "shared_indicators": []})
        tag = f"{ind.type}:{ind.value}"
        if tag not in r["shared_indicators"]:
            r["shared_indicators"].append(tag)
    return sorted(related.values(), key=lambda r: r["created_at"], reverse=True)[:10]


def correlate(*, alerts: list[dict[str, Any]], analysis: dict[str, Any], iocs: list[dict[str, Any]],
              enrichment: list[dict[str, Any]], mitre: list[dict[str, Any]], rag: list[dict[str, Any]],
              related_cases: list[dict[str, Any]]) -> dict[str, Any]:
    evidence: list[dict[str, Any]] = []

    def add(etype: str, description: str, source: str, ts: str | None = None, simulated: bool = False,
            ref: dict[str, Any] | None = None) -> str:
        eid = f"E{len(evidence) + 1}"
        evidence.append({"id": eid, "type": etype, "description": description, "source": source,
                         "timestamp": ts, "simulated": simulated, "ref": ref or {}})
        return eid

    any_sim = any(a.get("is_simulated") for a in alerts)

    stats = analysis.get("stats", {})
    add("auth_statistics",
        f"{stats.get('total_events', 0)} authentication events between {stats.get('first_event')} and "
        f"{stats.get('last_event')}: {stats.get('failed_logins', 0)} failed, {stats.get('invalid_user_attempts', 0)} "
        f"invalid-user, {stats.get('successful_logins', 0)} successful; {stats.get('unique_source_ips', 0)} source IPs, "
        f"{stats.get('unique_accounts', 0)} accounts, {stats.get('unique_target_systems', 0)} target systems.",
        "Authentication analysis engine", stats.get("last_event"), any_sim)

    det_ids: list[str] = []
    for d in analysis.get("detections", []):
        det_ids.append(add("detection", f"[{d['classification']}] {d['description']}",
                           "Authentication analysis engine", d.get("window_end"), any_sim,
                           {"classification": d["classification"], "src_ip": d.get("src_ip"),
                            "usernames": d.get("usernames"), "severity": d.get("severity")}))

    seen_rules: set[tuple[Any, Any]] = set()
    for a in sorted(alerts, key=lambda a: (-a.get("rule_level", 0), a.get("event_time") or "")):
        key = (a.get("rule_id"), a.get("src_ip"))
        if key in seen_rules:
            continue
        seen_rules.add(key)
        add("siem_alert",
            f"{'Wazuh' if a.get('source') == 'wazuh' else a.get('source', '').title()} alert rule {a.get('rule_id')} "
            f"(level {a.get('rule_level')}): {a.get('rule_description')} | src {a.get('src_ip')} "
            f"user {a.get('dst_user') or a.get('src_user')} host {a.get('agent_name')} | log: {(a.get('full_log') or '')[:200]}",
            f"SIEM ({a.get('source')})", a.get("event_time"), bool(a.get("is_simulated")),
            {"alert_id": a.get("id")})
        if len(seen_rules) >= 12:
            break

    for ent in enrichment:
        for r in ent.get("results", []):
            if r["status"] in ("success", "simulated", "local") or r["status"] == "error":
                add("threat_intel" if r["status"] != "local" else "ip_context",
                    f"{r['provider']} on {ent['type']} {ent['value']}: {r['summary']} (verdict: {r['verdict']}, status: {r['status']})",
                    r["provider"], None, r.get("is_simulated", False),
                    {"indicator": ent["value"], "status": r["status"]})

    for rc in related_cases:
        add("related_case",
            f"Past case {rc['case_number']} ('{rc['title']}', status {rc['status']}, disposition "
            f"{rc.get('disposition') or 'n/a'}) shares indicators: {', '.join(rc['shared_indicators'])}",
            "Case management database", rc["created_at"])

    knowledge = [{"id": f"KB{i + 1}", **r} for i, r in enumerate(rag)]

    # ------------------------------------------------------------ evidence graph
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def node(nid: str, label: str, ntype: str, **extra: Any) -> str:
        nodes.setdefault(nid, {"id": nid, "label": label, "type": ntype, **extra})
        return nid

    for d in analysis.get("detections", []):
        dn = node(f"det:{d['type']}:{d.get('src_ip')}", d["classification"].replace("_", " "), "detection",
                  severity=d.get("severity"))
        for ip in str(d.get("src_ip") or "").split(", "):
            if ip:
                edges.append({"source": node(f"ip:{ip}", ip, "ip"), "target": dn, "label": "source of"})
        for u in d.get("usernames", [])[:15]:
            edges.append({"source": dn, "target": node(f"user:{u}", u, "user"), "label": "targets"})
        for h in d.get("target_systems", [])[:10]:
            edges.append({"source": dn, "target": node(f"host:{h}", h, "host"), "label": "on"})
    for m in mitre:
        mn = node(f"mitre:{m['technique_id']}", f"{m['technique_id']} {m['name']}", "technique",
                  confidence=m["confidence"])
        for d in analysis.get("detections", []):
            if d["classification"] in m.get("detection_types", []):
                edges.append({"source": f"det:{d['type']}:{d.get('src_ip')}", "target": mn, "label": "maps to"})
    for ent in enrichment:
        if ent["type"] != "ip":
            continue
        for r in ent.get("results", []):
            if r["status"] in ("success", "simulated") and r["verdict"] in ("malicious", "suspicious"):
                tn = node(f"ti:{r['provider']}:{ent['value']}", f"{r['provider']}: {r['verdict']}", "intel",
                          simulated=r.get("is_simulated", False))
                edges.append({"source": node(f"ip:{ent['value']}", ent["value"], "ip"), "target": tn,
                              "label": "reputation"})
    for rc in related_cases:
        cn = node(f"case:{rc['case_id']}", rc["case_number"], "case")
        for tag in rc["shared_indicators"]:
            t, v = tag.split(":", 1)
            if f"{t}:{v}" in nodes:
                edges.append({"source": f"{t}:{v}", "target": cn, "label": "seen in"})
    valid = set(nodes)
    edges = [e for e in edges if e["source"] in valid and e["target"] in valid]

    return {
        "evidence": evidence,
        "knowledge": knowledge,
        "graph": {"nodes": list(nodes.values()), "edges": edges},
        "related_cases": related_cases,
        "detection_evidence_ids": det_ids,
        "data_provenance": {
            "simulated_alerts": sum(1 for a in alerts if a.get("is_simulated")),
            "real_alerts": sum(1 for a in alerts if not a.get("is_simulated")),
            "alert_sources": sorted({a.get("source") for a in alerts}),
            "simulated_threat_intel": sum(1 for e in enrichment for r in e.get("results", []) if r.get("is_simulated")),
            "live_threat_intel": sum(1 for e in enrichment for r in e.get("results", []) if r["status"] == "success"),
        },
    }
