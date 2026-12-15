"""Deterministic, explainable risk scoring (0-100).

The score is computed only from observed evidence; the LLM cannot change it.
Simulated threat-intel contributions are labelled as such.
"""
from __future__ import annotations

from typing import Any

from app.services.auth_detection import PRIVILEGED_ACCOUNTS


def level_for(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def score(*, alerts: list[dict[str, Any]], analysis: dict[str, Any], enrichment: list[dict[str, Any]],
          mitre: list[dict[str, Any]], related_cases: list[dict[str, Any]]) -> dict[str, Any]:
    factors: list[dict[str, Any]] = []

    def add(name: str, points: int, detail: str, simulated: bool = False) -> None:
        if points:
            factors.append({"factor": name, "points": points, "detail": detail, "simulated": simulated})

    max_level = max((a.get("rule_level") or 0 for a in alerts), default=0)
    add("SIEM rule severity", min(max_level * 2, 24), f"Highest Wazuh rule level observed: {max_level}")

    classes = {d["classification"] for d in analysis.get("detections", [])}
    if "suspected_account_compromise" in classes:
        add("Failed logins followed by success", 30,
            "A successful login followed repeated failures (possible compromise, unverified)")
    if "suspected_brute_force" in classes:
        add("Brute-force pattern", 18, "Failed-login threshold exceeded for a single account")
    if "suspected_password_spraying" in classes:
        add("Password-spraying pattern", 18, "Many distinct accounts targeted from one source")
    if "suspected_user_enumeration" in classes:
        add("Account enumeration", 6, "Attempts against non-existent accounts")
    if classes == {"observed_failed_logins"}:
        add("Isolated failed logins", 3, "Failures below all detection thresholds")

    targeted = {u for d in analysis.get("detections", []) if d["classification"] != "observed_failed_logins"
                for u in d.get("usernames", [])}
    priv = sorted(targeted & PRIVILEGED_ACCOUNTS)
    if priv:
        add("Privileged accounts targeted", 8, f"Accounts: {', '.join(priv)}")

    # Tor and location results are scored as their own factors below, not as reputation.
    rep = [(e["value"], r) for e in enrichment for r in e.get("results", [])
           if r["status"] in ("success", "simulated") and r["provider"] not in ("Tor exit list", "IPinfo")]
    mal = [(v, r) for v, r in rep if r["verdict"] == "malicious"]
    sus = [(v, r) for v, r in rep if r["verdict"] == "suspicious"]
    if mal:
        sim = all(r.get("is_simulated") for _, r in mal)
        add("Threat intel: malicious reputation", 12,
            "; ".join(f"{r['provider']} flags {v}" for v, r in mal[:4]) + (" (SIMULATED demo intel)" if sim else ""), sim)
    elif sus:
        sim = all(r.get("is_simulated") for _, r in sus)
        add("Threat intel: suspicious reputation", 6,
            "; ".join(f"{r['provider']} flags {v}" for v, r in sus[:4]) + (" (SIMULATED demo intel)" if sim else ""), sim)

    tor = [e["value"] for e in enrichment for r in e.get("results", [])
           if r["provider"] == "Tor exit list" and r.get("data", {}).get("tor_exit")]
    if tor:
        add("Anonymised source (Tor)", 8, f"Tor exit node(s): {', '.join(tor[:4])}")
    if "suspected_impossible_travel" in classes:
        trip = next(d for d in analysis["detections"] if d["classification"] == "suspected_impossible_travel")
        add("Impossible travel", 20, trip["description"][:200])
    unfamiliar = [f for f in analysis.get("context", {}).get("findings", []) if f["type"] == "unfamiliar_source"]
    if unfamiliar and classes - {"observed_failed_logins"}:
        add("Successful login from an unfamiliar source", 6,
            "; ".join(f"{f['username']} from {f['src_ip']}" for f in unfamiliar[:3]))

    external = [e["value"] for e in enrichment if e["type"] == "ip"
                for r in e.get("results", []) if r["provider"] == "Local IP analysis"
                and r.get("data", {}).get("ip_kind") in ("public", "documentation")]
    if external and classes - {"observed_failed_logins"}:
        add("External source", 4, f"Suspicious activity from non-internal address(es): {', '.join(external[:5])}")

    if analysis.get("stats", {}).get("unique_target_systems", 0) > 1 and classes - {"observed_failed_logins"}:
        add("Multiple target systems", 4, f"{analysis['stats']['unique_target_systems']} systems involved")

    if related_cases:
        add("Recurring indicators", 4, f"Indicators seen in {len(related_cases)} previous case(s)")

    total = max(0, min(100, sum(f["points"] for f in factors)))
    if classes & {"suspected_account_compromise", "suspected_impossible_travel"}:
        assessment = "likely_malicious"
    elif classes & {"suspected_brute_force", "suspected_password_spraying", "suspected_user_enumeration"}:
        assessment = "suspicious"
    elif classes == {"observed_failed_logins"}:
        assessment = "benign"
    else:
        assessment = "insufficient_evidence"
    return {"score": total, "level": level_for(total), "assessment": assessment, "factors": factors,
            "techniques": [m["technique_id"] for m in mitre]}
