"""MITRE ATT&CK Enterprise integration.

Loads the official STIX 2.1 bundle published by MITRE
(https://github.com/mitre-attack/attack-stix-data) into the ``mitre_techniques``
table and maps detected authentication behaviour to techniques. Technique names,
tactics and descriptions always come from the dataset, never from the LLM.
"""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import MITRETechnique

log = logging.getLogger(__name__)
CITATION_RE = re.compile(r"\(Citation:[^)]*\)")
LINK_RE = re.compile(r"\[([^\]]+)\]\(https?://[^)]+\)")


def clean_text(text: str) -> str:
    text = CITATION_RE.sub("", text or "")
    text = LINK_RE.sub(r"\1", text)
    text = text.replace("<code>", "").replace("</code>", "")
    return re.sub(r"[ \t]+", " ", text).strip()


def tactic_label(phase: str) -> str:
    special = {"command-and-control": "Command and Control"}
    return special.get(phase, phase.replace("-", " ").title())


def ensure_dataset() -> Path:
    s = get_settings()
    path = s.resolved_mitre_path
    if not path.exists():
        log.info("Downloading MITRE ATT&CK Enterprise STIX bundle from %s", s.mitre_stix_url)
        path.parent.mkdir(parents=True, exist_ok=True)
        with httpx.stream("GET", s.mitre_stix_url, timeout=120, follow_redirects=True) as r:
            r.raise_for_status()
            with path.open("wb") as fh:
                for chunk in r.iter_bytes():
                    fh.write(chunk)
    return path


def parse_bundle(path: Path) -> tuple[str, list[dict[str, Any]]]:
    bundle = json.loads(path.read_text(encoding="utf-8"))
    version = ""
    techniques = []
    for o in bundle.get("objects", []):
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version", "")
        if o.get("type") != "attack-pattern" or o.get("revoked"):
            continue
        ref = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ref or not ref.get("external_id"):
            continue
        techniques.append({
            "technique_id": ref["external_id"],
            "stix_id": o["id"],
            "name": o.get("name", ""),
            "tactics": [tactic_label(p["phase_name"]) for p in o.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "description": clean_text(o.get("description", "")),
            "detection": clean_text(o.get("x_mitre_detection", "")),
            "platforms": o.get("x_mitre_platforms", []),
            "url": ref.get("url", ""),
            "is_subtechnique": bool(o.get("x_mitre_is_subtechnique")),
            "version": o.get("x_mitre_version", ""),
            "deprecated": bool(o.get("x_mitre_deprecated")),
        })
    return version, techniques


def load_into_db(db: Session, force: bool = False) -> dict[str, Any]:
    existing = db.query(MITRETechnique).count()
    if existing and not force:
        return {"loaded": 0, "existing": existing}
    path = ensure_dataset()
    version, techniques = parse_bundle(path)
    if force:
        db.query(MITRETechnique).delete()
    for t in techniques:
        db.add(MITRETechnique(**t))
    db.commit()
    return {"loaded": len(techniques), "attack_version": version}


def dataset_status(db: Session) -> dict[str, Any]:
    path = get_settings().resolved_mitre_path
    version = ""
    if path.exists():
        # Avoid parsing 50 MB for a status call – read the collection header only.
        head = path.open(encoding="utf-8").read(4000)
        m = re.search(r'"x_mitre_version":\s*"([^"]+)"', head)
        version = m.group(1) if m else ""
    return {
        "dataset": "MITRE ATT&CK Enterprise (STIX 2.1, mitre-attack/attack-stix-data)",
        "path": str(path), "available": path.exists(), "attack_version": version,
        "techniques_loaded": db.query(MITRETechnique).count(),
    }


def get_technique(db: Session, tid: str) -> MITRETechnique | None:
    return db.query(MITRETechnique).filter_by(technique_id=tid).first()


# ---------------------------------------------------------------- mapping rules
def map_evidence(db: Session, analysis: dict[str, Any], alerts: list[dict[str, Any]],
                 enrichment: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Map authentication analysis + Wazuh rule metadata to ATT&CK techniques."""
    candidates: dict[str, dict[str, Any]] = {}
    rank = {"low": 0, "medium": 1, "high": 2}

    def add(tid: str, confidence: str, evidence: str, basis: str, detection_types: list[str]) -> None:
        c = candidates.setdefault(tid, {"technique_id": tid, "confidence": confidence, "evidence": [],
                                        "basis": [], "detection_types": []})
        if rank[confidence] > rank[c["confidence"]]:
            c["confidence"] = confidence
        if evidence not in c["evidence"]:
            c["evidence"].append(evidence)
        if basis not in c["basis"]:
            c["basis"].append(basis)
        for d in detection_types:
            if d not in c["detection_types"]:
                c["detection_types"].append(d)

    for d in analysis.get("detections", []):
        cls = d["classification"]
        ev = d["description"]
        conf = d.get("confidence", "medium")
        if cls == "suspected_brute_force":
            add("T1110.001", conf, ev, "Repeated failed logins against a single account from one source", [cls])
            add("T1110", conf, ev, "Brute force behaviour observed", [cls])
        elif cls == "suspected_password_spraying":
            add("T1110.003", conf, ev, "One source attempting few passwords across many accounts", [cls])
            add("T1110", conf, ev, "Brute force behaviour observed", [cls])
        elif cls == "suspected_user_enumeration":
            add("T1110", "low", ev, "Attempts against non-existent accounts indicate guessing of credentials", [cls])
        elif cls == "suspected_account_compromise":
            add("T1078", "medium" if conf == "high" else "low", ev,
                "Successful authentication after repeated failures may indicate use of a valid (guessed) account", [cls])
            add("T1110", conf, ev, "Failures preceding the success are consistent with credential guessing", [cls])
            ids = set(d.get("event_ids", []))
            if any(e["outcome"] == "success" and "ssh" in (e.get("service") or "")
                   for e in analysis.get("timeline", []) if e["id"] in ids):
                add("T1021.004", "low", ev,
                    "Successful SSH session from the suspicious source (remote service access)", [cls])

        elif cls == "suspected_impossible_travel":
            add("T1078", conf, ev, "A valid account was used from two places it could not physically be", [cls])

    # Anonymised infrastructure behind suspicious activity (evidence: Tor exit list lookup).
    suspicious_ips = {ip for d in analysis.get("detections", []) if d["classification"] != "observed_failed_logins"
                      for ip in str(d.get("src_ip") or "").split(", ")}
    for ent in enrichment or []:
        for r in ent.get("results", []):
            if (r["provider"] == "Tor exit list" and r["status"] == "success" and r.get("data", {}).get("tor_exit")
                    and ent["value"] in suspicious_ips):
                add("T1090.003", "medium", f"{ent['value']} is a Tor exit node (Tor Project exit list)",
                    "Activity routed through a multi-hop anonymising proxy", ["tor_exit"])

    for a in alerts:
        for tid in a.get("mitre_ids") or []:
            add(tid, "medium", f"Wazuh rule {a.get('rule_id')} ('{a.get('rule_description')}') is tagged {tid}",
                "Technique tag from Wazuh rule metadata", ["wazuh_rule"])

    out = []
    for tid, c in candidates.items():
        t = get_technique(db, tid)
        if t is None:
            continue  # only output techniques present in the official dataset
        out.append({
            "technique_id": t.technique_id,
            "name": t.name,
            "tactics": t.tactics,
            "description": t.description[:900],
            "url": t.url,
            "is_subtechnique": t.is_subtechnique,
            "confidence": c["confidence"],
            "evidence": c["evidence"][:10],
            "basis": c["basis"],
            "detection_types": c["detection_types"],
        })
    return sorted(out, key=lambda m: (-rank[m["confidence"]], m["technique_id"]))
