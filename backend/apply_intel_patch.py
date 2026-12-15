"""One-off patcher (deleted after use): wires login context and new intel into the pipeline."""
from pathlib import Path

ROOT = Path(__file__).parent / "app"


def patch(rel, *pairs):
    p = ROOT / rel
    s = p.read_text(encoding="utf-8")
    for old, new in pairs:
        assert old in s, f"{rel}: {old[:80]!r}"
        s = s.replace(old, new)
    p.write_text(s, encoding="utf-8")


patch("core/config.py",
      ('    otx_api_key: str = ""\n', '    otx_api_key: str = ""\n    greynoise_api_key: str = ""\n    ipinfo_token: str = ""\n'
       '    threat_intel_free_feeds: bool = True\n'))

patch("services/settings_service.py",
      ('        SettingDef("ti.otx_api_key", "threat_intel", "AlienVault OTX API key", "secret", s.otx_api_key),\n',
       '''        SettingDef("ti.otx_api_key", "threat_intel", "AlienVault OTX API key", "secret", s.otx_api_key),
        SettingDef("ti.greynoise_api_key", "threat_intel", "GreyNoise API key (optional)", "secret", s.greynoise_api_key,
                   "Works without a key at a low rate; a free key raises the limit."),
        SettingDef("ti.ipinfo_token", "threat_intel", "IPinfo token (optional)", "secret", s.ipinfo_token,
                   "Location lookups for impossible-travel detection. A free token gives 50,000 a month."),
        SettingDef("ti.free_feeds", "threat_intel", "Use free public sources", "bool", s.threat_intel_free_feeds,
                   "Tor exit list, Spamhaus DROP, GreyNoise Community and IPinfo. Only public IPs are ever sent."),
'''))

patch("services/auth_detection.py",
      ('    "suspected_account_compromise": 4,\n}',
       '    "suspected_impossible_travel": 4,\n    "suspected_account_compromise": 4,\n}'))

patch("services/mitre_service.py",
      ('def map_evidence(db: Session, analysis: dict[str, Any], alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:',
       'def map_evidence(db: Session, analysis: dict[str, Any], alerts: list[dict[str, Any]],\n'
       '                 enrichment: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:'),
      ('''    for a in alerts:
        for tid in a.get("mitre_ids") or []:''', '''        elif cls == "suspected_impossible_travel":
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
        for tid in a.get("mitre_ids") or []:'''))

patch("services/risk_scoring.py",
      ('''    mal = [(e["value"], r) for e in enrichment for r in e.get("results", [])
           if r["status"] in ("success", "simulated") and r["verdict"] == "malicious"]
    sus = [(e["value"], r) for e in enrichment for r in e.get("results", [])
           if r["status"] in ("success", "simulated") and r["verdict"] == "suspicious"]''',
       '''    # Tor and location results are scored as their own factors below, not as reputation.
    rep = [(e["value"], r) for e in enrichment for r in e.get("results", [])
           if r["status"] in ("success", "simulated") and r["provider"] not in ("Tor exit list", "IPinfo")]
    mal = [(v, r) for v, r in rep if r["verdict"] == "malicious"]
    sus = [(v, r) for v, r in rep if r["verdict"] == "suspicious"]'''),
      ('''    external = [e["value"] for e in enrichment''', '''    tor = [e["value"] for e in enrichment for r in e.get("results", [])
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

    external = [e["value"] for e in enrichment'''),
      ('''    if "suspected_account_compromise" in classes:
        assessment = "likely_malicious"''', '''    if classes & {"suspected_account_compromise", "suspected_impossible_travel"}:
        assessment = "likely_malicious"'''))

patch("agents/investigation_graph.py",
      ('    ("mitre_mapping", "MITRE ATT&CK Mapping"),\n',
       '    ("login_context", "Login Context Analysis"),\n    ("mitre_mapping", "MITRE ATT&CK Mapping"),\n'),
      ('from app.integrations.threat_intel import enrich_indicator\n',
       'from app.integrations.threat_intel import enrich_indicator, geolocate\n'),
      ('from app.services import rag_service, risk_scoring\n',
       'from app.services import login_context as login_ctx\nfrom app.services import rag_service, risk_scoring\n'),
      ('from app.services.auth_detection import Thresholds, analyze\n',
       'from app.services.auth_detection import CLASSIFICATION_RANK, Thresholds, analyze\n'),
      ('''@_stage("mitre_mapping")
def mitre_mapping(db: Session, s: InvestigationState) -> dict[str, Any]:
    mapped = map_evidence(db, s["analysis"], s["alerts"])''', '''@_stage("login_context")
def login_context(db: Session, s: InvestigationState) -> dict[str, Any]:
    cfg = s["cfg"]
    ctx = login_ctx.analyze(s["auth_events"], lambda ip: geolocate(ip, cfg),
                            lambda user, before: login_ctx.history(db, user, before))
    analysis = {**s["analysis"], "context": ctx,
                "detections": s["analysis"]["detections"] + ctx["detections"]}
    if ctx["detections"] and (CLASSIFICATION_RANK["suspected_impossible_travel"]
                              > CLASSIFICATION_RANK.get(analysis["classification"], 0)):
        analysis["classification"] = "suspected_impossible_travel"
    _save(db, s, auth_analysis=analysis)
    summary = (f"{len(ctx['detections'])} impossible-travel, "
               f"{sum(1 for f in ctx['findings'] if f['type'] == 'unfamiliar_source')} unfamiliar-source, "
               f"{len(ctx['locations'])} location(s)")
    return {"analysis": analysis, "_summary": summary}


@_stage("mitre_mapping")
def mitre_mapping(db: Session, s: InvestigationState) -> dict[str, Any]:
    mapped = map_evidence(db, s["analysis"], s["alerts"], s["enrichment"])'''),
      ('''    nodes = [alert_ingestion, authentication_analysis, ioc_extraction, threat_intel_enrichment, mitre_mapping,''',
       '''    nodes = [alert_ingestion, authentication_analysis, ioc_extraction, threat_intel_enrichment, login_context,
             mitre_mapping,'''))
patch("services/investigation_analysis.py",
      ('''    if classes & {"suspected_brute_force", "suspected_password_spraying", "suspected_user_enumeration"}:''',
       '''    if "suspected_impossible_travel" in classes:
        steps += ["Ask the user whether they logged in from both locations, or use a VPN or travel.",
                  "Compare device and user-agent details of the two logins."]
        remediation += ["If the user did not make both logins, reset the password, revoke sessions and enforce MFA."]
        missing.append("Device / user-agent details and VPN usage for the account")
    if classes & {"suspected_brute_force", "suspected_password_spraying", "suspected_user_enumeration"}:'''),
      ('''        "likely_malicious" if "suspected_account_compromise" in classes else''',
       '''        "likely_malicious" if classes & {"suspected_account_compromise", "suspected_impossible_travel"} else'''))
print("patched")
