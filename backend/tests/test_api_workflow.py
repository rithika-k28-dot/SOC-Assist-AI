"""Full workflow through the HTTP API (rule-based fallback because Ollama is unreachable in tests)."""
from app.agents import runner
from app.agents.investigation_graph import run_investigation


def test_health_and_auth(client, auth):
    h = client.get("/api/health").json()
    assert h["database"]["status"] == "connected"
    assert client.get("/api/alerts").status_code == 401
    assert client.post("/api/auth/login", data={"username": "tier1@socassist.local", "password": "bad"}).status_code == 401
    assert client.get("/api/auth/me", headers=auth).json()["role"] == "tier1_analyst"


def test_mitre_loaded_from_official_stix(client, auth):
    t = client.get("/api/mitre/techniques/T1110.003", headers=auth).json()
    assert t["name"] == "Password Spraying" and "Credential Access" in t["tactics"]


def test_settings_never_expose_secrets(client, auth, admin_auth):
    assert client.put("/api/settings", json={"values": {"ti.abuseipdb_api_key": "SECRETKEY1234"}}, headers=auth).status_code == 403
    r = client.put("/api/settings", json={"values": {"ti.abuseipdb_api_key": "SECRETKEY1234"}}, headers=admin_auth)
    assert r.status_code == 200
    body = client.get("/api/settings", headers=auth).text
    assert "SECRETKEY1234" not in body and "1234" in body  # masked tail only
    client.put("/api/settings", json={"values": {"ti.abuseipdb_api_key": ""}}, headers=admin_auth)


def test_complete_failed_login_investigation(client, auth, monkeypatch):
    monkeypatch.setattr(runner, "submit", lambda inv_id: run_investigation(inv_id))
    r = client.post("/api/alerts/demo/load", json={"replace": True}, headers=auth).json()
    assert r["created"] > 50

    alerts = client.get("/api/alerts", params={"q": "followed by a success"}, headers=auth).json()
    alert = alerts["items"][0]
    assert alert["is_simulated"]

    r = client.post(f"/api/alerts/{alert['id']}/investigate", headers=auth).json()
    case_id = r["case"]["id"]
    case = client.get(f"/api/cases/{case_id}", headers=auth).json()
    inv = case["latest_investigation"]
    assert inv["status"] == "completed", inv.get("error")
    assert len(inv["stages"]) == 12
    assert inv["analysis_mode"] == "rule_based_fallback"
    classes = {d["classification"] for d in inv["auth_analysis"]["detections"]}
    assert "suspected_account_compromise" in classes
    assert {"T1110", "T1078"} <= {m["technique_id"] for m in inv["mitre_mappings"]}
    sims = [x for e in inv["enrichment"] for x in e["results"] if x["status"] == "simulated"]
    assert sims and all(x["is_simulated"] and x["summary"].startswith("[SIMULATED") for x in sims)
    assert case["status"] == "pending_review" and case["risk_score"] >= 50

    report = client.get(f"/api/reports/{case['reports'][0]['id']}", headers=auth).json()
    assert report["generated_by"] == "rule_based_fallback"
    assert "RULE-BASED FALLBACK" in report["content"]["generation_note"]
    for fmt, magic in (("pdf", b"%PDF"), ("docx", b"PK")):
        r = client.get(f"/api/reports/{report['id']}/export", params={"format": fmt}, headers=auth)
        assert r.status_code == 200 and r.content.startswith(magic)

    chat = client.post(f"/api/cases/{case_id}/chat", json={"question": "which ip was used for deploy?"}, headers=auth).json()
    assert chat["mode"] == "rule_based_fallback" and "E" in chat["content"]

    # analyst decisions
    users = {u["email"]: u["id"] for u in client.get("/api/users", headers=auth).json()}
    assert client.post(f"/api/cases/{case_id}/notes", json={"content": "checked"}, headers=auth).status_code == 201
    assert client.post(f"/api/cases/{case_id}/assign", json={"assignee_id": users["tier2@socassist.local"]},
                       headers=auth).json()["assignee"]["email"] == "tier2@socassist.local"
    r = client.post(f"/api/cases/{case_id}/request-info", json={"request": "need session logs", "rerun": True}, headers=auth)
    assert r.status_code == 200 and r.json()["investigation"] is not None
    assert client.post(f"/api/cases/{case_id}/escalate", json={"reason": "possible compromise"}, headers=auth).json()["escalation_tier"] == "tier2"
    assert client.post(f"/api/cases/{case_id}/close", json={"disposition": "nope", "summary": "x y z"}, headers=auth).status_code == 409
    closed = client.post(f"/api/cases/{case_id}/close", json={"disposition": "true_positive", "summary": "verified"}, headers=auth).json()
    assert closed["status"] == "closed"
    assert client.post(f"/api/cases/{case_id}/investigate", headers=auth).status_code == 409
    actions = {a["action"] for a in client.get(f"/api/cases/{case_id}/audit", headers=auth).json()}
    assert {"case.created", "investigation.completed", "case.escalated", "case.closed", "case.assigned"} <= actions

    d = client.get("/api/dashboard/summary", headers=auth).json()
    assert d["total_alerts"] > 0 and d["failed_logins"] > 0 and d["data_provenance"]["simulated_alerts"] > 0


def test_upload_raw_auth_log(client, auth):
    content = b"Jan 16 09:00:07 db-02 sshd[1]: Failed password for postgres from 203.0.113.99 port 40000 ssh2\n"
    r = client.post("/api/alerts/upload", files={"file": ("auth.log", content)}, headers=auth).json()
    assert r["created"] == 1 and r["auth_events"] == 1
    bad = client.post("/api/alerts/upload", files={"file": ("x.log", b"nothing useful")}, headers=auth)
    assert bad.status_code == 422


def test_case_crud_and_filters(client, auth):
    c = client.post("/api/cases", json={"title": "Manual case", "severity": "low"}, headers=auth).json()
    assert c["case_number"].startswith("SOC-")
    assert client.patch(f"/api/cases/{c['id']}", json={"severity": "high"}, headers=auth).json()["severity"] == "high"
    found = client.get("/api/cases", params={"q": "Manual", "severity": ["high"]}, headers=auth).json()
    assert found["total"] == 1
    assert client.post(f"/api/cases/{c['id']}/status", json={"status": "in_progress"}, headers=auth).json()["status"] == "in_progress"


def test_siem_sync_requires_configuration(client, auth):
    assert client.post("/api/siem/sync", json={"hours": 24}, headers=auth).status_code == 409
    assert client.post("/api/siem/test", headers=auth).json()["connected"] is False
