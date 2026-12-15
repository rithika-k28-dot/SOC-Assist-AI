"""End-to-end smoke test of the complete SOCAssist workflow against a running backend.

Usage:  python scripts/e2e_check.py [--base http://127.0.0.1:8000] [--skip-llm]
"""
from __future__ import annotations

import argparse
import sys
import time

import httpx

p = argparse.ArgumentParser()
p.add_argument("--base", default="http://127.0.0.1:8000")
p.add_argument("--timeout", type=int, default=600)
args = p.parse_args()

c = httpx.Client(base_url=args.base + "/api", timeout=120)
ok = True


def check(label: str, cond: bool, detail: str = "") -> None:
    global ok
    ok &= bool(cond)
    print(f"[{'PASS' if cond else 'FAIL'}] {label}" + (f" – {detail}" if detail else ""))


h = c.get("/health").json()
check("health: database", h["database"]["status"] == "connected", str(h["database"]))
check("health: redis", h["cache"]["status"] == "connected", str(h["cache"]))
print("       ollama:", h["ollama"].get("status"), h["ollama"].get("model"), h["ollama"].get("model_available"))

r = c.post("/auth/login", data={"username": "tier1@socassist.local", "password": "Analyst@12345"})
check("login tier1", r.status_code == 200)
c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"

r = c.post("/alerts/demo/load", json={"replace": True}).json()
check("demo load", r.get("created", 0) + r.get("duplicates", 0) > 0, str(r))

r = c.post("/alerts/upload", files={"file": ("sample_auth.log", open("../sample_data/sample_auth.log", "rb"))})
check("raw auth.log upload", r.status_code == 200, str(r.json()))

alerts = c.get("/alerts", params={"q": "followed by a success", "page_size": 5}).json()
check("alert search", alerts["total"] >= 1, f"{alerts['total']} match")
target = alerts["items"][0]
detail = c.get(f"/alerts/{target['id']}").json()
check("alert detail has raw + auth events", bool(detail["raw"]) and len(detail["auth_events"]) == 1)

r = c.post(f"/alerts/{target['id']}/investigate").json()
case_id, inv_id = r["case"]["id"], r["investigation"]["id"]
print("       case", r["case"]["case_number"], "investigation", inv_id)
t0 = time.time()
while True:
    try:
        inv = c.get(f"/investigations/{inv_id}").json()
    except httpx.TransportError:
        time.sleep(1)
        continue
    if inv["status"] in ("completed", "failed") or time.time() - t0 > args.timeout:
        break
    time.sleep(3)
for s in inv["stages"]:
    print(f"       - {s['stage']:<26} {s['status']:<10} {s.get('duration_ms', '')}ms  {s.get('summary', '')[:110]}")
check("investigation completed", inv["status"] == "completed", inv.get("error") or "")
check("12 LangGraph stages", len(inv["stages"]) == 12)
classes = {d["classification"] for d in inv["auth_analysis"]["detections"]}
check("detects suspected compromise", "suspected_account_compromise" in classes, str(classes))
tids = {m["technique_id"] for m in inv["mitre_mappings"]}
check("MITRE T1110 + T1078 mapped", {"T1110", "T1078"} <= tids, str(sorted(tids)))
check("RAG references with sources", len(inv["rag_references"]) > 0 and all(r.get("title") for r in inv["rag_references"]),
      ", ".join(sorted({r['title'][:40] for r in inv['rag_references']})))
print("       analysis mode:", inv["analysis_mode"], inv.get("llm_model"), inv.get("llm_error") or "")
check("risk score computed", inv["risk_score"] is not None, f"{inv['risk_score']} {inv['risk_level']}")

case = c.get(f"/cases/{case_id}").json()
check("case pending review", case["status"] == "pending_review", case["status"])
check("indicators + enrichment stored", any(i["enrichments"] for i in case["indicators"]))
rep = c.get(f"/reports/{case['reports'][0]['id']}").json()
content = rep["content"]
check("report validated sections", all(k in content for k in ("executive_summary", "findings", "mitre_mapping",
                                                              "threat_intelligence", "risk_assessment", "evidence",
                                                              "recommended_investigation_steps", "missing_information")))
check("report never states confirmed compromise", "confirmed compromise" not in str(content).lower())
for fmt, magic in (("pdf", b"%PDF"), ("docx", b"PK")):
    r = c.get(f"/reports/{rep['id']}/export", params={"format": fmt})
    check(f"export {fmt}", r.status_code == 200 and r.content[:4].startswith(magic), f"{len(r.content)} bytes")

r = c.post(f"/cases/{case_id}/chat", json={"question": "Which account was accessed and from which IP?"})
check("chat answer", r.status_code == 200 and len(r.json()["content"]) > 20, r.json().get("mode"))
print("       ", r.json()["content"][:300].replace("\n", " "))

users = {u["email"]: u for u in c.get("/users").json()}
check("note", c.post(f"/cases/{case_id}/notes", json={"content": "Contacted deploy owner."}).status_code == 201)
check("request info", c.post(f"/cases/{case_id}/request-info", json={"request": "Need session logs"}).status_code == 200)
check("escalate", c.post(f"/cases/{case_id}/escalate", json={"reason": "Possible compromise",
                                                             "assignee_id": users["tier2@socassist.local"]["id"]}).json()["status"] == "escalated")
check("close", c.post(f"/cases/{case_id}/close", json={"disposition": "true_positive",
                                                       "summary": "Verified with owner; creds reset"}).json()["status"] == "closed")
check("reopen", c.post(f"/cases/{case_id}/reopen", json={"reason": "new evidence"}).json()["status"] == "open")
audit = c.get(f"/cases/{case_id}/audit").json()
check("audit trail", len(audit) >= 6, ", ".join(a["action"] for a in audit[:8]))

r = c.post("/knowledge/search", json={"query": "password spraying response", "k": 3}).json()
check("semantic search", len(r["results"]) == 3, r["results"][0]["title"] if r["results"] else "")
d = c.get("/dashboard/summary").json()
check("dashboard", d["total_alerts"] > 0 and d["failed_logins"] > 0,
      f"alerts {d['total_alerts']} failed {d['failed_logins']} suspicious {d['suspicious_auth_events']} open {d['open_cases']}")
print("\nRESULT:", "ALL PASSED" if ok else "FAILURES")
sys.exit(0 if ok else 1)
