"""Live verification with real data: real SSH logins against the lab server, real sshd logs.

Connects to the event stream, performs real failed logins and one real successful login, then
confirms the alerts, auto-triage, investigation and stream events all happen with no human action.
The attempts only target the lab container on localhost.

Usage: python scripts/live_check.py [--base http://127.0.0.1:8080] [--timeout 300]
Needs: pip install -r requirements-dev.txt, and SOCAssist.ps1 lab
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import threading
import time
from pathlib import Path

import httpx
import paramiko

logging.getLogger("paramiko").setLevel(logging.CRITICAL)
ap = argparse.ArgumentParser()
ap.add_argument("--base", default="http://127.0.0.1:8080")
ap.add_argument("--timeout", type=int, default=300)
ap.add_argument("--failures", type=int, default=8)
args = ap.parse_args()

env = dict(l.strip().split("=", 1) for l in (Path(__file__).parents[2] / ".env").read_text().splitlines()
           if "=" in l and not l.startswith("#"))
ok = True


def check(label: str, cond: object, detail: object = "") -> None:
    global ok
    ok &= bool(cond)
    print(f"[{'PASS' if cond else 'FAIL'}] {label}" + (f" - {detail}" if detail != "" else ""), flush=True)


def attempt(password: str) -> bool:
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        c.connect("127.0.0.1", 2222, "deploy", password, allow_agent=False, look_for_keys=False, timeout=10)
        return True
    except paramiko.AuthenticationException:
        return False
    finally:
        c.close()


api = httpx.Client(base_url=f"{args.base}/api", timeout=30)
r = api.post("/auth/login", data={"username": "tier1@socassist.local", "password": "Analyst@12345"})
r.raise_for_status()
token = r.json()["access_token"]
api.headers["Authorization"] = f"Bearer {token}"

status = api.get("/live/status").json()
check("demo mode is off", status["demo_mode"] is False)
check("syslog receiver listening", status["sources"]["syslog"]["listening"], status["sources"]["syslog"]["port"])
check("auto-triage enabled", status["auto_triage"])

events: list[dict] = []


def listen() -> None:
    with httpx.stream("GET", f"{args.base}/api/stream", headers={"Authorization": f"Bearer {token}"}, timeout=None) as s:
        for line in s.iter_lines():
            if line.startswith("data: "):
                events.append(json.loads(line[6:]))


threading.Thread(target=listen, daemon=True).start()
time.sleep(2)

t0 = time.time()
failed = sum(not attempt("wrong-password-%d" % i) for i in range(args.failures))
check("real failed SSH logins performed", failed == args.failures, failed)
check("real successful SSH login performed", attempt(env["LAB_DEPLOY_PASSWORD"]))

case_id = None
inv = None
while time.time() - t0 < args.timeout:
    done = [e for e in events if e["type"] == "investigation.completed"]
    started = [e for e in events if e["type"] == "triage.started"]
    if started and not case_id:
        case_id = started[-1]["data"]["case_id"]
        print(f"       auto-triage started {started[-1]['data']['case_number']} after {time.time() - t0:.1f}s", flush=True)
    if case_id and any(e["data"]["case_id"] == case_id for e in done):
        running = api.get(f"/cases/{case_id}").json()["latest_investigation"]
        if running["status"] == "completed" and running["auth_analysis"]["classification"] == "suspected_account_compromise":
            inv = running
            break
    time.sleep(1)

elapsed = time.time() - t0
counts = {t: sum(1 for e in events if e["type"] == t) for t in sorted({e["type"] for e in events})}
print("       stream events:", counts, flush=True)
check("alerts arrived on the live stream", counts.get("alert.new", 0) >= args.failures, counts.get("alert.new", 0))
check("auto-triage opened a case with no analyst action", case_id)
check("pipeline progress streamed", counts.get("investigation.progress", 0) >= 12, counts.get("investigation.progress", 0))
check("investigation finished automatically", inv, f"{elapsed:.0f}s from first attempt to finished report")
if inv:
    case = api.get(f"/cases/{case_id}").json()
    alert = case["alerts"][0]
    check("alerts are real, not simulated", not any(a["is_simulated"] for a in case["alerts"]) and not case["is_simulated"])
    check("source is live syslog from the lab server", alert["source"] == "syslog", f"{alert['source']} / {alert['agent_name']}")
    print("       real log line:", alert["full_log"][:110], flush=True)
    print("       analysis:", inv["analysis_mode"], inv.get("llm_model"), "risk", inv["risk_score"], inv["risk_level"], flush=True)
    check("case waits for an analyst", case["status"] == "pending_review", case["status"])
    check("MITRE techniques mapped", {"T1110", "T1078"} <= {m["technique_id"] for m in inv["mitre_mappings"]},
          sorted(m["technique_id"] for m in inv["mitre_mappings"]))
    check("report produced", case["reports"], f"v{case['reports'][0]['version']}" if case["reports"] else "")
print("\nRESULT:", "ALL PASSED" if ok else "FAILURES", flush=True)
sys.exit(0 if ok else 1)
