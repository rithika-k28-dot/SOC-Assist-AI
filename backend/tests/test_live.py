"""Live operations: syslog, Wazuh polling, webhook ingest, auto-triage, hardening."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.core.database import SessionLocal
from app.models import Alert, AppSetting, AuthenticationEvent, Case, InvestigationResult
from app.services import auto_triage, live_worker, syslog_listener
from app.services.alert_ingestion import store_alerts_ex
from app.services.settings_service import get_config


def doc(ip, user, *, ok=False, minutes_ago=1, host="srv1", simulated=False):
    t = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    line = (f"sshd[1]: Accepted password for {user} from {ip} port 2222 ssh2" if ok
            else f"sshd[1]: Failed password for {user} from {ip} port {uuid.uuid4().int % 60000} ssh2")
    groups = ["sshd", "authentication_success" if ok else "authentication_failed"]
    return {"id": uuid.uuid4().hex, "timestamp": t.isoformat(), "full_log": line, "agent": {"name": host},
            "rule": {"id": "5715" if ok else "5716", "level": 3 if ok else 5, "description": "sshd event",
                     "groups": groups},
            "data": {"srcip": ip, "dstuser": user}, "_simulated": simulated}


@pytest.fixture
def db(client):
    s = SessionLocal()
    yield s
    s.close()


@pytest.fixture
def cfg(db):
    return {**get_config(db), "live.auto_triage": True, "live.max_auto_investigations_per_hour": 100}


def brute(db, ip, n=8, **kw):
    return store_alerts_ex(db, [doc(ip, "root", **kw) for _ in range(n)], source="wazuh")[1]


def cases_for(db, ip):
    return db.query(Case).join(Alert, Alert.case_id == Case.id).filter(Alert.src_ip == ip).distinct().all()


# ---------------------------------------------------------------- syslog
def test_syslog_parses_rfc3164_and_rfc5424():
    a = syslog_listener.line_to_doc("<38>Nov  6 10:00:01 web1 sshd[99]: Failed password for bob from 8.8.4.4 port 5001 ssh2",
                                    "10.0.0.9", now=0.0)
    assert a["agent"]["name"] == "web1" and a["data"]["srcip"] == "8.8.4.4"
    b = syslog_listener.line_to_doc("<38>1 2026-11-06T10:00:01Z web2 sshd 77 - - Accepted publickey for amy from 10.1.1.1 port 5002 ssh2",
                                    "10.0.0.9", now=0.0)
    assert b["agent"]["name"] == "web2" and b["data"]["dstuser"] == "amy"
    assert "authentication_success" in b["rule"]["groups"]


def test_syslog_counts_one_attempt_once():
    pam = "<38>Nov  6 10:00:01 h sshd[1]: pam_unix(sshd:auth): authentication failure; rhost=9.9.9.9 user=root"
    assert syslog_listener.line_to_doc(pam, "p", now=1.0) is None
    first = "<38>Nov  6 10:00:01 h sshd[1]: Invalid user zed from 9.9.9.8 port 40000"
    second = "<38>Nov  6 10:00:02 h sshd[1]: Failed password for invalid user zed from 9.9.9.8 port 40000 ssh2"
    assert syslog_listener.line_to_doc(first, "p", now=2.0) is not None
    assert syslog_listener.line_to_doc(second, "p", now=3.0) is None
    assert syslog_listener.line_to_doc("<30>Nov  6 10:00:03 h cron[2]: job ran", "p", now=4.0) is None


# ---------------------------------------------------------------- Wazuh polling
class FakeWazuh:
    indexer_configured = True

    def __init__(self, docs=None, error=None):
        self.docs, self.error, self.since = docs or [], error, None

    def fetch_alerts(self, since=None, auth_only=True):
        self.since = since
        if self.error:
            raise self.error
        return self.docs


def test_poll_stores_alerts_advances_checkpoint_and_dedupes(db, cfg):
    docs = [doc("198.18.0.1", "root")]
    assert live_worker.poll_wazuh(db, cfg, FakeWazuh(docs)) == 1
    first = db.get(AppSetting, live_worker.CHECKPOINT_KEY).value
    assert first
    fake = FakeWazuh(docs)
    assert live_worker.poll_wazuh(db, cfg, fake) == 0  # overlap window re-delivers; ID dedupes
    assert fake.since < datetime.fromisoformat(first)


def test_poll_failure_is_reported_then_recovers(db, cfg):
    live_worker.poll_wazuh(db, cfg, FakeWazuh(error=RuntimeError("indexer down")))
    assert live_worker.status["consecutive_failures"] == 1
    assert "indexer down" in live_worker.status["last_error"]
    live_worker.poll_wazuh(db, cfg, FakeWazuh())
    assert live_worker.status["consecutive_failures"] == 0 and live_worker.status["last_error"] is None


# ---------------------------------------------------------------- auto-triage
def test_triage_opens_one_case_and_does_not_repeat(db, cfg):
    ip = "198.18.1.1"
    brute(db, ip)
    decisions = [d for d in auto_triage.run(db, cfg) if d["src_ip"] == ip]
    assert len(decisions) == 1 and decisions[0]["new_case"]
    case = db.get(Case, uuid.UUID(decisions[0]["case_id"]))
    assert case.title.startswith("[Auto]") and case.created_by_id is None and case.alerts
    assert not [d for d in auto_triage.run(db, cfg) if d["src_ip"] == ip]  # still queued: no duplicate
    inv = db.get(InvestigationResult, uuid.UUID(decisions[0]["investigation_id"]))
    inv.status = "completed"
    inv.auth_analysis = {"classification": "suspected_brute_force"}
    db.commit()
    assert not [d for d in auto_triage.run(db, cfg) if d["src_ip"] == ip]  # nothing changed
    assert len(cases_for(db, ip)) == 1


def test_triage_reinvestigates_immediately_when_attack_worsens(db, cfg):
    ip = "198.18.1.2"
    brute(db, ip)
    d = [x for x in auto_triage.run(db, cfg) if x["src_ip"] == ip][0]
    inv = db.get(InvestigationResult, uuid.UUID(d["investigation_id"]))
    inv.status, inv.auth_analysis = "completed", {"classification": "suspected_brute_force"}
    db.commit()
    store_alerts_ex(db, [doc(ip, "root", ok=True, minutes_ago=0)], source="wazuh")
    again = [x for x in auto_triage.run(db, cfg) if x["src_ip"] == ip]
    assert len(again) == 1 and again[0]["worsened"] and not again[0]["new_case"]
    assert again[0]["classification"] == "suspected_account_compromise"
    db.expire_all()
    assert "account compromise" in db.get(Case, uuid.UUID(d["case_id"])).title


def test_triage_respects_analyst_closure_and_ignores_noise_and_simulated(db, cfg):
    ip = "198.18.1.3"
    brute(db, ip)
    d = [x for x in auto_triage.run(db, cfg) if x["src_ip"] == ip][0]
    case = db.get(Case, uuid.UUID(d["case_id"]))
    db.get(InvestigationResult, uuid.UUID(d["investigation_id"])).status = "completed"
    case.status, case.closed_at = "closed", datetime.now(timezone.utc)
    db.commit()
    assert not [x for x in auto_triage.run(db, cfg) if x["src_ip"] == ip]

    quiet = "198.18.1.4"  # two typos: below every threshold
    brute(db, quiet, n=2)
    sim = "198.18.1.5"
    store_alerts_ex(db, [doc(sim, "root", simulated=True) for _ in range(9)], source="demo", simulated=True)
    ips = {x["src_ip"] for x in auto_triage.run(db, cfg)}
    assert quiet not in ips and sim not in ips


def test_triage_hourly_cap(db, cfg):
    ip = "198.18.1.6"
    brute(db, ip)
    assert not [x for x in auto_triage.run(db, {**cfg, "live.max_auto_investigations_per_hour": 0}) if x["src_ip"] == ip]


def test_triage_can_be_disabled(db, cfg):
    assert auto_triage.run(db, {**cfg, "live.auto_triage": False}) == []


# ---------------------------------------------------------------- webhook + API
def test_webhook_requires_valid_key_and_dedupes(client, admin_auth):
    url = "/api/ingest/wazuh"
    assert client.post(url, json=doc("198.18.2.1", "root")).status_code in (401, 503)
    token = client.post("/api/live/ingest-token", headers=admin_auth).json()["token"]
    assert client.post(url, json=doc("198.18.2.1", "root"), headers={"X-SOCAssist-Key": "wrong"}).status_code == 401
    one = doc("198.18.2.1", "root")
    ok = client.post(url, json=one, headers={"X-SOCAssist-Key": token})
    assert ok.status_code == 200 and ok.json()["created"] == 1
    assert client.post(url, json=[one], headers={"X-SOCAssist-Key": token}).json()["duplicates"] == 1
    assert token not in client.get("/api/settings", headers=admin_auth).text


def test_live_status_reports_real_state(client, auth):
    s = client.get("/api/live/status", headers=auth).json()
    assert s["sources"]["wazuh_poll"]["configured"] is False
    assert s["sources"]["syslog"]["listening"] is False
    assert "alerts_last_5m" in s["rates"] and "investigations_running" in s["queue"]


def test_stream_rejects_missing_token(client):
    assert client.get("/api/stream").status_code == 401


def test_simulated_data_hidden_when_demo_off_and_purge(client, auth, admin_auth, db):
    client.post("/api/alerts/demo/load", json={"replace": False}, headers=auth)
    client.put("/api/settings", json={"values": {"app.demo_mode": False}}, headers=admin_auth)
    try:
        items = client.get("/api/alerts", params={"page_size": 200}, headers=auth).json()["items"]
        assert items and not any(a["is_simulated"] for a in items)
        assert client.get("/api/dashboard/summary", headers=auth).json()["data_provenance"]["simulated_alerts"] == 0
        assert client.post("/api/live/purge-simulated", headers=auth).status_code == 403
        assert client.post("/api/live/purge-simulated", headers=admin_auth).json()["alerts"] > 0
        assert db.query(Alert).filter(Alert.is_simulated.is_(True)).count() == 0
        assert db.query(AuthenticationEvent).filter(AuthenticationEvent.is_simulated.is_(True)).count() == 0
    finally:
        client.put("/api/settings", json={"values": {"app.demo_mode": True}}, headers=admin_auth)


def test_login_lockout_and_password_change(client, admin_auth):
    email, pw = "lockout@socassist.local", "InitialPassw0rd!"
    client.post("/api/users", json={"email": email, "full_name": "Lock Out", "role": "tier1_analyst", "password": pw},
                headers=admin_auth)
    token = client.post("/api/auth/login", data={"username": email, "password": pw}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.post("/api/auth/change-password", json={"current_password": "wrong", "new_password": "x" * 12},
                       headers=headers).status_code == 400
    new = "ChangedPassw0rd!"
    assert client.post("/api/auth/change-password", json={"current_password": pw, "new_password": new},
                       headers=headers).status_code == 200
    for _ in range(5):
        assert client.post("/api/auth/login", data={"username": email, "password": "bad"}).status_code == 401
    assert client.post("/api/auth/login", data={"username": email, "password": new}).status_code == 429
