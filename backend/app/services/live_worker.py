"""Always-on live operations: Wazuh polling, ingest fan-out and auto-triage scheduling."""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.agents import runner
from app.core.cache import get_cache
from app.core.database import SessionLocal
from app.core.events import publish
from app.integrations.wazuh import WazuhClient
from app.models import Alert, AppSetting, InvestigationResult
from app.services import auto_triage
from app.services.alert_ingestion import parse_timestamp, store_alerts_ex
from app.services.cache_status import set_wazuh_status
from app.services.settings_service import get_config

log = logging.getLogger(__name__)
CHECKPOINT_KEY = "live.checkpoint"
OVERLAP = timedelta(minutes=2)  # the indexer lags behind the manager; duplicates are dropped by ID
FIRST_RUN_LOOKBACK = timedelta(hours=1)
TRIAGE_INTERVAL = 30.0

status: dict[str, Any] = {"worker_running": False, "last_poll": None, "last_success": None, "last_error": None,
                          "consecutive_failures": 0, "last_batch": 0, "total_ingested": 0, "last_triage": None}
_triage_due = threading.Event()


def after_ingest(db: Session, alerts: list[Alert]) -> None:
    """Called for every batch of new alerts from any source: push to browsers, schedule triage."""
    for a in alerts[:50]:
        publish("alert.new", {"id": str(a.id), "severity": a.severity, "rule_id": a.rule_id,
                              "rule_description": a.rule_description, "src_ip": a.src_ip,
                              "user": a.dst_user or a.src_user, "agent": a.agent_name, "source": a.source,
                              "event_time": a.event_time.isoformat(), "is_simulated": a.is_simulated})
    if len(alerts) > 50:
        publish("alert.batch", {"count": len(alerts)})
    if any(not a.is_simulated for a in alerts):
        _triage_due.set()


def load_checkpoint(db: Session) -> datetime:
    row = db.get(AppSetting, CHECKPOINT_KEY)
    if row and row.value:
        return parse_timestamp(row.value)
    return datetime.now(timezone.utc) - FIRST_RUN_LOOKBACK


def save_checkpoint(db: Session, value: datetime) -> None:
    row = db.get(AppSetting, CHECKPOINT_KEY)
    if row is None:
        db.add(AppSetting(key=CHECKPOINT_KEY, value=value.isoformat()))
    else:
        row.value = value.isoformat()
    db.commit()


def poll_wazuh(db: Session, cfg: dict[str, Any], client: WazuhClient | None = None) -> int:
    client = client or WazuhClient(cfg)
    now = datetime.now(timezone.utc)
    checkpoint = load_checkpoint(db)
    status["last_poll"] = now.isoformat()
    try:
        docs = client.fetch_alerts(since=checkpoint - OVERLAP, auth_only=bool(cfg.get("live.auth_only", True)))
    except Exception as exc:
        status["consecutive_failures"] += 1
        status["last_error"] = str(exc)[:300]
        if status["consecutive_failures"] == 1:
            publish("siem.degraded", {"error": status["last_error"]})
        set_wazuh_status({"connected": False, "error": status["last_error"], "checked_at": now.isoformat()})
        return 0
    if status["consecutive_failures"]:
        publish("siem.recovered", {})
    status.update(consecutive_failures=0, last_error=None, last_success=now.isoformat())
    set_wazuh_status({"connected": True, "checked_at": now.isoformat(), "via": "live polling"})
    result, alerts = store_alerts_ex(db, docs, source="wazuh")
    if docs:
        newest = max(parse_timestamp(d.get("timestamp") or d.get("@timestamp")) for d in docs)
        save_checkpoint(db, max(newest, checkpoint))
    status["last_batch"] = result["created"]
    status["total_ingested"] += result["created"]
    after_ingest(db, alerts)
    return result["created"]


def triage_once(db: Session, cfg: dict[str, Any]) -> list[dict[str, Any]]:
    decisions = auto_triage.run(db, cfg)
    status["last_triage"] = datetime.now(timezone.utc).isoformat()
    for d in decisions:
        runner.submit(d["investigation_id"])
    return decisions


def _is_leader() -> bool:
    """Only one process may poll when the API is scaled out."""
    client = get_cache().client
    if client is None:
        return True
    try:
        key = "socassist:live:leader"
        me = f"{id(status)}"
        if client.set(key, me, nx=True, ex=30):
            return True
        if (client.get(key) or b"").decode() == me:
            client.expire(key, 30)
            return True
        return False
    except Exception:
        return True


def _loop(stop: threading.Event) -> None:
    status["worker_running"] = True
    next_poll = next_triage = 0.0
    while not stop.is_set():
        now = time.monotonic()
        db = SessionLocal()
        try:
            cfg = get_config(db)
            if cfg.get("live.enabled", True) and _is_leader():
                client = WazuhClient(cfg)
                if client.indexer_configured and now >= next_poll:
                    next_poll = now + max(5, int(cfg.get("live.poll_seconds", 15)))
                    poll_wazuh(db, cfg, client)
                if _triage_due.is_set() or now >= next_triage:
                    _triage_due.clear()
                    next_triage = now + TRIAGE_INTERVAL
                    triage_once(db, cfg)
        except Exception:
            log.exception("Live worker tick failed")
            db.rollback()
        finally:
            db.close()
        stop.wait(2.0)
    status["worker_running"] = False


_stop = threading.Event()


def start() -> None:
    threading.Thread(target=_loop, args=(_stop,), daemon=True, name="live-worker").start()


def stop() -> None:
    _stop.set()


def snapshot(db: Session, cfg: dict[str, Any]) -> dict[str, Any]:
    from app.services import syslog_listener

    now = datetime.now(timezone.utc)
    client = WazuhClient(cfg)
    real = db.query(Alert).filter(Alert.is_simulated.is_(False))
    newest = real.order_by(Alert.created_at.desc()).first()
    return {
        "live_enabled": bool(cfg.get("live.enabled", True)),
        "demo_mode": bool(cfg.get("app.demo_mode")),
        "auto_triage": bool(cfg.get("live.auto_triage")),
        "worker": dict(status),
        "sources": {
            "wazuh_poll": {"configured": client.indexer_configured, "poll_seconds": cfg.get("live.poll_seconds")},
            "wazuh_webhook": {"configured": bool(cfg.get("live.ingest_token"))},
            "syslog": dict(syslog_listener.stats),
        },
        "rates": {
            "alerts_last_5m": real.filter(Alert.created_at >= now - timedelta(minutes=5)).count(),
            "alerts_last_hour": real.filter(Alert.created_at >= now - timedelta(hours=1)).count(),
            "last_alert_at": newest.created_at.isoformat() if newest else None,
        },
        "queue": {
            "investigations_running": db.query(InvestigationResult).filter_by(status="running").count(),
            "investigations_queued": db.query(InvestigationResult).filter_by(status="queued").count(),
        },
    }
