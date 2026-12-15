"""Automatic triage of real authentication events.

Runs the detection engine over the recent event window. Each suspicious source IP gets one open
case; alerts are linked to it and the investigation pipeline runs without analyst action. A case
is re-investigated when the attack gets worse (for example failures become a successful login) or
when new alerts arrive after the cooldown. Simulated events are never auto-triaged, and the
outcome is always "pending analyst review": automation never closes or confirms anything.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.core.events import publish
from app.models import Alert, AuthenticationEvent, Case, InvestigationResult
from app.services import case_service
from app.services.audit import audit
from app.services.auth_detection import CLASSIFICATION_RANK, Thresholds, analyze

log = logging.getLogger(__name__)
TRIAGE_FLOOR = CLASSIFICATION_RANK["suspected_user_enumeration"]


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _recent_events(db: Session, since: datetime) -> list[dict[str, Any]]:
    rows = (db.query(AuthenticationEvent)
            .filter(AuthenticationEvent.event_time >= since, AuthenticationEvent.is_simulated.is_(False))
            .order_by(AuthenticationEvent.event_time).limit(20000).all())
    return [{"id": str(e.id), "event_time": _aware(e.event_time), "outcome": e.outcome, "src_ip": e.src_ip,
             "username": e.username, "target_system": e.target_system, "service": e.service, "message": e.message}
            for e in rows]


def _worst_by_ip(detections: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    worst: dict[str, dict[str, Any]] = {}
    for d in detections:
        ip = d.get("src_ip")
        if not ip or ip == "<unknown>" or CLASSIFICATION_RANK[d["classification"]] < TRIAGE_FLOOR:
            continue
        if ip not in worst or CLASSIFICATION_RANK[d["classification"]] > CLASSIFICATION_RANK[worst[ip]["classification"]]:
            worst[ip] = d
    return worst


def _latest_case(db: Session, ip: str) -> Case | None:
    return (db.query(Case).join(Alert, Alert.case_id == Case.id)
            .filter(Alert.src_ip == ip, Alert.is_simulated.is_(False))
            .order_by(Case.created_at.desc()).first())


def _title(det: dict[str, Any]) -> str:
    users = ", ".join(det.get("usernames", [])[:3])
    hosts = ", ".join(det.get("target_systems", [])[:2])
    name = det["classification"].replace("suspected_", "").replace("_", " ")
    return f"[Auto] Suspected {name} from {det['src_ip']} against {users} on {hosts}"[:480]


def run(db: Session, cfg: dict[str, Any], now: datetime | None = None) -> list[dict[str, Any]]:
    if not cfg.get("live.auto_triage"):
        return []
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(minutes=int(cfg.get("live.triage_window_minutes", 60)))
    events = _recent_events(db, since)
    if not events:
        return []
    result = analyze(events, Thresholds.from_config(cfg))
    cap = int(cfg.get("live.max_auto_investigations_per_hour", 12))
    used = (db.query(InvestigationResult)
            .filter(InvestigationResult.triggered_by_id.is_(None),
                    InvestigationResult.started_at >= now - timedelta(hours=1)).count())
    cooldown = timedelta(minutes=int(cfg.get("live.reinvestigate_minutes", 30)))
    decisions: list[dict[str, Any]] = []

    for ip, det in _worst_by_ip(result["detections"]).items():
        unlinked = (db.query(Alert).filter(Alert.src_ip == ip, Alert.case_id.is_(None), Alert.is_simulated.is_(False),
                                           Alert.event_time >= since).all())
        case = _latest_case(db, ip)
        last_activity = datetime.fromisoformat(det["window_end"]) if det.get("window_end") else now
        if case and case.status == "closed":
            # An analyst already closed this activity; only newer events open a new case.
            if case.closed_at and _aware(case.closed_at) >= last_activity:
                continue
            case = None
        created = False
        if case is None:
            if not unlinked:
                continue
            case = case_service.create_case(db, title=_title(det), description=det["description"],
                                            severity=det.get("severity", "medium"), actor=None,
                                            alert_ids=[a.id for a in unlinked])
            created = True
        else:
            for a in unlinked:
                a.case_id = case.id
            db.commit()

        last = (db.query(InvestigationResult).filter_by(case_id=case.id)
                .order_by(InvestigationResult.started_at.desc()).first())
        if last and last.status in ("queued", "running"):
            continue
        last_class = (last.auth_analysis or {}).get("classification") if last else None
        worsened = bool(last) and (CLASSIFICATION_RANK[det["classification"]]
                                   > CLASSIFICATION_RANK.get(last_class or "", -1))
        cooled = bool(last) and bool(unlinked) and now - _aware(last.started_at) >= cooldown
        if not (created or last is None or worsened or cooled):
            continue
        if used >= cap:
            log.warning("Auto-triage hourly cap reached (%s); case %s waits for an analyst", cap, case.case_number)
            publish("triage.capped", {"case_id": str(case.id), "case_number": case.case_number, "cap": cap})
            continue
        if worsened and case.title.startswith("[Auto]"):
            case.title = _title(det)
            db.commit()
        inv = case_service.start_investigation(db, case, None)
        used += 1
        decision = {"case_id": str(case.id), "case_number": case.case_number, "investigation_id": str(inv.id),
                    "src_ip": ip, "classification": det["classification"], "new_case": created, "worsened": worsened}
        decisions.append(decision)
        audit(db, None, "triage.auto_investigation", "case", case.id, decision)
        publish("triage.started", decision)
    return decisions
