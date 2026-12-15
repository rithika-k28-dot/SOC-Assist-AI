from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.deps import current_user, parse_uuid, require_roles
from app.api.serializers import audit_out
from app.core.cache import get_cache
from app.core.config import get_settings
from app.core.database import check_database, get_db
from app.integrations.threat_intel import provider_status
from app.integrations.wazuh import WazuhClient
from app.models import Alert, AuditLog, AuthenticationEvent, Case, InvestigationResult, MITRETechnique, User
from app.services import mitre_service
from app.services.audit import audit
from app.services.cache_status import get_wazuh_status, set_wazuh_status
from app.services.llm_service import OllamaClient
from app.services.settings_service import DEFS, get_config, public_settings, update_settings

router = APIRouter(tags=["system"])


@router.get("/health")
def health(db: Session = Depends(get_db)):
    cfg = get_config(db)
    return {
        "status": "ok",
        "app": get_settings().app_name,
        "database": check_database(),
        "cache": get_cache().status(),
        "ollama": OllamaClient.from_config(cfg).health(),
        "wazuh": {"configured": WazuhClient(cfg).indexer_configured or WazuhClient(cfg).api_configured,
                  "last_check": get_wazuh_status()},
        "demo_mode": bool(cfg.get("app.demo_mode")),
        "time": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------- dashboard
@router.get("/dashboard/summary")
def dashboard(hours: int = Query(24 * 7, ge=1, le=24 * 90), db: Session = Depends(get_db),
              _: User = Depends(current_user)):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    real_only = not get_config(db).get("app.demo_mode")
    alerts_q = db.query(Alert).filter(Alert.event_time >= since)
    if real_only:
        alerts_q = alerts_q.filter(Alert.is_simulated.is_(False))
    sev = dict(alerts_q.with_entities(Alert.severity, func.count()).group_by(Alert.severity).all())
    auth_q = db.query(AuthenticationEvent).filter(AuthenticationEvent.event_time >= since)
    if real_only:
        auth_q = auth_q.filter(AuthenticationEvent.is_simulated.is_(False))
    outcomes = dict(auth_q.with_entities(AuthenticationEvent.outcome, func.count())
                    .group_by(AuthenticationEvent.outcome).all())

    # Hourly (<=72h) or daily buckets computed in Python for DB portability.
    bucket_hours = 1 if hours <= 72 else 24
    buckets: dict[str, dict[str, Any]] = {}
    start = since.replace(minute=0, second=0, microsecond=0)
    if bucket_hours == 24:
        start = start.replace(hour=0)
    t = start
    now = datetime.now(timezone.utc)
    while t <= now:
        buckets[t.isoformat()] = {"time": t.isoformat(), "failure": 0, "invalid_user": 0, "success": 0}
        t += timedelta(hours=bucket_hours)
    for et, outcome in auth_q.with_entities(AuthenticationEvent.event_time, AuthenticationEvent.outcome):
        et = et if et.tzinfo else et.replace(tzinfo=timezone.utc)
        b = et.replace(minute=0, second=0, microsecond=0)
        if bucket_hours == 24:
            b = b.replace(hour=0)
        key = b.isoformat()
        if key in buckets and outcome in buckets[key]:
            buckets[key][outcome] += 1

    suspicious_classes = {"suspected_brute_force", "suspected_password_spraying", "suspected_account_compromise",
                          "suspected_user_enumeration"}
    inv_q = db.query(InvestigationResult).join(Case)
    case_q = db.query(Case)
    if real_only:
        inv_q = inv_q.filter(Case.is_simulated.is_(False))
        case_q = case_q.filter(Case.is_simulated.is_(False))
    invs = inv_q.order_by(InvestigationResult.started_at.desc()).limit(8).all()
    suspicious_events = 0
    latest_by_case: dict[Any, InvestigationResult] = {}
    for inv in inv_q.filter(InvestigationResult.status == "completed", InvestigationResult.started_at >= since):
        if inv.case_id not in latest_by_case or inv.started_at > latest_by_case[inv.case_id].started_at:
            latest_by_case[inv.case_id] = inv
    flagged_ids: set[str] = set()
    for inv in latest_by_case.values():
        for d in (inv.auth_analysis or {}).get("detections", []):
            if d["classification"] in suspicious_classes:
                flagged_ids.update(d.get("event_ids", []))
    suspicious_events = len(flagged_ids)

    top_ips = (auth_q.filter(AuthenticationEvent.outcome.in_(("failure", "invalid_user")))
               .with_entities(AuthenticationEvent.src_ip, func.count().label("n"))
               .group_by(AuthenticationEvent.src_ip).order_by(func.count().desc()).limit(8).all())
    top_users = (auth_q.filter(AuthenticationEvent.outcome.in_(("failure", "invalid_user")))
                 .with_entities(AuthenticationEvent.username, func.count().label("n"))
                 .group_by(AuthenticationEvent.username).order_by(func.count().desc()).limit(8).all())
    case_status = dict(case_q.with_entities(Case.status, func.count()).group_by(Case.status).all())

    # Operational metrics: how fast the SOC triages and closes.
    triage = [(i.completed_at - i.case.created_at).total_seconds() for i in latest_by_case.values() if i.completed_at]
    closed = case_q.filter(Case.closed_at.isnot(None), Case.closed_at >= since).all()
    close_times = [(c.closed_at - c.created_at).total_seconds() for c in closed]
    sla = {
        "mean_triage_seconds": round(sum(triage) / len(triage)) if triage else None,
        "mean_close_seconds": round(sum(close_times) / len(close_times)) if close_times else None,
        "auto_cases": case_q.filter(Case.created_by_id.is_(None), Case.created_at >= since).count(),
        "closed_cases": len(closed),
    }
    return {
        "window_hours": hours,
        "sla": sla,
        "total_alerts": alerts_q.count(),
        "critical_alerts": sev.get("critical", 0),
        "high_alerts": sev.get("high", 0),
        "failed_logins": outcomes.get("failure", 0) + outcomes.get("invalid_user", 0),
        "successful_logins": outcomes.get("success", 0),
        "suspicious_auth_events": suspicious_events,
        "open_cases": sum(v for k, v in case_status.items() if k != "closed"),
        "case_status": case_status,
        "severity_distribution": [{"severity": s, "count": sev.get(s, 0)} for s in ("low", "medium", "high", "critical")],
        "auth_trend": list(buckets.values()),
        "trend_bucket": "hour" if bucket_hours == 1 else "day",
        "top_source_ips": [{"src_ip": ip or "unknown", "failures": n} for ip, n in top_ips],
        "top_accounts": [{"username": u or "unknown", "failures": n} for u, n in top_users],
        "recent_investigations": [{
            "id": str(i.id), "case_id": str(i.case_id), "case_number": i.case.case_number, "case_title": i.case.title,
            "status": i.status, "risk_score": i.risk_score, "risk_level": i.risk_level,
            "analysis_mode": i.analysis_mode, "classification": (i.auth_analysis or {}).get("classification"),
            "started_at": i.started_at.isoformat()} for i in invs],
        "data_provenance": {
            "simulated_alerts": alerts_q.filter(Alert.is_simulated.is_(True)).count(),
            "real_alerts": alerts_q.filter(Alert.is_simulated.is_(False)).count(),
        },
    }


# ---------------------------------------------------------------- MITRE
@router.get("/mitre/status")
def mitre_status(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return mitre_service.dataset_status(db)


@router.get("/mitre/techniques")
def mitre_techniques(q: str | None = None, tactic: str | None = None, limit: int = Query(50, le=1000),
                     db: Session = Depends(get_db), _: User = Depends(current_user)):
    query = db.query(MITRETechnique).filter(MITRETechnique.deprecated.is_(False))
    if q:
        like = f"%{q}%"
        query = query.filter(or_(MITRETechnique.technique_id.ilike(like), MITRETechnique.name.ilike(like)))
    rows = query.order_by(MITRETechnique.technique_id).limit(2000 if tactic else limit).all()
    if tactic:
        rows = [r for r in rows if tactic in r.tactics][:limit]
    return [{"technique_id": r.technique_id, "name": r.name, "tactics": r.tactics, "url": r.url,
             "is_subtechnique": r.is_subtechnique} for r in rows]


@router.get("/mitre/techniques/{tid}")
def mitre_technique(tid: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    t = mitre_service.get_technique(db, tid.upper())
    if not t:
        raise HTTPException(404, "Technique not found in the loaded ATT&CK dataset")
    return {"technique_id": t.technique_id, "name": t.name, "tactics": t.tactics, "description": t.description,
            "detection": t.detection, "platforms": t.platforms, "url": t.url, "version": t.version,
            "is_subtechnique": t.is_subtechnique}


# ---------------------------------------------------------------- settings
@router.get("/settings")
def get_settings_view(db: Session = Depends(get_db), _: User = Depends(current_user)):
    s = get_settings()
    db_url = s.database_url
    if "@" in db_url:  # mask credentials
        scheme, rest = db_url.split("://", 1)
        db_url = f"{scheme}://****:****@{rest.split('@', 1)[1]}"
    return {
        "settings": public_settings(db),
        "infrastructure": {"database_url": db_url, "redis_url": s.redis_url.split("@")[-1],
                           "chroma_path": str(s.chroma_dir), "environment": s.environment},
        "threat_intel": provider_status(get_config(db)),
    }


class SettingsUpdate(BaseModel):
    values: dict[str, Any]


@router.put("/settings")
def put_settings(body: SettingsUpdate, db: Session = Depends(get_db),
                 user: User = Depends(require_roles("admin", "security_engineer"))):
    try:
        changed = update_settings(db, body.values)
    except (ValueError, TypeError) as exc:
        raise HTTPException(422, str(exc)) from exc
    if any(k.startswith("wazuh.") for k in changed):
        set_wazuh_status({"connected": False, "note": "Configuration changed; not yet verified"})
    audit(db, user, "settings.updated", "settings", None,
          {"keys": changed, "secrets_changed": [k for k in changed if DEFS[k].kind == "secret"]})
    return {"changed": changed, "settings": public_settings(db)}


@router.post("/settings/test/{component}")
def test_component(component: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    cfg = get_config(db)
    if component == "database":
        result = check_database()
    elif component == "redis":
        result = get_cache().status()
    elif component == "ollama":
        result = OllamaClient.from_config(cfg).health()
    elif component == "wazuh":
        client = WazuhClient(cfg)
        result = client.test_connection() if (client.api_configured or client.indexer_configured) else {
            "configured": False, "connected": False, "message": "Wazuh is not configured"}
        set_wazuh_status(result)
    elif component == "threat_intel":
        result = {"providers": provider_status(cfg)}
    elif component == "mitre":
        result = mitre_service.dataset_status(db)
    else:
        raise HTTPException(404, "Unknown component")
    audit(db, user, "settings.tested", "integration", component, {"result": str(result)[:300]})
    return result


@router.get("/settings/ollama/models")
def ollama_models(db: Session = Depends(get_db), _: User = Depends(current_user)):
    try:
        return OllamaClient.from_config(get_config(db)).list_models()
    except Exception as exc:
        raise HTTPException(503, f"Ollama unavailable: {exc}") from exc


# ---------------------------------------------------------------- audit
@router.get("/audit-logs")
def audit_logs(action: str | None = None, actor: str | None = None, entity_id: str | None = None,
               limit: int = Query(200, le=1000), db: Session = Depends(get_db),
               _: User = Depends(require_roles("admin", "soc_manager", "security_engineer"))):
    q = db.query(AuditLog)
    if action:
        q = q.filter(AuditLog.action.ilike(f"%{action}%"))
    if actor:
        q = q.filter(AuditLog.actor_email.ilike(f"%{actor}%"))
    if entity_id:
        q = q.filter(AuditLog.entity_id == entity_id)
    return [audit_out(a) for a in q.order_by(AuditLog.created_at.desc()).limit(limit)]


_ = parse_uuid
