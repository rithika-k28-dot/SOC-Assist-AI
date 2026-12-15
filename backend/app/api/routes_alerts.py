from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.agents import runner
from app.api.deps import current_user, parse_uuid
from app.api.serializers import alert_out, case_out, investigation_out
from app.core.database import get_db
from app.integrations.wazuh import WazuhClient, WazuhError
from app.models import Alert, AuthenticationEvent, User
from app.services import case_service
from app.services.alert_ingestion import parse_upload, store_alerts_ex
from app.services.audit import audit
from app.services.auth_detection import Thresholds, analyze
from app.services.cache_status import set_wazuh_status, get_wazuh_status
from app.services.demo_data import load_demo_alerts
from app.services.live_worker import after_ingest
from app.services.settings_service import get_config

router = APIRouter(tags=["alerts"])
MAX_UPLOAD = 20 * 1024 * 1024


@router.get("/alerts")
def list_alerts(
    q: str | None = None,
    severity: list[str] | None = Query(None),
    source: str | None = None,
    status: str | None = None,
    auth_only: bool = False,
    src_ip: str | None = None,
    hours: int | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    query = db.query(Alert)
    if not get_config(db).get("app.demo_mode"):
        query = query.filter(Alert.is_simulated.is_(False))
    if q:
        like = f"%{q}%"
        query = query.filter(or_(Alert.rule_description.ilike(like), Alert.full_log.ilike(like),
                                 Alert.src_ip.ilike(like), Alert.dst_user.ilike(like), Alert.agent_name.ilike(like),
                                 Alert.rule_id.ilike(like)))
    if severity:
        query = query.filter(Alert.severity.in_(severity))
    if source:
        query = query.filter(Alert.source == source)
    if status:
        query = query.filter(Alert.status == status)
    if auth_only:
        query = query.filter(Alert.is_auth_related.is_(True))
    if src_ip:
        query = query.filter(Alert.src_ip == src_ip)
    if hours:
        query = query.filter(Alert.event_time >= datetime.now(timezone.utc) - timedelta(hours=hours))
    total = query.count()
    items = query.order_by(Alert.event_time.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"total": total, "page": page, "page_size": page_size, "items": [alert_out(a) for a in items]}


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    a = db.get(Alert, parse_uuid(alert_id))
    if not a:
        raise HTTPException(404, "Alert not found")
    return alert_out(a, raw=True)


@router.post("/alerts/{alert_id}/investigate")
def investigate_alert(alert_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    a = db.get(Alert, parse_uuid(alert_id))
    if not a:
        raise HTTPException(404, "Alert not found")
    case = case_service.case_for_alert(db, a, user)
    if case.status == "closed":
        raise HTTPException(409, f"Alert belongs to closed case {case.case_number}; reopen it first")
    inv = case_service.start_investigation(db, case, user, alert_id=a.id)
    if inv.status == "queued":
        runner.submit(str(inv.id))
    return {"case": case_out(case), "investigation": investigation_out(inv, full=False)}


@router.post("/alerts/upload")
async def upload_logs(file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    data = await file.read()
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "File too large (max 20 MB)")
    try:
        docs = parse_upload(data, file.filename or "upload")
    except Exception as exc:
        raise HTTPException(422, f"Could not parse file: {exc}") from exc
    if not docs:
        raise HTTPException(422, "No Wazuh alerts or recognisable authentication log lines found in the file")
    result, new_alerts = store_alerts_ex(db, docs, source="upload")
    after_ingest(db, new_alerts)
    audit(db, user, "alerts.uploaded", "alert", None, {"filename": file.filename, **result})
    return result


class DemoLoad(BaseModel):
    replace: bool = True


@router.post("/alerts/demo/load")
def load_demo(body: DemoLoad, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if not get_config(db).get("app.demo_mode"):
        raise HTTPException(409, "Demo mode is disabled in Settings")
    try:
        result = load_demo_alerts(db, replace=body.replace)
    except FileNotFoundError as exc:
        raise HTTPException(500, str(exc)) from exc
    audit(db, user, "alerts.demo_loaded", "alert", None, result)
    return result


# ---------------------------------------------------------------- SIEM
@router.get("/siem/status")
def siem_status(db: Session = Depends(get_db), _: User = Depends(current_user)):
    cfg = get_config(db)
    client = WazuhClient(cfg)
    last = get_wazuh_status()
    return {
        "configured": client.api_configured or client.indexer_configured,
        "api_configured": client.api_configured,
        "indexer_configured": client.indexer_configured,
        "demo_mode": bool(cfg.get("app.demo_mode")),
        "last_check": last,
        "connected": bool(last and last.get("connected")),
        "counts": {
            "wazuh": db.query(Alert).filter_by(source="wazuh").count(),
            "upload": db.query(Alert).filter_by(source="upload").count(),
            "syslog": db.query(Alert).filter_by(source="syslog").count(),
            "demo": db.query(Alert).filter_by(source="demo").count(),
        },
    }


@router.post("/siem/test")
def siem_test(db: Session = Depends(get_db), user: User = Depends(current_user)):
    client = WazuhClient(get_config(db))
    if not (client.api_configured or client.indexer_configured):
        result = {"configured": False, "connected": False,
                  "message": "Wazuh is not configured. Add the API / indexer URL and credentials in Settings."}
    else:
        result = client.test_connection()
    set_wazuh_status(result)
    audit(db, user, "siem.tested", "integration", "wazuh", {"connected": result.get("connected")})
    return result


class SyncRequest(BaseModel):
    hours: int = Field(24, ge=1, le=24 * 30)
    auth_only: bool = True
    min_level: int = Field(0, ge=0, le=16)
    limit: int = Field(2000, ge=1, le=20000)


@router.post("/siem/sync")
def siem_sync(body: SyncRequest, db: Session = Depends(get_db), user: User = Depends(current_user)):
    client = WazuhClient(get_config(db))
    if not client.indexer_configured:
        raise HTTPException(409, "Wazuh indexer is not configured; cannot synchronise alerts. "
                                 "Use demo mode or upload logs instead.")
    try:
        docs = client.fetch_alerts(hours=body.hours, auth_only=body.auth_only, min_level=body.min_level,
                                   limit=body.limit)
    except (WazuhError, Exception) as exc:
        set_wazuh_status({"connected": False, "error": str(exc)[:300],
                          "checked_at": datetime.now(timezone.utc).isoformat()})
        raise HTTPException(502, f"Wazuh sync failed: {exc}") from exc
    result, new_alerts = store_alerts_ex(db, docs, source="wazuh")
    after_ingest(db, new_alerts)
    set_wazuh_status({"connected": True, "checked_at": datetime.now(timezone.utc).isoformat(),
                      "last_sync": result})
    audit(db, user, "siem.synced", "integration", "wazuh", {**result, "hours": body.hours})
    return result


# ---------------------------------------------------------------- authentication analysis
@router.get("/auth-events")
def list_auth_events(src_ip: str | None = None, username: str | None = None, outcome: str | None = None,
                     hours: int = 24, limit: int = Query(200, le=2000), db: Session = Depends(get_db),
                     _: User = Depends(current_user)):
    q = db.query(AuthenticationEvent).filter(
        AuthenticationEvent.event_time >= datetime.now(timezone.utc) - timedelta(hours=hours))
    if not get_config(db).get("app.demo_mode"):
        q = q.filter(AuthenticationEvent.is_simulated.is_(False))
    if src_ip:
        q = q.filter(AuthenticationEvent.src_ip == src_ip)
    if username:
        q = q.filter(AuthenticationEvent.username == username)
    if outcome:
        q = q.filter(AuthenticationEvent.outcome == outcome)
    return [{"id": str(e.id), "alert_id": str(e.alert_id), "event_time": e.event_time.isoformat(),
             "outcome": e.outcome, "src_ip": e.src_ip, "username": e.username, "target_system": e.target_system,
             "service": e.service, "message": e.message, "is_simulated": e.is_simulated}
            for e in q.order_by(AuthenticationEvent.event_time.desc()).limit(limit)]


class AnalysisRequest(BaseModel):
    hours: int = Field(24, ge=1, le=24 * 30)
    src_ip: str | None = None


@router.post("/auth-analysis/run")
def run_auth_analysis(body: AnalysisRequest, db: Session = Depends(get_db), _: User = Depends(current_user)):
    q = db.query(AuthenticationEvent).filter(
        AuthenticationEvent.event_time >= datetime.now(timezone.utc) - timedelta(hours=body.hours))
    if not get_config(db).get("app.demo_mode"):
        q = q.filter(AuthenticationEvent.is_simulated.is_(False))
    if body.src_ip:
        q = q.filter(AuthenticationEvent.src_ip == body.src_ip)
    events = [{"id": str(e.id), "event_time": e.event_time, "outcome": e.outcome, "src_ip": e.src_ip,
               "username": e.username, "target_system": e.target_system, "service": e.service, "message": e.message}
              for e in q.order_by(AuthenticationEvent.event_time).limit(20000)]
    result = analyze(events, Thresholds.from_config(get_config(db)))
    result["timeline"] = result["timeline"][-300:]
    return result
