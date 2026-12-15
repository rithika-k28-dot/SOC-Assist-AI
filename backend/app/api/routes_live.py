"""Live operations API: SSE stream, Wazuh push webhook, status and data hygiene."""
from __future__ import annotations

import hmac
import secrets
import uuid
from typing import Any

import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api.deps import current_user, require_roles
from app.core.database import SessionLocal, get_db
from app.core.events import subscribe
from app.core.security import decode_access_token
from app.models import Alert, Case, User
from app.services import live_worker
from app.services.alert_ingestion import store_alerts_ex
from app.services.audit import audit
from app.services.notifier import send_webhook
from app.services.settings_service import get_config, update_settings

router = APIRouter(tags=["live"])
MAX_BATCH = 1000


def _check_token(authorization: str) -> None:
    # Separate short session: a long-lived stream must not pin a DB connection.
    db = SessionLocal()
    try:
        payload = decode_access_token(authorization.removeprefix("Bearer ").strip())
        user = db.get(User, uuid.UUID(payload["sub"]))
        if user is None or not user.is_active:
            raise HTTPException(401, "Invalid token")
    except (jwt.PyJWTError, KeyError, ValueError) as exc:
        raise HTTPException(401, "Invalid token") from exc
    finally:
        db.close()


@router.get("/stream")
async def stream(request: Request, authorization: str = Header("")):
    _check_token(authorization)

    async def events():
        yield ": connected\n\n"
        async for payload in subscribe():
            if await request.is_disconnected():
                break
            yield f"data: {payload}\n\n" if payload else ": heartbeat\n\n"

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/ingest/wazuh")
async def ingest_wazuh(request: Request, x_socassist_key: str = Header(""), db: Session = Depends(get_db)):
    """Real-time push from a Wazuh integrator (see integrations/wazuh)."""
    expected = get_config(db).get("live.ingest_token") or ""
    if not expected:
        raise HTTPException(503, "Ingest token is not configured")
    if not hmac.compare_digest(x_socassist_key, expected):
        raise HTTPException(401, "Invalid ingest key")
    body = await request.json()
    docs = body if isinstance(body, list) else [body]
    if len(docs) > MAX_BATCH or not all(isinstance(d, dict) for d in docs):
        raise HTTPException(422, f"Send a Wazuh alert object or a list of at most {MAX_BATCH}")
    result, alerts = store_alerts_ex(db, docs, source="wazuh")
    live_worker.after_ingest(db, alerts)
    return result


@router.get("/live/status")
def live_status(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return live_worker.snapshot(db, get_config(db))


@router.post("/live/ingest-token")
def rotate_ingest_token(db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "security_engineer"))):
    token = secrets.token_urlsafe(32)
    update_settings(db, {"live.ingest_token": token})
    audit(db, user, "live.ingest_token_rotated", "settings", None)
    return {"token": token, "note": "Shown once. Store it in the Wazuh integration configuration."}


@router.post("/live/test-notification")
def test_notification(db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "security_engineer"))):
    url = get_config(db).get("notify.webhook_url") or ""
    if not url:
        raise HTTPException(409, "No notification webhook is configured")
    result: dict[str, Any] = send_webhook(url, "SOCAssist test notification")
    audit(db, user, "live.notification_tested", "settings", None, result)
    return result


@router.post("/live/purge-simulated")
def purge_simulated(db: Session = Depends(get_db), user: User = Depends(require_roles("admin"))):
    """Permanently removes demo alerts and cases that contain them."""
    cases = db.query(Case).filter(Case.is_simulated.is_(True)).all()
    alerts = db.query(Alert).filter(Alert.is_simulated.is_(True)).all()
    counts = {"cases": len(cases), "alerts": len(alerts)}
    for a in alerts:
        db.delete(a)
    db.flush()
    for c in cases:
        db.delete(c)
    db.commit()
    audit(db, user, "live.simulated_data_purged", "system", None, counts)
    return counts
