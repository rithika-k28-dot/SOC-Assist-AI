from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.agents import runner
from app.api.deps import current_user, parse_uuid
from app.api.serializers import (
    alert_out,
    audit_out,
    case_out,
    chat_out,
    investigation_out,
    note_out,
    report_out,
)
from app.core.database import get_db
from app.models import SEVERITIES, AuditLog, Case, ChatMessage, InvestigationResult, User
from app.services.settings_service import get_config
from app.services import case_service, chat_service
from app.services.case_service import CaseError

router = APIRouter(tags=["cases"])


def _case(db: Session, case_id: str) -> Case:
    c = db.get(Case, parse_uuid(case_id))
    if not c:
        raise HTTPException(404, "Case not found")
    return c


def _user(db: Session, user_id: str | None) -> User | None:
    if not user_id:
        return None
    u = db.get(User, parse_uuid(user_id))
    if not u:
        raise HTTPException(404, "Assignee not found")
    return u


def _wrap(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except CaseError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.get("/cases")
def list_cases(q: str | None = None, status: list[str] | None = Query(None), severity: list[str] | None = Query(None),
               assignee_id: str | None = None, unassigned: bool = False, page: int = Query(1, ge=1),
               page_size: int = Query(25, ge=1, le=200), db: Session = Depends(get_db),
               _: User = Depends(current_user)):
    query = db.query(Case)
    if not get_config(db).get("app.demo_mode"):
        query = query.filter(Case.is_simulated.is_(False))
    if q:
        like = f"%{q}%"
        query = query.filter(or_(Case.title.ilike(like), Case.case_number.ilike(like), Case.description.ilike(like)))
    if status:
        query = query.filter(Case.status.in_(status))
    if severity:
        query = query.filter(Case.severity.in_(severity))
    if assignee_id:
        query = query.filter(Case.assignee_id == parse_uuid(assignee_id))
    if unassigned:
        query = query.filter(Case.assignee_id.is_(None))
    total = query.count()
    items = query.order_by(Case.updated_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"total": total, "page": page, "page_size": page_size, "items": [case_out(c) for c in items]}


class CaseCreate(BaseModel):
    title: str = Field(min_length=3, max_length=480)
    description: str = ""
    severity: str = "medium"
    alert_ids: list[str] = []
    assignee_id: str | None = None


@router.post("/cases", status_code=201)
def create_case(body: CaseCreate, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if body.severity not in SEVERITIES:
        raise HTTPException(422, "Invalid severity")
    assignee = _user(db, body.assignee_id)
    c = case_service.create_case(db, title=body.title, description=body.description, severity=body.severity,
                                 actor=user, alert_ids=[parse_uuid(a) for a in body.alert_ids],
                                 assignee_id=assignee.id if assignee else None)
    return case_out(c)


@router.get("/cases/{case_id}")
def get_case(case_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    c = _case(db, case_id)
    latest = (db.query(InvestigationResult).filter_by(case_id=c.id)
              .order_by(InvestigationResult.started_at.desc()).first())
    return {
        **case_out(c),
        "alerts": [alert_out(a) for a in sorted(c.alerts, key=lambda a: a.event_time, reverse=True)[:200]],
        "indicators": [{
            "id": str(i.id), "type": i.type, "value": i.value, "context": i.context, "occurrences": i.occurrences,
            "enrichments": [{"provider": e.provider, "status": e.status, "verdict": e.verdict, "score": e.score,
                             "summary": e.summary, "is_simulated": e.is_simulated,
                             "fetched_at": e.fetched_at.isoformat()} for e in i.enrichments]}
            for i in c.indicators],
        "notes": [note_out(n) for n in c.notes],
        "investigations": [investigation_out(i, full=False) for i in reversed(c.investigations)],
        "latest_investigation": investigation_out(latest) if latest else None,
        "reports": [report_out(r, content=False) for r in reversed(c.reports)],
    }


class CaseUpdate(BaseModel):
    title: str | None = Field(None, min_length=3, max_length=480)
    description: str | None = None
    severity: str | None = None


@router.patch("/cases/{case_id}")
def update_case(case_id: str, body: CaseUpdate, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if body.severity and body.severity not in SEVERITIES:
        raise HTTPException(422, "Invalid severity")
    return case_out(case_service.update_case(db, _case(db, case_id), user, body.model_dump(exclude_none=True)))


class AssignBody(BaseModel):
    assignee_id: str | None = None


@router.post("/cases/{case_id}/assign")
def assign(case_id: str, body: AssignBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return case_out(case_service.assign(db, _case(db, case_id), user, _user(db, body.assignee_id)))


class StatusBody(BaseModel):
    status: str
    comment: str = ""


@router.post("/cases/{case_id}/status")
def set_status(case_id: str, body: StatusBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return case_out(_wrap(case_service.set_status, db, _case(db, case_id), user, body.status, body.comment))


class EscalateBody(BaseModel):
    reason: str = Field(min_length=3)
    assignee_id: str | None = None


@router.post("/cases/{case_id}/escalate")
def escalate(case_id: str, body: EscalateBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return case_out(_wrap(case_service.escalate, db, _case(db, case_id), user, body.reason, _user(db, body.assignee_id)))


class RequestInfoBody(BaseModel):
    request: str = Field(min_length=3)
    rerun: bool = False


@router.post("/cases/{case_id}/request-info")
def request_info(case_id: str, body: RequestInfoBody, db: Session = Depends(get_db),
                 user: User = Depends(current_user)):
    c = _wrap(case_service.request_info, db, _case(db, case_id), user, body.request)
    inv = None
    if body.rerun:  # "More information needed? Yes" -> loop back to IOC extraction / enrichment
        inv = case_service.start_investigation(db, c, user)
        if inv.status == "queued":
            runner.submit(str(inv.id))
    return {"case": case_out(c), "investigation": investigation_out(inv, full=False) if inv else None}


class CloseBody(BaseModel):
    disposition: str
    summary: str = Field(min_length=3)


@router.post("/cases/{case_id}/close")
def close(case_id: str, body: CloseBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return case_out(_wrap(case_service.close, db, _case(db, case_id), user, body.disposition, body.summary))


class ReasonBody(BaseModel):
    reason: str = Field(min_length=3)


@router.post("/cases/{case_id}/reopen")
def reopen(case_id: str, body: ReasonBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return case_out(_wrap(case_service.reopen, db, _case(db, case_id), user, body.reason))


class NoteBody(BaseModel):
    content: str = Field(min_length=1, max_length=10000)


@router.post("/cases/{case_id}/notes", status_code=201)
def add_note(case_id: str, body: NoteBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return note_out(case_service.add_note(db, _case(db, case_id), user, body.content))


@router.get("/cases/{case_id}/audit")
def case_audit(case_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    c = _case(db, case_id)
    rows = (db.query(AuditLog).filter(AuditLog.entity_type == "case", AuditLog.entity_id == str(c.id))
            .order_by(AuditLog.created_at.desc()).all())
    return [audit_out(r) for r in rows]


@router.post("/cases/{case_id}/investigate")
def investigate(case_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    c = _case(db, case_id)
    if c.status == "closed":
        raise HTTPException(409, "Case is closed; reopen it first")
    if not c.alerts:
        raise HTTPException(409, "Case has no linked alerts to investigate")
    inv = case_service.start_investigation(db, c, user)
    if inv.status == "queued":
        runner.submit(str(inv.id))
    return investigation_out(inv, full=False)


@router.get("/investigations/{inv_id}")
def get_investigation(inv_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    inv = db.get(InvestigationResult, parse_uuid(inv_id))
    if not inv:
        raise HTTPException(404, "Investigation not found")
    return investigation_out(inv)


@router.get("/investigations")
def list_investigations(limit: int = Query(20, le=100), db: Session = Depends(get_db), _: User = Depends(current_user)):
    q = db.query(InvestigationResult).join(Case)
    if not get_config(db).get("app.demo_mode"):
        q = q.filter(Case.is_simulated.is_(False))
    rows = q.order_by(InvestigationResult.started_at.desc()).limit(limit).all()
    return [{**investigation_out(i, full=False), "case_number": i.case.case_number, "case_title": i.case.title,
             "classification": (i.auth_analysis or {}).get("classification")} for i in rows]


# ---------------------------------------------------------------- chat
@router.get("/cases/{case_id}/chat")
def chat_history(case_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    c = _case(db, case_id)
    return [chat_out(m) for m in db.query(ChatMessage).filter_by(case_id=c.id).order_by(ChatMessage.created_at)]


class ChatBody(BaseModel):
    question: str = Field(min_length=2, max_length=4000)


@router.post("/cases/{case_id}/chat")
def chat(case_id: str, body: ChatBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return chat_out(chat_service.ask(db, _case(db, case_id), user, body.question))


@router.delete("/cases/{case_id}/chat", status_code=204)
def clear_chat(case_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    c = _case(db, case_id)
    db.query(ChatMessage).filter_by(case_id=c.id).delete()
    db.commit()


_ = uuid  # keep import for type clarity
