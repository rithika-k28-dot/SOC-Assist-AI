"""Case management: creation, assignment, status workflow, escalation, closure."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import Alert, Case, CaseNote, InvestigationResult, User
from app.services.audit import audit

ESCALATION_PATH = {"tier1": "tier2", "tier2": "manager", "manager": "manager"}
DISPOSITIONS = ("true_positive", "false_positive", "benign_true_positive", "inconclusive", "confirmed_compromise",
                "duplicate")
SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class CaseError(ValueError):
    pass


def next_case_number(db: Session) -> str:
    year = datetime.now(timezone.utc).year
    prefix = f"SOC-{year}-"
    last = db.query(func.max(Case.case_number)).filter(Case.case_number.like(f"{prefix}%")).scalar()
    n = int(last.rsplit("-", 1)[1]) + 1 if last else 1
    return f"{prefix}{n:05d}"


def create_case(db: Session, *, title: str, description: str = "", severity: str = "medium",
                actor: User | None, alert_ids: list[uuid.UUID] | None = None,
                assignee_id: uuid.UUID | None = None) -> Case:
    alerts = db.query(Alert).filter(Alert.id.in_(alert_ids)).all() if alert_ids else []
    if alerts:
        top = max((a.severity for a in alerts), key=lambda s: SEV_RANK[s])
        if SEV_RANK[top] > SEV_RANK[severity]:
            severity = top
    for attempt in range(5):
        case = Case(case_number=next_case_number(db), title=title, description=description, severity=severity,
                    created_by_id=actor.id if actor else None, assignee_id=assignee_id,
                    primary_alert_id=alerts[0].id if alerts else None,
                    is_simulated=any(a.is_simulated for a in alerts))
        db.add(case)
        try:
            db.flush()
            break
        except IntegrityError:
            db.rollback()
    else:
        raise CaseError("Could not allocate a case number")
    for a in alerts:
        a.case_id = case.id
    db.add(CaseNote(case_id=case.id, author_id=actor.id if actor else None, note_type="system",
                    content=f"Case created with {len(alerts)} linked alert(s)."))
    db.commit()
    audit(db, actor, "case.created", "case", case.id, {"case_number": case.case_number, "alerts": len(alerts)})
    return case


def case_for_alert(db: Session, alert: Alert, actor: User | None) -> Case:
    """Return the alert's case, or create one that also links related open alerts from the same source IP."""
    if alert.case_id:
        return db.get(Case, alert.case_id)
    who = alert.dst_user or alert.src_user
    title = (alert.rule_description or "Security alert").rstrip(". ")
    if alert.src_ip:
        title += f" from {alert.src_ip}"
    if who:
        title += f" against '{who}'"
    if alert.agent_name:
        title += f" on {alert.agent_name}"
    ids = [alert.id]
    if alert.src_ip:
        ids += [r.id for r in db.query(Alert.id).filter(Alert.src_ip == alert.src_ip, Alert.case_id.is_(None),
                                                        Alert.id != alert.id).limit(500)]
    return create_case(db, title=title[:480], description=f"Created from alert {alert.rule_id}: {alert.full_log[:500]}",
                       severity=alert.severity, actor=actor, alert_ids=ids,
                       assignee_id=actor.id if actor else None)


def start_investigation(db: Session, case: Case, actor: User | None, alert_id: uuid.UUID | None = None) -> InvestigationResult:
    running = db.query(InvestigationResult).filter(InvestigationResult.case_id == case.id,
                                                   InvestigationResult.status.in_(("queued", "running"))).first()
    if running:
        return running
    inv = InvestigationResult(case_id=case.id, alert_id=alert_id or case.primary_alert_id, status="queued",
                              triggered_by_id=actor.id if actor else None)
    db.add(inv)
    db.commit()
    audit(db, actor, "investigation.started", "case", case.id, {"investigation_id": str(inv.id)})
    return inv


def _note(db: Session, case: Case, actor: User | None, note_type: str, content: str) -> None:
    db.add(CaseNote(case_id=case.id, author_id=actor.id if actor else None, note_type=note_type, content=content))


def update_case(db: Session, case: Case, actor: User, data: dict[str, Any]) -> Case:
    changes = {}
    for field in ("title", "description", "severity"):
        if field in data and data[field] is not None and getattr(case, field) != data[field]:
            changes[field] = [getattr(case, field), data[field]]
            setattr(case, field, data[field])
    db.commit()
    if changes:
        audit(db, actor, "case.updated", "case", case.id, {"changes": changes})
    return case


def assign(db: Session, case: Case, actor: User, assignee: User | None) -> Case:
    old = case.assignee.email if case.assignee else None
    case.assignee = assignee
    _note(db, case, actor, "assignment", f"Assigned to {assignee.full_name if assignee else 'nobody'}.")
    db.commit()
    audit(db, actor, "case.assigned", "case", case.id, {"from": old, "to": assignee.email if assignee else None})
    return case


ALLOWED = {
    "open": {"in_progress", "pending_review", "awaiting_info", "escalated", "closed"},
    "in_progress": {"open", "pending_review", "awaiting_info", "escalated", "closed"},
    "pending_review": {"in_progress", "awaiting_info", "escalated", "closed"},
    "awaiting_info": {"in_progress", "pending_review", "escalated", "closed"},
    "escalated": {"in_progress", "pending_review", "awaiting_info", "closed"},
    "closed": {"open"},
}


def set_status(db: Session, case: Case, actor: User, status: str, comment: str = "") -> Case:
    if status == case.status:
        return case
    if status not in ALLOWED.get(case.status, set()):
        raise CaseError(f"Cannot move case from '{case.status}' to '{status}'")
    if status == "closed":
        raise CaseError("Use the close action (a disposition is required)")
    old = case.status
    case.status = status
    if old == "closed":
        case.closed_at, case.disposition = None, None
    _note(db, case, actor, "status", f"Status changed {old} -> {status}." + (f" {comment}" if comment else ""))
    db.commit()
    audit(db, actor, "case.status_changed", "case", case.id, {"from": old, "to": status, "comment": comment})
    return case


def escalate(db: Session, case: Case, actor: User, reason: str, assignee: User | None = None) -> Case:
    if case.status == "closed":
        raise CaseError("Closed cases cannot be escalated; reopen first")
    old_tier = case.escalation_tier
    case.escalation_tier = ESCALATION_PATH.get(old_tier, "tier2")
    case.status = "escalated"
    if assignee:
        case.assignee = assignee
    _note(db, case, actor, "escalation",
          f"Escalated {old_tier} -> {case.escalation_tier}"
          + (f" and assigned to {assignee.full_name}" if assignee else "") + f". Reason: {reason}")
    db.commit()
    audit(db, actor, "case.escalated", "case", case.id,
          {"from_tier": old_tier, "to_tier": case.escalation_tier, "reason": reason,
           "assignee": assignee.email if assignee else None})
    return case


def request_info(db: Session, case: Case, actor: User, request: str) -> Case:
    if case.status == "closed":
        raise CaseError("Closed cases cannot request more information; reopen first")
    case.status = "awaiting_info"
    _note(db, case, actor, "request_info", f"More information requested: {request}")
    db.commit()
    audit(db, actor, "case.info_requested", "case", case.id, {"request": request})
    return case


def close(db: Session, case: Case, actor: User, disposition: str, summary: str) -> Case:
    if disposition not in DISPOSITIONS:
        raise CaseError(f"Invalid disposition; choose one of {', '.join(DISPOSITIONS)}")
    if not summary.strip():
        raise CaseError("A closure summary is required")
    case.status, case.disposition = "closed", disposition
    case.closed_at = datetime.now(timezone.utc)
    for a in case.alerts:
        a.status = "closed"
    _note(db, case, actor, "closure", f"Closed as {disposition}. {summary}")
    for rep in case.reports:
        if rep.review_status == "pending_review":
            rep.review_status, rep.reviewed_by_id = "reviewed", actor.id
    db.commit()
    audit(db, actor, "case.closed", "case", case.id, {"disposition": disposition, "summary": summary})
    return case


def reopen(db: Session, case: Case, actor: User, reason: str) -> Case:
    if case.status != "closed":
        raise CaseError("Only closed cases can be reopened")
    case.status, case.closed_at, case.disposition = "open", None, None
    _note(db, case, actor, "status", f"Case reopened. Reason: {reason}")
    db.commit()
    audit(db, actor, "case.reopened", "case", case.id, {"reason": reason})
    return case


def add_note(db: Session, case: Case, actor: User, content: str) -> CaseNote:
    note = CaseNote(case_id=case.id, author_id=actor.id, note_type="note", content=content)
    db.add(note)
    db.commit()
    audit(db, actor, "case.note_added", "case", case.id, {"note_id": str(note.id)})
    return note
