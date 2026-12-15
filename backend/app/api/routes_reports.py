from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import current_user, parse_uuid
from app.api.serializers import report_out
from app.core.database import get_db
from app.models import Case, InvestigationReport, User
from app.services import report_export
from app.services.audit import audit
from app.services.settings_service import get_config

router = APIRouter(tags=["reports"])


def _report(db: Session, report_id: str) -> InvestigationReport:
    r = db.get(InvestigationReport, parse_uuid(report_id))
    if not r:
        raise HTTPException(404, "Report not found")
    return r


@router.get("/reports")
def list_reports(case_id: str | None = None, limit: int = Query(100, le=500), db: Session = Depends(get_db),
                 _: User = Depends(current_user)):
    q = db.query(InvestigationReport).join(Case)
    if not get_config(db).get("app.demo_mode"):
        q = q.filter(Case.is_simulated.is_(False))
    if case_id:
        q = q.filter(InvestigationReport.case_id == parse_uuid(case_id))
    return [report_out(r, content=False) for r in q.order_by(InvestigationReport.created_at.desc()).limit(limit)]


@router.get("/reports/{report_id}")
def get_report(report_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    return report_out(_report(db, report_id))


@router.get("/reports/{report_id}/export")
def export_report(report_id: str, format: str = Query("pdf", pattern="^(pdf|docx)$"), db: Session = Depends(get_db),
                  user: User = Depends(current_user)):
    r = _report(db, report_id)
    status = r.case.status if r.case else "unknown"
    name = f"{r.content.get('case_number', 'report')}_v{r.version}"
    if format == "pdf":
        data, media = report_export.to_pdf(r.content, status), "application/pdf"
    else:
        data = report_export.to_docx(r.content, status)
        media = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    audit(db, user, "report.exported", "report", r.id, {"format": format})
    return Response(data, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{name}.{format}"'})


class ReviewBody(BaseModel):
    status: str  # approved | changes_requested | reviewed
    comment: str = ""


@router.post("/reports/{report_id}/review")
def review_report(report_id: str, body: ReviewBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if body.status not in ("approved", "changes_requested", "reviewed"):
        raise HTTPException(422, "Invalid review status")
    r = _report(db, report_id)
    r.review_status, r.reviewed_by_id = body.status, user.id
    content = dict(r.content)
    content["analyst_review"] = {**content.get("analyst_review", {}), "status": body.status,
                                 "reviewer": user.full_name, "comment": body.comment}
    r.content = content
    db.commit()
    audit(db, user, "report.reviewed", "case", r.case_id, {"report_id": str(r.id), "status": body.status,
                                                           "comment": body.comment})
    return report_out(r)
