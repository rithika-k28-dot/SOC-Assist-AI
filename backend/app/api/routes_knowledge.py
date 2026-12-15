from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import current_user, parse_uuid
from app.api.serializers import kdoc_out
from app.core.database import SessionLocal, get_db
from app.models import KnowledgeDocument, User
from app.services import rag_service
from app.services.audit import audit

router = APIRouter(prefix="/knowledge", tags=["knowledge"])
ALLOWED = {".pdf": "pdf", ".txt": "txt", ".md": "md", ".markdown": "md"}
CATEGORIES = ("playbook", "investigation_guide", "threat_report", "mitre", "policy", "general")
MAX_SIZE = 25 * 1024 * 1024


def _index_bg(doc_id) -> None:
    db = SessionLocal()
    try:
        rag_service.index_document(db, doc_id)
    finally:
        db.close()


@router.get("/documents")
def list_documents(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return [kdoc_out(d) for d in db.query(KnowledgeDocument).order_by(KnowledgeDocument.created_at.desc())]


@router.post("/documents", status_code=201)
async def upload_document(file: UploadFile = File(...), category: str = Form("general"), title: str = Form(""),
                          db: Session = Depends(get_db), user: User = Depends(current_user)):
    from app.agents.runner import background

    ext = Path(file.filename or "").suffix.lower()
    if ext not in ALLOWED:
        raise HTTPException(415, "Only PDF, TXT and Markdown files are supported")
    if category not in CATEGORIES:
        raise HTTPException(422, f"Category must be one of {CATEGORIES}")
    data = await file.read()
    if not data:
        raise HTTPException(422, "Empty file")
    if len(data) > MAX_SIZE:
        raise HTTPException(413, "File too large (max 25 MB)")
    doc, created = rag_service.register_document(
        db, title=title.strip() or Path(file.filename).stem.replace("_", " "), filename=file.filename,
        data=data, doc_type=ALLOWED[ext], category=category, source="upload", uploaded_by_id=user.id)
    if not created:
        raise HTTPException(409, f"This document is already in the knowledge base ('{doc.title}')")
    audit(db, user, "knowledge.uploaded", "knowledge_document", doc.id, {"filename": doc.filename})
    background.submit(_index_bg, doc.id)
    return kdoc_out(doc)


@router.post("/documents/{doc_id}/reindex")
def reindex(doc_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    from app.agents.runner import background

    doc = db.get(KnowledgeDocument, parse_uuid(doc_id))
    if not doc:
        raise HTTPException(404, "Document not found")
    doc.status = "pending"
    db.commit()
    background.submit(_index_bg, doc.id)
    audit(db, user, "knowledge.reindexed", "knowledge_document", doc.id)
    return kdoc_out(doc)


@router.delete("/documents/{doc_id}", status_code=204)
def delete_document(doc_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    doc = db.get(KnowledgeDocument, parse_uuid(doc_id))
    if not doc:
        raise HTTPException(404, "Document not found")
    rag_service.delete_document_vectors(doc)
    if doc.storage_path and doc.source == "upload":
        Path(doc.storage_path).unlink(missing_ok=True)
    audit(db, user, "knowledge.deleted", "knowledge_document", doc.id, {"filename": doc.filename}, commit=False)
    db.delete(doc)
    db.commit()


class SearchBody(BaseModel):
    query: str = Field(min_length=2, max_length=1000)
    k: int = Field(5, ge=1, le=20)
    category: str | None = None


@router.post("/search")
def search(body: SearchBody, db: Session = Depends(get_db), _: User = Depends(current_user)):
    try:
        return {"query": body.query, "results": rag_service.search(db, body.query, body.k, body.category or None)}
    except Exception as exc:
        raise HTTPException(503, f"Semantic search unavailable: {exc}") from exc


@router.get("/stats")
def kb_stats(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return rag_service.stats(db)
