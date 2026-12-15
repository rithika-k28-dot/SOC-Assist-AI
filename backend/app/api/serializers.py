from __future__ import annotations

from typing import Any

from app.models import (
    Alert,
    AuditLog,
    Case,
    CaseNote,
    ChatMessage,
    InvestigationReport,
    InvestigationResult,
    KnowledgeDocument,
    User,
)


def _dt(v):
    return v.isoformat() if v else None


def user_out(u: User | None) -> dict[str, Any] | None:
    if u is None:
        return None
    return {"id": str(u.id), "email": u.email, "full_name": u.full_name, "role": u.role, "is_active": u.is_active}


def alert_out(a: Alert, raw: bool = False) -> dict[str, Any]:
    d = {
        "id": str(a.id), "external_id": a.external_id, "source": a.source, "rule_id": a.rule_id,
        "rule_description": a.rule_description, "rule_level": a.rule_level, "rule_groups": a.rule_groups,
        "mitre_ids": a.mitre_ids, "severity": a.severity, "agent_name": a.agent_name, "agent_ip": a.agent_ip,
        "src_ip": a.src_ip, "src_user": a.src_user, "dst_user": a.dst_user, "full_log": a.full_log,
        "event_time": _dt(a.event_time), "is_auth_related": a.is_auth_related, "is_simulated": a.is_simulated,
        "status": a.status, "case_id": str(a.case_id) if a.case_id else None, "created_at": _dt(a.created_at),
    }
    if raw:
        d["raw"] = a.raw
        d["auth_events"] = [{
            "id": str(e.id), "event_time": _dt(e.event_time), "outcome": e.outcome, "src_ip": e.src_ip,
            "src_port": e.src_port, "username": e.username, "target_system": e.target_system, "service": e.service,
            "auth_method": e.auth_method, "message": e.message} for e in a.auth_events]
    return d


def case_out(c: Case) -> dict[str, Any]:
    return {
        "id": str(c.id), "case_number": c.case_number, "title": c.title, "description": c.description,
        "status": c.status, "severity": c.severity, "risk_score": c.risk_score, "disposition": c.disposition,
        "escalation_tier": c.escalation_tier, "assignee": user_out(c.assignee), "created_by": user_out(c.created_by),
        "is_simulated": c.is_simulated, "alert_count": len(c.alerts), "created_at": _dt(c.created_at),
        "updated_at": _dt(c.updated_at), "closed_at": _dt(c.closed_at),
        "primary_alert_id": str(c.primary_alert_id) if c.primary_alert_id else None,
    }


def note_out(n: CaseNote) -> dict[str, Any]:
    return {"id": str(n.id), "note_type": n.note_type, "content": n.content, "created_at": _dt(n.created_at),
            "author": user_out(n.author)}


def investigation_out(i: InvestigationResult, full: bool = True) -> dict[str, Any]:
    d = {
        "id": str(i.id), "case_id": str(i.case_id), "status": i.status, "current_stage": i.current_stage,
        "stages": i.stages, "risk_score": i.risk_score, "risk_level": i.risk_level,
        "analysis_mode": i.analysis_mode, "llm_model": i.llm_model, "llm_error": i.llm_error, "error": i.error,
        "started_at": _dt(i.started_at), "completed_at": _dt(i.completed_at),
    }
    if full:
        d.update(auth_analysis=i.auth_analysis, iocs=i.iocs, enrichment=i.enrichment, mitre_mappings=i.mitre_mappings,
                 rag_references=i.rag_references, correlation=i.correlation, findings=i.findings,
                 risk_factors=i.risk_factors)
    return d


def report_out(r: InvestigationReport, content: bool = True) -> dict[str, Any]:
    d = {"id": str(r.id), "case_id": str(r.case_id), "investigation_id": str(r.investigation_id) if r.investigation_id else None,
         "version": r.version, "title": r.title, "generated_by": r.generated_by, "llm_model": r.llm_model,
         "review_status": r.review_status, "created_at": _dt(r.created_at),
         "case_number": r.case.case_number if r.case else None,
         "risk_score": (r.content or {}).get("risk_assessment", {}).get("score"),
         "risk_level": (r.content or {}).get("risk_assessment", {}).get("level")}
    if content:
        d["content"] = r.content
    return d


def kdoc_out(k: KnowledgeDocument) -> dict[str, Any]:
    return {"id": str(k.id), "title": k.title, "filename": k.filename, "doc_type": k.doc_type, "category": k.category,
            "source": k.source, "status": k.status, "chunk_count": k.chunk_count, "size_bytes": k.size_bytes,
            "embedding_model": k.embedding_model, "error": k.error, "created_at": _dt(k.created_at),
            "indexed_at": _dt(k.indexed_at)}


def audit_out(a: AuditLog) -> dict[str, Any]:
    return {"id": str(a.id), "actor_email": a.actor_email, "action": a.action, "entity_type": a.entity_type,
            "entity_id": a.entity_id, "details": a.details, "created_at": _dt(a.created_at)}


def chat_out(m: ChatMessage) -> dict[str, Any]:
    return {"id": str(m.id), "role": m.role, "content": m.content, "sources": m.sources, "mode": m.mode,
            "created_at": _dt(m.created_at)}
