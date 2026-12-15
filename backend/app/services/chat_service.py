"""AI Investigation Assistant: case-grounded Q&A with RAG retrieval."""
from __future__ import annotations

import re
from typing import Any

from sqlalchemy.orm import Session

from app.models import Case, ChatMessage, InvestigationResult, User
from app.services import rag_service
from app.services.investigation_analysis import model_chain
from app.services.llm_service import LLMUnavailable, OllamaClient
from app.services.settings_service import get_config

CHAT_SYSTEM = """You are SOCAssist AI, assisting a SOC analyst with case {case_number}.
Answer ONLY from the CASE CONTEXT and KNOWLEDGE excerpts provided. Cite evidence IDs like [E3] and knowledge IDs like [KB2].
If the context does not contain the answer, say so plainly and suggest what data would answer it.
Distinguish failed login attempts from successful logins: only say an account was accessed from an IP when the evidence shows a successful login from that IP.
Never claim a compromise is confirmed unless the case disposition says confirmed_compromise. Mention when data is SIMULATED.
Be concise and practical."""


def case_context(db: Session, case: Case) -> tuple[str, list[dict[str, Any]]]:
    inv = (db.query(InvestigationResult).filter_by(case_id=case.id, status="completed")
           .order_by(InvestigationResult.completed_at.desc()).first())
    lines = [f"Case {case.case_number}: {case.title}", f"Status: {case.status}; severity: {case.severity}; "
             f"disposition: {case.disposition or 'none'}; risk score: {case.risk_score}"]
    evidence: list[dict[str, Any]] = []
    if inv:
        lines.append(f"Engine classification: {inv.auth_analysis.get('classification')}")
        st = inv.auth_analysis.get("stats", {})
        lines.append(f"Auth stats: {st}")
        for d in inv.auth_analysis.get("detections", [])[:8]:
            lines.append(f"Detection: [{d['classification']}] {d['description']}")
        for m in inv.mitre_mappings[:6]:
            lines.append(f"MITRE: {m['technique_id']} {m['name']} ({', '.join(m['tactics'])}; {m['confidence']})")
        lines.append(f"Risk: {inv.risk_score}/100 {inv.risk_level}; factors: "
                     + "; ".join(f"{f['factor']} +{f['points']}" for f in inv.risk_factors))
        evidence = inv.correlation.get("evidence", [])
        for e in evidence[:30]:
            lines.append(f"{e['id']}{' (SIMULATED)' if e.get('simulated') else ''}: {e['description'][:300]}")
        f = inv.findings or {}
        if f.get("executive_summary"):
            lines.append(f"Report summary ({inv.analysis_mode}): {f['executive_summary'][:800]}")
        top = inv.auth_analysis.get("groups", {}).get("by_source_ip", [])[:5]
        for g in top:
            lines.append(f"Source {g['src_ip']}: {g['failures']} failures, {g['successes']} successes, "
                         f"accounts {g['usernames'][:10]}, first {g['first_seen']}, last {g['last_seen']}")
    else:
        lines.append("No completed investigation yet.")
    for n in case.notes[-8:]:
        lines.append(f"Note ({n.note_type}, {n.created_at:%Y-%m-%d %H:%M}): {n.content[:300]}")
    return "\n".join(lines), evidence


def _fallback_answer(question: str, evidence: list[dict[str, Any]], kb: list[dict[str, Any]], reason: str) -> str:
    words = {w for w in re.findall(r"[a-z0-9.]{3,}", question.lower())}
    scored = sorted(evidence, key=lambda e: -len(words & set(re.findall(r"[a-z0-9.]{3,}", e["description"].lower()))))
    hits = [e for e in scored if words & set(re.findall(r"[a-z0-9.]{3,}", e["description"].lower()))][:5]
    parts = [f"**Rule-based fallback** (LLM unavailable: {reason}). Matching case evidence:"]
    parts += [f"- [{e['id']}] {e['description']}" for e in hits] or ["- No case evidence matched the question."]
    if kb:
        parts.append("Relevant knowledge:")
        parts += [f"- [KB{i + 1}] {k['title']}{' – ' + k['section'] if k.get('section') else ''}: {k['text'][:250]}…"
                  for i, k in enumerate(kb[:3])]
    return "\n".join(parts)


def ask(db: Session, case: Case, user: User, question: str) -> ChatMessage:
    cfg = get_config(db)
    db.add(ChatMessage(case_id=case.id, user_id=user.id, role="user", content=question))
    db.commit()
    context, evidence = case_context(db, case)
    try:
        kb = rag_service.search(db, question, k=4)
    except Exception:
        kb = []
    kb_text = "\n".join(f"[KB{i + 1}] {k['title']}{' – ' + k['section'] if k.get('section') else ''}: {k['text'][:700]}"
                        for i, k in enumerate(kb)) or "none"
    history = (db.query(ChatMessage).filter_by(case_id=case.id).order_by(ChatMessage.created_at.desc()).limit(7).all())
    history = list(reversed(history))[:-1]
    sources = [{"type": "knowledge", "id": f"KB{i + 1}", "title": k["title"], "section": k.get("section"),
                "page": k.get("page"), "score": k["score"], "document_id": k["document_id"]} for i, k in enumerate(kb)]
    client = OllamaClient.from_config(cfg)
    try:
        if not cfg.get("ollama.enabled", True):
            raise LLMUnavailable("LLM disabled in settings")
        msgs = [{"role": "system", "content": CHAT_SYSTEM.format(case_number=case.case_number)},
                {"role": "system", "content": f"CASE CONTEXT\n{context}\n\nKNOWLEDGE\n{kb_text}"}]
        msgs += [{"role": m.role, "content": m.content} for m in history]
        msgs.append({"role": "user", "content": question})
        available = client.health().get("models") or []
        answer, errors = "", []
        for model in model_chain(cfg):
            if not any(a == model or a == f"{model}:latest" for a in available):
                errors.append(f"model '{model}' not pulled")
                continue
            try:
                answer = OllamaClient.from_config({**cfg, "ollama.model": model}).chat(msgs).strip()
            except LLMUnavailable as exc:
                errors.append(str(exc))
                continue
            if answer:
                break
        if not answer:
            raise LLMUnavailable("; ".join(errors) or "empty response")
        mode = "llm"
    except Exception as exc:
        answer = _fallback_answer(question, evidence, kb, str(exc)[:150])
        mode = "rule_based_fallback"
    cited = set(re.findall(r"\bE\d+\b", answer))
    sources = [{"type": "evidence", "id": e["id"], "description": e["description"][:200]}
               for e in evidence if e["id"] in cited] + sources
    msg = ChatMessage(case_id=case.id, user_id=None, role="assistant", content=answer, sources=sources, mode=mode)
    db.add(msg)
    db.commit()
    return msg
