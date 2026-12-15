"""LangGraph investigation workflow.

Alert Ingestion -> Authentication Analysis -> IOC Extraction -> Threat Intelligence
Enrichment -> MITRE Mapping -> RAG Retrieval -> Context Correlation -> LLM Analysis
-> Risk Scoring -> Report Generation -> Analyst Review
"""
from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, TypedDict

from langgraph.graph import END, START, StateGraph
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.core.events import publish
from app.integrations.threat_intel import enrich_indicator, geolocate
from app.models import (
    Alert,
    AuthenticationEvent,
    Case,
    CaseNote,
    EnrichmentResult,
    Indicator,
    InvestigationReport,
    InvestigationResult,
)
from app.services import correlation as corr
from app.services import login_context as login_ctx
from app.services import rag_service, risk_scoring
from app.services.audit import audit
from app.services.auth_detection import CLASSIFICATION_RANK, Thresholds, analyze
from app.services.investigation_analysis import build_report, rule_based_analysis, run_llm
from app.services.ioc_extraction import extract_iocs
from app.services.llm_service import LLMUnavailable
from app.services.mitre_service import map_evidence
from app.services.notifier import notify_investigation
from app.services.settings_service import get_config

log = logging.getLogger(__name__)

STAGES = [
    ("alert_ingestion", "Alert Ingestion"),
    ("authentication_analysis", "Authentication Analysis"),
    ("ioc_extraction", "IOC Extraction"),
    ("threat_intel_enrichment", "Threat Intelligence Enrichment"),
    ("login_context", "Login Context Analysis"),
    ("mitre_mapping", "MITRE ATT&CK Mapping"),
    ("rag_retrieval", "RAG Knowledge Retrieval"),
    ("context_correlation", "Context Correlation"),
    ("llm_analysis", "LLM Analysis"),
    ("risk_scoring", "Risk Scoring"),
    ("report_generation", "Report Generation"),
    ("analyst_review", "Analyst Review"),
]

SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

RAG_QUERIES = {
    "suspected_brute_force": "SSH brute force attack investigation and response playbook",
    "suspected_password_spraying": "password spraying detection and response across many accounts",
    "suspected_account_compromise": "compromised account after brute force successful login response steps",
    "suspected_user_enumeration": "invalid user login attempts account enumeration SSH",
    "observed_failed_logins": "triage of isolated failed login attempts user error",
}


class InvestigationState(TypedDict, total=False):
    investigation_id: str
    case_id: str
    cfg: dict[str, Any]
    case: dict[str, Any]
    alerts: list[dict[str, Any]]
    auth_events: list[dict[str, Any]]
    analysis: dict[str, Any]
    iocs: list[dict[str, Any]]
    enrichment: list[dict[str, Any]]
    mitre: list[dict[str, Any]]
    rag: list[dict[str, Any]]
    correlation: dict[str, Any]
    llm: Any
    mode: str
    llm_model: str | None
    llm_error: str | None
    risk: dict[str, Any]
    report_id: str


def _alert_dict(a: Alert) -> dict[str, Any]:
    return {
        "id": str(a.id), "source": a.source, "rule_id": a.rule_id, "rule_description": a.rule_description,
        "rule_level": a.rule_level, "rule_groups": a.rule_groups, "mitre_ids": a.mitre_ids, "severity": a.severity,
        "agent_name": a.agent_name, "agent_ip": a.agent_ip, "src_ip": a.src_ip, "src_user": a.src_user,
        "dst_user": a.dst_user, "full_log": a.full_log, "event_time": a.event_time.isoformat(),
        "is_simulated": a.is_simulated,
    }


def _stage(name: str) -> Callable:
    """Decorator: open a DB session, record stage progress, persist outputs."""

    def deco(fn: Callable[[Session, InvestigationState], dict[str, Any]]):
        def wrapper(state: InvestigationState) -> dict[str, Any]:
            db = SessionLocal()
            try:
                inv = db.get(InvestigationResult, uuid.UUID(state["investigation_id"]))
                stages = list(inv.stages or [])
                started = datetime.now(timezone.utc)
                stages.append({"stage": name, "status": "running", "started_at": started.isoformat()})
                inv.stages, inv.current_stage, inv.status = stages, name, "running"
                db.commit()
                t0 = time.perf_counter()
                out = fn(db, state)
                summary = out.pop("_summary", "")
                inv = db.get(InvestigationResult, uuid.UUID(state["investigation_id"]))
                stages = list(inv.stages)
                stages[-1] = {**stages[-1], "status": "completed", "summary": summary,
                              "completed_at": datetime.now(timezone.utc).isoformat(),
                              "duration_ms": int((time.perf_counter() - t0) * 1000)}
                inv.stages = stages
                db.commit()
                publish("investigation.progress", {"investigation_id": state["investigation_id"],
                                                   "case_id": state["case_id"], "stage": name, "summary": summary})
                return out
            except Exception as exc:
                db.rollback()
                inv = db.get(InvestigationResult, uuid.UUID(state["investigation_id"]))
                stages = list(inv.stages or [])
                if stages:
                    stages[-1] = {**stages[-1], "status": "failed", "summary": str(exc)[:300]}
                inv.stages = stages
                db.commit()
                raise
            finally:
                db.close()

        wrapper.__name__ = name
        return wrapper

    return deco


# ---------------------------------------------------------------- nodes
@_stage("alert_ingestion")
def alert_ingestion(db: Session, s: InvestigationState) -> dict[str, Any]:
    case = db.get(Case, uuid.UUID(s["case_id"]))
    alerts = sorted(case.alerts, key=lambda a: a.event_time)
    if not alerts:
        raise ValueError("Case has no linked alerts to investigate")
    for a in alerts:
        a.status = "investigating"
    if case.status in ("open", "awaiting_info"):
        case.status = "in_progress"
    db.commit()
    return {
        "case": {"id": str(case.id), "case_number": case.case_number, "title": case.title,
                 "severity": case.severity},
        "alerts": [_alert_dict(a) for a in alerts],
        "_summary": f"{len(alerts)} alert(s) loaded for {case.case_number}",
    }


@_stage("authentication_analysis")
def authentication_analysis(db: Session, s: InvestigationState) -> dict[str, Any]:
    cfg = s["cfg"]
    lookback = timedelta(hours=int(cfg.get("detection.lookback_hours", 24)))
    alerts = s["alerts"]
    ips = {a["src_ip"] for a in alerts if a.get("src_ip")}
    users = {a["dst_user"] for a in alerts if a.get("dst_user")}
    t_min = min(datetime.fromisoformat(a["event_time"]) for a in alerts) - lookback
    t_max = max(datetime.fromisoformat(a["event_time"]) for a in alerts) + timedelta(hours=1)
    conds = []
    if ips:
        conds.append(AuthenticationEvent.src_ip.in_(ips))
    if users:
        conds.append(AuthenticationEvent.username.in_(users))
    q = db.query(AuthenticationEvent).filter(AuthenticationEvent.event_time.between(t_min, t_max))
    q = q.filter(or_(*conds)) if conds else q.filter(
        AuthenticationEvent.alert_id.in_([uuid.UUID(a["id"]) for a in alerts]))
    rows = q.order_by(AuthenticationEvent.event_time).limit(5000).all()
    events = [{"id": str(e.id), "event_time": e.event_time if e.event_time.tzinfo else e.event_time.replace(tzinfo=timezone.utc),
               "outcome": e.outcome, "src_ip": e.src_ip, "username": e.username, "target_system": e.target_system,
               "service": e.service, "message": e.message} for e in rows]
    result = analyze(events, Thresholds.from_config(cfg))
    _save(db, s, auth_analysis=result)
    return {"analysis": result, "auth_events": events,
            "_summary": f"{len(events)} events analysed; classification: {result['classification']}; "
                        f"{len(result['detections'])} detection(s)"}


@_stage("ioc_extraction")
def ioc_extraction(db: Session, s: InvestigationState) -> dict[str, Any]:
    iocs = extract_iocs(s["alerts"], s["auth_events"])[:60]
    case_id = uuid.UUID(s["case_id"])
    for i in iocs:
        ind = db.query(Indicator).filter_by(case_id=case_id, type=i["type"], value=i["value"]).first()
        if ind:
            ind.occurrences, ind.context = i["occurrences"], i["context"]
        else:
            db.add(Indicator(case_id=case_id, type=i["type"], value=i["value"], context=i["context"],
                             occurrences=i["occurrences"]))
    db.commit()
    _save(db, s, iocs=iocs)
    counts: dict[str, int] = {}
    for i in iocs:
        counts[i["type"]] = counts.get(i["type"], 0) + 1
    return {"iocs": iocs, "_summary": ", ".join(f"{v} {k}" for k, v in counts.items()) or "no indicators"}


@_stage("threat_intel_enrichment")
def threat_intel_enrichment(db: Session, s: InvestigationState) -> dict[str, Any]:
    targets = [i for i in s["iocs"] if i["type"] in ("ip", "domain", "hash", "url")]
    # Prioritise IPs that appear in detections
    det_ips = {ip for d in s["analysis"]["detections"] for ip in str(d.get("src_ip") or "").split(", ")}
    targets.sort(key=lambda i: (i["value"] not in det_ips, -i["occurrences"]))
    out = []
    case_id = uuid.UUID(s["case_id"])
    for i in targets[:10]:
        results = enrich_indicator(i["type"], i["value"], s["cfg"])
        ind = db.query(Indicator).filter_by(case_id=case_id, type=i["type"], value=i["value"]).first()
        if ind:
            db.query(EnrichmentResult).filter_by(indicator_id=ind.id).delete()
            for r in results:
                db.add(EnrichmentResult(indicator_id=ind.id, provider=r["provider"], status=r["status"],
                                        verdict=r["verdict"], score=r["score"], summary=r["summary"],
                                        data=r["data"], is_simulated=r["is_simulated"]))
        out.append({"type": i["type"], "value": i["value"], "results": results})
    db.commit()
    _save(db, s, enrichment=out)
    statuses: dict[str, int] = {}
    for e in out:
        for r in e["results"]:
            statuses[r["status"]] = statuses.get(r["status"], 0) + 1
    return {"enrichment": out,
            "_summary": f"{len(out)} indicator(s) enriched; " + ", ".join(f"{v} {k}" for k, v in statuses.items())}


@_stage("login_context")
def login_context(db: Session, s: InvestigationState) -> dict[str, Any]:
    cfg = s["cfg"]
    simulated = any(a.get("is_simulated") for a in s["alerts"])
    ctx = login_ctx.analyze(s["auth_events"], lambda ip: geolocate(ip, cfg),
                            lambda user, before: login_ctx.history(db, user, before, simulated))
    analysis = {**s["analysis"], "context": ctx,
                "detections": s["analysis"]["detections"] + ctx["detections"]}
    if ctx["detections"] and (CLASSIFICATION_RANK["suspected_impossible_travel"]
                              > CLASSIFICATION_RANK.get(analysis["classification"], 0)):
        analysis["classification"] = "suspected_impossible_travel"
    _save(db, s, auth_analysis=analysis)
    summary = (f"{len(ctx['detections'])} impossible-travel, "
               f"{sum(1 for f in ctx['findings'] if f['type'] == 'unfamiliar_source')} unfamiliar-source, "
               f"{len(ctx['locations'])} location(s)")
    return {"analysis": analysis, "_summary": summary}


@_stage("mitre_mapping")
def mitre_mapping(db: Session, s: InvestigationState) -> dict[str, Any]:
    mapped = map_evidence(db, s["analysis"], s["alerts"], s["enrichment"])
    _save(db, s, mitre_mappings=mapped)
    return {"mitre": mapped, "_summary": ", ".join(m["technique_id"] for m in mapped) or "no techniques mapped"}


@_stage("rag_retrieval")
def rag_retrieval(db: Session, s: InvestigationState) -> dict[str, Any]:
    queries = []
    for c in {d["classification"] for d in s["analysis"]["detections"]}:
        if c in RAG_QUERIES:
            queries.append(RAG_QUERIES[c])
    for m in s["mitre"][:3]:
        queries.append(f"{m['technique_id']} {m['name']} detection and mitigation")
    if not queries:
        queries.append("authentication alert triage")
    try:
        embedder = rag_service.Embedder(s["cfg"])
        seen: dict[str, dict[str, Any]] = {}
        for q in queries:
            for r in rag_service.search(db, q, k=4, embedder=embedder):
                r["query"] = q
                if r["chunk_id"] not in seen or seen[r["chunk_id"]]["score"] < r["score"]:
                    seen[r["chunk_id"]] = r
        refs = sorted(seen.values(), key=lambda r: -r["score"])[:8]
        note = f"{len(refs)} knowledge chunks via {embedder.name}"
    except Exception as exc:
        log.exception("RAG retrieval failed")
        refs, note = [], f"retrieval failed: {str(exc)[:200]}"
    _save(db, s, rag_references=refs)
    return {"rag": refs, "_summary": note}


@_stage("context_correlation")
def context_correlation(db: Session, s: InvestigationState) -> dict[str, Any]:
    simulated = any(a.get("is_simulated") for a in s["alerts"])
    related = corr.find_related_cases(db, uuid.UUID(s["case_id"]), s["iocs"], simulated)
    c = corr.correlate(alerts=s["alerts"], analysis=s["analysis"], iocs=s["iocs"], enrichment=s["enrichment"],
                       mitre=s["mitre"], rag=s["rag"], related_cases=related)
    _save(db, s, correlation={k: c[k] for k in ("evidence", "graph", "related_cases", "data_provenance")})
    return {"correlation": c, "_summary": f"{len(c['evidence'])} evidence items, {len(c['graph']['nodes'])} graph "
                                          f"nodes, {len(related)} related case(s)"}


@_stage("llm_analysis")
def llm_analysis(db: Session, s: InvestigationState) -> dict[str, Any]:
    try:
        llm, model = run_llm(s["cfg"], s["case"], s["analysis"], s["mitre"], s["correlation"])
        mode, err = "llm", None
    except (LLMUnavailable, Exception) as exc:  # any LLM problem -> labelled fallback
        log.warning("LLM analysis unavailable, using rule-based fallback: %s", exc)
        llm = rule_based_analysis(s["case"], s["analysis"], s["mitre"], s["correlation"], s["enrichment"])
        mode, model, err = "rule_based_fallback", None, str(exc)[:500]
    _save(db, s, analysis_mode=mode, llm_model=model, llm_error=err, findings=llm.model_dump())
    return {"llm": llm, "mode": mode, "llm_model": model, "llm_error": err,
            "_summary": f"{'LLM ' + model if mode == 'llm' else 'Rule-based fallback'}: {len(llm.findings)} finding(s)"}


@_stage("risk_scoring")
def risk_scoring_node(db: Session, s: InvestigationState) -> dict[str, Any]:
    risk = risk_scoring.score(alerts=s["alerts"], analysis=s["analysis"], enrichment=s["enrichment"],
                              mitre=s["mitre"], related_cases=s["correlation"]["related_cases"])
    _save(db, s, risk_score=risk["score"], risk_level=risk["level"], risk_factors=risk["factors"])
    return {"risk": risk, "_summary": f"score {risk['score']}/100 ({risk['level']}), assessment {risk['assessment']}"}


@_stage("report_generation")
def report_generation(db: Session, s: InvestigationState) -> dict[str, Any]:
    case_id = uuid.UUID(s["case_id"])
    version = (db.query(InvestigationReport).filter_by(case_id=case_id).count()) + 1
    content = build_report(case=s["case"], llm=s["llm"], mode=s["mode"], model=s.get("llm_model"),
                           llm_error=s.get("llm_error"), analysis=s["analysis"], mitre=s["mitre"],
                           enrichment=s["enrichment"], correlation=s["correlation"], risk=s["risk"], version=version)
    rep = InvestigationReport(case_id=case_id, investigation_id=uuid.UUID(s["investigation_id"]), version=version,
                              title=content["title"], content=content, generated_by=content["generated_by"],
                              llm_model=content.get("llm_model"))
    db.add(rep)
    db.commit()
    return {"report_id": str(rep.id), "_summary": f"report v{version} ({content['generated_by']})"}


@_stage("analyst_review")
def analyst_review(db: Session, s: InvestigationState) -> dict[str, Any]:
    case = db.get(Case, uuid.UUID(s["case_id"]))
    risk = s["risk"]
    case.risk_score = risk["score"]
    if SEV_RANK[risk["level"]] > SEV_RANK.get(case.severity, 0):
        case.severity = risk["level"]
    if case.status != "closed":
        case.status = "pending_review"
    for a in case.alerts:
        a.status = "triaged"
    db.add(CaseNote(case_id=case.id, note_type="system",
                    content=f"Investigation completed ({'LLM' if s['mode'] == 'llm' else 'rule-based fallback'}). "
                            f"Risk {risk['score']}/100 ({risk['level']}). Classification: "
                            f"{s['analysis']['classification']}. Awaiting analyst review."))
    inv = db.get(InvestigationResult, uuid.UUID(s["investigation_id"]))
    inv.status, inv.current_stage, inv.completed_at = "completed", "analyst_review", datetime.now(timezone.utc)
    db.commit()
    audit(db, None, "investigation.completed", "case", case.id,
          {"investigation_id": s["investigation_id"], "report_id": s.get("report_id"), "risk_score": risk["score"],
           "mode": s["mode"]})
    publish("investigation.completed", {"case_id": s["case_id"], "case_number": s["case"]["case_number"],
                                        "title": s["case"]["title"], "risk_score": risk["score"],
                                        "risk_level": risk["level"]})
    notify_investigation(s["cfg"], s["case"], risk, s["analysis"]["classification"])
    return {"_summary": "case moved to pending review"}


def _save(db: Session, s: InvestigationState, **fields: Any) -> None:
    inv = db.get(InvestigationResult, uuid.UUID(s["investigation_id"]))
    for k, v in fields.items():
        setattr(inv, k, v)
    db.commit()


# ---------------------------------------------------------------- graph
def build_graph():
    g = StateGraph(InvestigationState)
    nodes = [alert_ingestion, authentication_analysis, ioc_extraction, threat_intel_enrichment, login_context,
             mitre_mapping,
             rag_retrieval, context_correlation, llm_analysis, risk_scoring_node, report_generation, analyst_review]
    names = [n for n, _ in STAGES]
    for name, fn in zip(names, nodes):
        g.add_node(name, fn)
    g.add_edge(START, names[0])
    for a, b in zip(names, names[1:]):
        g.add_edge(a, b)
    g.add_edge(names[-1], END)
    return g.compile()


_GRAPH = None


def run_investigation(investigation_id: str) -> None:
    """Entry point executed in a background worker thread."""
    global _GRAPH
    if _GRAPH is None:
        _GRAPH = build_graph()
    db = SessionLocal()
    try:
        inv = db.get(InvestigationResult, uuid.UUID(investigation_id))
        state: InvestigationState = {"investigation_id": investigation_id, "case_id": str(inv.case_id),
                                     "cfg": get_config(db)}
    finally:
        db.close()
    try:
        _GRAPH.invoke(state)
    except Exception as exc:
        log.exception("Investigation %s failed", investigation_id)
        db = SessionLocal()
        try:
            inv = db.get(InvestigationResult, uuid.UUID(investigation_id))
            inv.status, inv.error = "failed", str(exc)[:2000]
            inv.completed_at = datetime.now(timezone.utc)
            case = db.get(Case, inv.case_id)
            db.add(CaseNote(case_id=inv.case_id, note_type="system",
                            content=f"Investigation failed at stage '{inv.current_stage}': {str(exc)[:300]}"))
            if case and case.status == "in_progress":
                case.status = "open"
            db.commit()
            audit(db, None, "investigation.failed", "case", inv.case_id, {"error": str(exc)[:300]})
        finally:
            db.close()
