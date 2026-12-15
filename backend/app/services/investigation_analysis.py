"""LLM investigation analysis (Ollama) with Pydantic validation and a clearly
labelled rule-based fallback. Also builds the final investigation report."""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

from pydantic import ValidationError

from app.schemas.report import InvestigationReportContent, LLMAnalysis, ReportFinding, llm_json_schema
from app.services.llm_service import LLMUnavailable, OllamaClient

log = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are SOCAssist AI, a senior SOC analyst assistant investigating authentication alerts.
Rules you must follow:
1. Use ONLY the evidence (E#) and knowledge (KB#) provided. Do not invent IPs, accounts, hosts, counts, times, threat intelligence results or techniques.
2. Cite evidence IDs (e.g. "E2") in every finding's evidence_ids. Only cite IDs that exist.
3. Never state that an account compromise is confirmed. A successful login after failures is a *suspected/possible* compromise until an analyst verifies it.
4. Treat items marked SIMULATED as demo data and say so if you rely on them.
5. If threat intelligence was not configured or not queried, say that; do not guess reputation.
6. Recommended steps must be concrete and appropriate for the evidence. List genuinely missing information.
7. Respond with JSON matching the provided schema only."""

BANNED = [
    (re.compile(r"\bconfirmed (account )?compromise\b", re.I), "suspected compromise (unconfirmed)"),
    (re.compile(r"\b(?:has been|have been|was|were|is|are) compromised\b", re.I),
     "may have been compromised (unverified)"),
]


def _sanitize(text: str) -> str:
    for pat, rep in BANNED:
        text = pat.sub(rep, text)
    return text


def build_context(case: dict[str, Any], analysis: dict[str, Any], mitre: list[dict[str, Any]],
                  correlation: dict[str, Any]) -> str:
    ev = "\n".join(
        f"{e['id']} [{e['type']}{' | SIMULATED' if e.get('simulated') else ''}] {e['description']}"
        for e in correlation["evidence"][:40])
    kb = "\n".join(
        f"{k['id']} ({k['title']}{' - ' + k['section'] if k.get('section') else ''}): {k['text'][:450]}"
        for k in correlation["knowledge"][:5])
    mm = "\n".join(
        f"- {m['technique_id']} {m['name']} (tactics: {', '.join(m['tactics'])}; confidence {m['confidence']}): "
        f"{'; '.join(m['basis'])}" for m in mitre) or "- none mapped"
    groups = analysis.get("groups", {})
    top_ips = "\n".join(
        f"- {g['src_ip']}: {g['failures']} failures, {g['successes']} successes, accounts {g['usernames'][:8]}, "
        f"targets {g['target_systems'][:5]}, max {g['max_failures_in_window']} failures/{analysis['thresholds']['window_minutes']}min"
        for g in groups.get("by_source_ip", [])[:6])
    return f"""CASE {case['case_number']}: {case['title']}
Overall engine classification: {analysis.get('classification')}
Detection thresholds: {json.dumps(analysis.get('thresholds'))}

SOURCE IP SUMMARY
{top_ips}

EVIDENCE
{ev}

MITRE ATT&CK MAPPINGS (from the official ATT&CK dataset via rule-based mapping)
{mm}

KNOWLEDGE BASE EXCERPTS
{kb or 'none retrieved'}
"""


def model_chain(cfg: dict[str, Any]) -> list[str]:
    """Primary model followed by the optional fallback model (deduplicated)."""
    chain = [cfg.get("ollama.model") or "", cfg.get("ollama.fallback_model") or ""]
    return [m for i, m in enumerate(chain) if m and m not in chain[:i]]


def citation_problem(result: LLMAnalysis, valid_ids: set[str]) -> str | None:
    """Quality gate: most findings must cite real evidence IDs and none may be invented."""
    if not valid_ids:
        return None
    cited = [f for f in result.findings if f.evidence_ids and all(i in valid_ids for i in f.evidence_ids)]
    if len(cited) * 2 < len(result.findings):
        bad = [f.title for f in result.findings if f not in cited][:5]
        return (f"{len(result.findings) - len(cited)} of {len(result.findings)} findings do not cite a valid evidence ID "
                f"({'; '.join(bad)}). Every finding must list evidence_ids chosen from: {', '.join(sorted(valid_ids))}.")
    return None


def _run_with_model(cfg: dict[str, Any], model: str, context: str,
                    valid_ids: set[str] | None = None) -> tuple[LLMAnalysis, str]:
    client = OllamaClient.from_config({**cfg, "ollama.model": model})
    health = client.health()
    if health["status"] != "connected":
        raise LLMUnavailable(f"Ollama not reachable at {client.base_url}: {health.get('error')}")
    if not health.get("model_available"):
        raise LLMUnavailable(f"Model '{model}' is not pulled in Ollama (run: ollama pull {model})")
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"{context}\n\nProduce the investigation analysis JSON now."},
    ]
    schema = llm_json_schema()
    last_err = ""
    for attempt in range(2):
        try:
            data = client.chat_json(messages, schema)
            result = LLMAnalysis.model_validate(data)
            problem = citation_problem(result, valid_ids or set())
            if problem:
                raise ValueError(f"Evidence citation check failed: {problem}")
            return result, model
        except (ValidationError, ValueError) as exc:
            last_err = str(exc)[:800]
            log.warning("%s output failed validation (attempt %s): %s", model, attempt + 1, last_err)
            messages.append({"role": "user", "content": f"Your previous output was invalid: {last_err}. "
                                                        "Return corrected JSON that matches the schema."})
    raise LLMUnavailable(f"'{model}' output failed validation twice: {last_err[:300]}")


def run_llm(cfg: dict[str, Any], case: dict[str, Any], analysis: dict[str, Any], mitre: list[dict[str, Any]],
            correlation: dict[str, Any]) -> tuple[LLMAnalysis, str]:
    """Try the primary model, then the fallback model. Raises LLMUnavailable if all fail."""
    if not cfg.get("ollama.enabled", True):
        raise LLMUnavailable("LLM analysis disabled in settings")
    context = build_context(case, analysis, mitre, correlation)
    valid_ids = {e["id"] for e in correlation.get("evidence", [])[:40]}
    errors = []
    for model in model_chain(cfg):
        try:
            return _run_with_model(cfg, model, context, valid_ids)
        except LLMUnavailable as exc:
            errors.append(str(exc))
            if "not reachable" in str(exc):
                break  # Ollama itself is down; another model will not help
    raise LLMUnavailable("; ".join(errors) or "No LLM model configured")


# ---------------------------------------------------------------- rule-based fallback
def rule_based_analysis(case: dict[str, Any], analysis: dict[str, Any], mitre: list[dict[str, Any]],
                        correlation: dict[str, Any], enrichment: list[dict[str, Any]]) -> LLMAnalysis:
    stats = analysis["stats"]
    dets = [d for d in analysis.get("detections", [])]
    det_ev = correlation.get("detection_evidence_ids", [])
    classes = {d["classification"] for d in dets}
    findings = []
    for d, eid in zip(dets, det_ev):
        findings.append({
            "title": d["classification"].replace("_", " ").capitalize() + f" from {d.get('src_ip')}",
            "detail": d["description"], "severity": d.get("severity", "medium"), "evidence_ids": [eid]})
    if not findings:
        findings.append({"title": "No suspicious authentication pattern", "detail":
                         "No authentication events exceeded detection thresholds.", "severity": "low",
                         "evidence_ids": ["E1"]})
    ti_lines = []
    for e in enrichment:
        for r in e.get("results", []):
            if r["status"] in ("success", "simulated"):
                ti_lines.append(f"{r['provider']} reports {r['verdict']} for {e['value']}"
                                + (" (simulated demo data)" if r.get("is_simulated") else ""))
    not_cfg = sorted({r["provider"] for e in enrichment for r in e.get("results", [])
                      if r["status"] == "not_configured"})
    ti_text = ("; ".join(ti_lines) if ti_lines else "No external threat intelligence results available.") + (
        f" Not configured: {', '.join(not_cfg)}." if not_cfg else "")

    steps = ["Review the authentication timeline for the source IP(s) and accounts listed in the detections."]
    remediation: list[str] = []
    missing = []
    if "suspected_account_compromise" in classes:
        steps += ["Contact the account owner to verify whether the successful login was legitimate.",
                  "Review post-authentication activity on the target system (commands, sudo usage, new SSH keys, cron jobs, new users).",
                  "Check for lateral movement from the target system to other hosts."]
        remediation += ["Reset the affected account's password and revoke active sessions/SSH keys pending verification.",
                        "Temporarily block the source IP at the perimeter firewall.",
                        "Enforce MFA and key-based SSH authentication for the affected system."]
        missing += ["Session and command history after the successful login",
                    "Confirmation from the account owner"]
    if "suspected_impossible_travel" in classes:
        steps += ["Ask the user whether they logged in from both locations, or use a VPN or travel.",
                  "Compare device and user-agent details of the two logins."]
        remediation += ["If the user did not make both logins, reset the password, revoke sessions and enforce MFA."]
        missing.append("Device / user-agent details and VPN usage for the account")
    if classes & {"suspected_brute_force", "suspected_password_spraying", "suspected_user_enumeration"}:
        steps += ["Determine whether the source IP has targeted other systems in the environment.",
                  "Check whether any targeted account has a successful login from the same source."]
        remediation += ["Block or rate-limit the source IP (e.g. firewall, fail2ban, Wazuh active response).",
                        "Disable SSH password authentication and root login where possible.",
                        "Review account lockout policy for the targeted accounts."]
    if classes == {"observed_failed_logins"} or not classes:
        steps.append("Confirm with the user that the failures were typing errors if they recur.")
        remediation.append("No immediate remediation required; continue monitoring.")
    if not_cfg:
        missing.append(f"External threat intelligence ({', '.join(not_cfg)} not configured)")
    missing.append("Network flow / firewall logs for the source IP")

    summary = (f"Rule-based analysis of {stats['total_events']} authentication events: engine classification "
               f"'{analysis['classification'].replace('_', ' ')}'. "
               + (" ".join(d["description"] for d in dets[:3]) if dets else "No suspicious activity detected."))
    return LLMAnalysis(
        executive_summary=summary[:2900],
        observed_activity=(f"{stats['failed_logins']} failed logins, {stats['invalid_user_attempts']} invalid-user attempts and "
                           f"{stats['successful_logins']} successful logins from {stats['unique_source_ips']} source IP(s) "
                           f"against {stats['unique_accounts']} account(s) on {stats['unique_target_systems']} system(s) "
                           f"between {stats['first_event']} and {stats['last_event']}."),
        findings=findings[:12],
        mitre_assessment="; ".join(f"{m['technique_id']} {m['name']} ({m['confidence']} confidence): {m['basis'][0]}"
                                   for m in mitre) or "No ATT&CK technique mapped from the evidence.",
        threat_intel_assessment=ti_text[:1900],
        assessment="likely_malicious" if classes & {"suspected_account_compromise", "suspected_impossible_travel"} else
        "suspicious" if classes - {"observed_failed_logins"} else "benign" if classes else "insufficient_evidence",
        risk_rationale="Derived from detection classifications, rule levels and enrichment results.",
        recommended_investigation_steps=steps[:12],
        recommended_remediation_actions=remediation[:12] or ["Continue monitoring."],
        missing_information=missing[:12],
    )


# ---------------------------------------------------------------- report assembly
def build_report(*, case: dict[str, Any], llm: LLMAnalysis, mode: str, model: str | None, llm_error: str | None,
                 analysis: dict[str, Any], mitre: list[dict[str, Any]], enrichment: list[dict[str, Any]],
                 correlation: dict[str, Any], risk: dict[str, Any], version: int) -> dict[str, Any]:
    valid_ids = {e["id"] for e in correlation["evidence"]}
    findings = []
    for f in llm.findings:
        ids = [i for i in f.evidence_ids if i in valid_ids]
        findings.append(ReportFinding(title=_sanitize(f.title), detail=_sanitize(f.detail), severity=f.severity,
                                      evidence_ids=ids, supported=bool(ids)))
    if mode == "llm":
        note = (f"Narrative generated by local LLM '{model}' via Ollama from the evidence below and validated with "
                "Pydantic. Evidence citations were checked; unsupported findings are flagged. Risk score is deterministic.")
    else:
        note = ("RULE-BASED FALLBACK: the LLM was unavailable"
                + (f" ({llm_error})" if llm_error else "")
                + ". This report was generated deterministically from detection rules; no AI narrative was produced.")
    prov = correlation["data_provenance"]
    if prov.get("simulated_alerts") or prov.get("simulated_threat_intel"):
        note += " Contains SIMULATED demo data – see data provenance."
    discrepancy = ""
    if mode == "llm" and llm.assessment != risk["assessment"]:
        discrepancy = (f" Note: the LLM assessed '{llm.assessment}' while the rule engine assessed "
                       f"'{risk['assessment']}'; the analyst should reconcile.")
    ti = []
    for e in enrichment:
        ti.append({"indicator": e["value"], "type": e["type"], "results": [
            {k: r.get(k) for k in ("provider", "status", "verdict", "score", "summary", "is_simulated")}
            for r in e.get("results", [])]})
    content = InvestigationReportContent(
        title=f"Investigation Report – {case['title']}",
        case_number=case["case_number"],
        generated_at=datetime.now(timezone.utc).isoformat(),
        generated_by="llm" if mode == "llm" else "rule_based_fallback",
        llm_model=model if mode == "llm" else None,
        generation_note=note,
        data_provenance=prov,
        executive_summary=_sanitize(llm.executive_summary),
        observed_authentication_activity={
            "narrative": _sanitize(llm.observed_activity),
            "classification": analysis["classification"],
            "stats": analysis["stats"],
            "detections": [{k: d.get(k) for k in ("type", "classification", "severity", "src_ip", "usernames",
                                                  "target_systems", "count", "window_start", "window_end",
                                                  "description", "confidence")} for d in analysis["detections"]],
            "top_sources": analysis["groups"]["by_source_ip"][:10],
            "thresholds": analysis["thresholds"],
        },
        findings=findings,
        mitre_mapping=[{**m, "llm_assessment": None} for m in mitre] + (
            [{"note": _sanitize(llm.mitre_assessment)}] if llm.mitre_assessment else []),
        threat_intelligence=ti + [{"note": _sanitize(llm.threat_intel_assessment)}],
        knowledge_references=[{k: r.get(k) for k in ("id", "title", "section", "page", "category", "source",
                                                      "score", "document_id", "url")} | {"excerpt": r["text"][:400]}
                              for r in correlation["knowledge"]],
        risk_assessment={"score": risk["score"], "level": risk["level"], "assessment": risk["assessment"],
                         "factors": risk["factors"], "rationale": _sanitize(llm.risk_rationale) + discrepancy},
        evidence=[{k: e[k] for k in ("id", "type", "description", "source", "timestamp", "simulated")}
                  for e in correlation["evidence"]],
        timeline=analysis["timeline"][-200:],
        related_cases=correlation["related_cases"],
        recommended_investigation_steps=[_sanitize(s) for s in llm.recommended_investigation_steps],
        recommended_remediation_actions=[_sanitize(s) for s in llm.recommended_remediation_actions],
        missing_information=[_sanitize(s) for s in llm.missing_information],
        analyst_review={"status": "pending_review", "version": version,
                        "note": "Findings are not confirmed until reviewed by an analyst."},
    )
    return content.model_dump()
