import pytest
from pydantic import ValidationError

from app.schemas.report import LLMAnalysis
from app.services import report_export, risk_scoring
from app.services.investigation_analysis import build_report

ANALYSIS = {
    "classification": "suspected_account_compromise",
    "thresholds": {"window_minutes": 10},
    "stats": {"total_events": 7, "failed_logins": 6, "invalid_user_attempts": 0, "successful_logins": 1,
              "unique_source_ips": 1, "unique_accounts": 1, "unique_target_systems": 1,
              "first_event": "2026-01-01T00:00:00+00:00", "last_event": "2026-01-01T00:02:00+00:00"},
    "groups": {"by_source_ip": [], "by_account": [], "by_target_system": []},
    "detections": [{"type": "failed_then_successful_login", "classification": "suspected_account_compromise",
                    "severity": "critical", "src_ip": "192.0.2.1", "usernames": ["root"], "target_systems": ["h"],
                    "count": 6, "description": "Success after 6 failures", "confidence": "high", "event_ids": []}],
    "timeline": [],
}
CORR = {"evidence": [{"id": "E1", "type": "detection", "description": "d", "source": "s", "timestamp": None,
                      "simulated": True}],
        "knowledge": [], "related_cases": [],
        "data_provenance": {"simulated_alerts": 7, "real_alerts": 0}}


def llm(**over):
    base = dict(executive_summary="The account was compromised by a brute force attack from 192.0.2.1.",
                observed_activity="Six failures then a success.",
                findings=[{"title": "Confirmed compromise of root", "detail": "root has been compromised", "severity": "critical",
                           "evidence_ids": ["E1", "E99"]},
                          {"title": "Unsupported claim", "detail": "made up", "severity": "low", "evidence_ids": ["E42"]}],
                mitre_assessment="T1110", threat_intel_assessment="n/a", assessment="likely_malicious",
                risk_rationale="r", recommended_investigation_steps=["check"], recommended_remediation_actions=["reset"],
                missing_information=["owner confirmation"])
    base.update(over)
    return LLMAnalysis.model_validate(base)


def test_llm_schema_rejects_invalid_output():
    with pytest.raises(ValidationError):
        LLMAnalysis.model_validate({"executive_summary": "short"})
    with pytest.raises(ValidationError):
        llm(assessment="confirmed_compromise")


def test_report_filters_unknown_evidence_and_never_confirms():
    risk = risk_scoring.score(alerts=[{"rule_level": 12}], analysis=ANALYSIS, enrichment=[], mitre=[], related_cases=[])
    rep = build_report(case={"case_number": "SOC-1", "title": "t"}, llm=llm(), mode="llm", model="llama3.1",
                       llm_error=None, analysis=ANALYSIS, mitre=[], enrichment=[], correlation=CORR, risk=risk, version=1)
    f1, f2 = rep["findings"]
    assert f1["evidence_ids"] == ["E1"] and f1["supported"] is True
    assert f2["evidence_ids"] == [] and f2["supported"] is False
    text = str(rep).lower()
    assert "confirmed compromise" not in text and "has been compromised" not in text
    assert "SIMULATED" in rep["generation_note"]
    assert rep["risk_assessment"]["score"] == risk["score"]


def test_risk_scoring_is_bounded_and_explained():
    risk = risk_scoring.score(alerts=[{"rule_level": 15}], analysis=ANALYSIS,
                              enrichment=[{"type": "ip", "value": "192.0.2.1", "results": [
                                  {"provider": "AbuseIPDB", "status": "simulated", "verdict": "malicious", "is_simulated": True}]}],
                              mitre=[], related_cases=[{"case_id": "x"}])
    assert 0 <= risk["score"] <= 100 and risk["level"] in ("high", "critical")
    assert any(f["simulated"] for f in risk["factors"])
    assert risk["assessment"] == "likely_malicious"


def test_exports_produce_valid_files():
    risk = risk_scoring.score(alerts=[], analysis=ANALYSIS, enrichment=[], mitre=[], related_cases=[])
    rep = build_report(case={"case_number": "SOC-1", "title": "t"}, llm=llm(), mode="rule_based_fallback", model=None,
                       llm_error="offline", analysis=ANALYSIS, mitre=[], enrichment=[], correlation=CORR, risk=risk, version=1)
    assert report_export.to_pdf(rep, "open").startswith(b"%PDF")
    assert report_export.to_docx(rep, "open").startswith(b"PK")
    assert "RULE-BASED FALLBACK" in rep["generation_note"]


def test_model_chain_dedupes_and_skips_empty():
    from app.services.investigation_analysis import model_chain
    assert model_chain({"ollama.model": "qwen2.5:3b", "ollama.fallback_model": "llama3.1"}) == ["qwen2.5:3b", "llama3.1"]
    assert model_chain({"ollama.model": "llama3.1", "ollama.fallback_model": "llama3.1"}) == ["llama3.1"]
    assert model_chain({"ollama.model": "llama3.1", "ollama.fallback_model": ""}) == ["llama3.1"]


def test_citation_gate_rejects_invented_or_missing_evidence():
    from app.services.investigation_analysis import citation_problem
    ok = llm(findings=[{"title": "Brute force", "detail": "detail text", "severity": "high", "evidence_ids": ["E1"]}])
    assert citation_problem(ok, {"E1", "E2"}) is None
    invented = llm(findings=[{"title": "A thing", "detail": "detail text", "severity": "high", "evidence_ids": ["E1", "E77"]},
                             {"title": "B thing", "detail": "detail text", "severity": "low", "evidence_ids": []}])
    problem = citation_problem(invented, {"E1", "E2"})
    assert problem and "E1, E2" in problem
