"""Pydantic models that validate LLM output and the final investigation report."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

Severity = Literal["low", "medium", "high", "critical"]
Assessment = Literal["benign", "suspicious", "likely_malicious", "insufficient_evidence"]


class LLMFinding(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    detail: str = Field(min_length=3, max_length=2000)
    severity: Severity
    evidence_ids: list[str] = Field(default_factory=list, max_length=20)


class LLMAnalysis(BaseModel):
    """Structure the LLM must return. Validated with Pydantic before use."""

    executive_summary: str = Field(min_length=20, max_length=3000)
    observed_activity: str = Field(min_length=10, max_length=3000)
    findings: list[LLMFinding] = Field(min_length=1, max_length=12)
    mitre_assessment: str = Field(max_length=2000)
    threat_intel_assessment: str = Field(max_length=2000)
    assessment: Assessment
    risk_rationale: str = Field(max_length=2000)
    recommended_investigation_steps: list[str] = Field(min_length=1, max_length=12)
    recommended_remediation_actions: list[str] = Field(min_length=1, max_length=12)
    missing_information: list[str] = Field(default_factory=list, max_length=12)

    @field_validator("recommended_investigation_steps", "recommended_remediation_actions", "missing_information")
    @classmethod
    def _strip_items(cls, v: list[str]) -> list[str]:
        return [s.strip()[:500] for s in v if s and s.strip()]


def llm_json_schema() -> dict:
    return LLMAnalysis.model_json_schema()


class EvidenceItem(BaseModel):
    id: str
    type: str
    description: str
    source: str
    timestamp: str | None = None
    simulated: bool = False


class ReportFinding(LLMFinding):
    supported: bool = True


class RiskAssessment(BaseModel):
    score: int = Field(ge=0, le=100)
    level: Severity
    assessment: Assessment
    factors: list[dict]
    rationale: str


class InvestigationReportContent(BaseModel):
    title: str
    case_number: str
    generated_at: str
    generated_by: Literal["llm", "rule_based_fallback"]
    llm_model: str | None = None
    generation_note: str
    data_provenance: dict
    executive_summary: str
    observed_authentication_activity: dict
    findings: list[ReportFinding]
    mitre_mapping: list[dict]
    threat_intelligence: list[dict]
    knowledge_references: list[dict]
    risk_assessment: RiskAssessment
    evidence: list[EvidenceItem]
    timeline: list[dict]
    related_cases: list[dict]
    recommended_investigation_steps: list[str]
    recommended_remediation_actions: list[str]
    missing_information: list[str]
    analyst_review: dict
