"""SQLAlchemy ORM models for SOCAssist AI."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> Mapped[uuid.UUID]:
    return mapped_column(Uuid, primary_key=True, default=uuid.uuid4)


def _created() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


ROLES = ("admin", "soc_manager", "tier1_analyst", "tier2_analyst", "security_engineer")
SEVERITIES = ("low", "medium", "high", "critical")
CASE_STATUSES = ("open", "in_progress", "pending_review", "awaiting_info", "escalated", "closed")


class User(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint(f"role IN {ROLES}", name="ck_users_role"),)

    id: Mapped[uuid.UUID] = _uuid()
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="tier1_analyst")
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = _created()


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("source", "external_id", name="uq_alert_source_external"),
        CheckConstraint(f"severity IN {SEVERITIES}", name="ck_alert_severity"),
        Index("ix_alerts_src_ip_time", "src_ip", "event_time"),
    )

    id: Mapped[uuid.UUID] = _uuid()
    external_id: Mapped[str] = mapped_column(String(128), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)  # wazuh | upload | demo
    rule_id: Mapped[str | None] = mapped_column(String(32), index=True)
    rule_description: Mapped[str] = mapped_column(Text, default="")
    rule_level: Mapped[int] = mapped_column(Integer, default=0)
    rule_groups: Mapped[list[str]] = mapped_column(JSONType, default=list)
    mitre_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="low", index=True)
    agent_name: Mapped[str | None] = mapped_column(String(255))
    agent_ip: Mapped[str | None] = mapped_column(String(64))
    src_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    src_user: Mapped[str | None] = mapped_column(String(255))
    dst_user: Mapped[str | None] = mapped_column(String(255), index=True)
    full_log: Mapped[str] = mapped_column(Text, default="")
    raw: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    is_auth_related: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="new", index=True)
    case_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("cases.id", ondelete="SET NULL"), index=True)
    created_at: Mapped[datetime] = _created()

    case: Mapped[Case | None] = relationship(back_populates="alerts", foreign_keys=[case_id])
    auth_events: Mapped[list[AuthenticationEvent]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )


class AuthenticationEvent(Base):
    __tablename__ = "authentication_events"
    __table_args__ = (
        CheckConstraint(
            "outcome IN ('failure','success','invalid_user','unknown')", name="ck_auth_outcome"
        ),
        Index("ix_auth_src_time", "src_ip", "event_time"),
        Index("ix_auth_user_time", "username", "event_time"),
    )

    id: Mapped[uuid.UUID] = _uuid()
    alert_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    src_ip: Mapped[str | None] = mapped_column(String(64))
    src_port: Mapped[int | None] = mapped_column(Integer)
    username: Mapped[str | None] = mapped_column(String(255))
    target_system: Mapped[str | None] = mapped_column(String(255), index=True)
    service: Mapped[str] = mapped_column(String(64), default="unknown")
    auth_method: Mapped[str | None] = mapped_column(String(64))
    message: Mapped[str] = mapped_column(Text, default="")
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = _created()

    alert: Mapped[Alert] = relationship(back_populates="auth_events")


class Case(Base):
    __tablename__ = "cases"
    __table_args__ = (
        CheckConstraint(f"status IN {CASE_STATUSES}", name="ck_case_status"),
        CheckConstraint(f"severity IN {SEVERITIES}", name="ck_case_severity"),
        CheckConstraint("risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)", name="ck_case_risk"),
    )

    id: Mapped[uuid.UUID] = _uuid()
    case_number: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), default="medium", nullable=False, index=True)
    risk_score: Mapped[int | None] = mapped_column(Integer)
    disposition: Mapped[str | None] = mapped_column(String(64))
    escalation_tier: Mapped[str] = mapped_column(String(32), default="tier1")
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    primary_alert_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    assignee: Mapped[User | None] = relationship(foreign_keys=[assignee_id])
    created_by: Mapped[User | None] = relationship(foreign_keys=[created_by_id])
    alerts: Mapped[list[Alert]] = relationship(back_populates="case", foreign_keys=[Alert.case_id])
    indicators: Mapped[list[Indicator]] = relationship(back_populates="case", cascade="all, delete-orphan")
    notes: Mapped[list[CaseNote]] = relationship(
        back_populates="case", cascade="all, delete-orphan", order_by="CaseNote.created_at"
    )
    investigations: Mapped[list[InvestigationResult]] = relationship(
        back_populates="case", cascade="all, delete-orphan", order_by="InvestigationResult.started_at"
    )
    reports: Mapped[list[InvestigationReport]] = relationship(
        back_populates="case", cascade="all, delete-orphan", order_by="InvestigationReport.version"
    )


class Indicator(Base):
    __tablename__ = "indicators"
    __table_args__ = (
        UniqueConstraint("case_id", "type", "value", name="uq_indicator_case_type_value"),
        CheckConstraint(
            "type IN ('ip','domain','hash','url','user','host','file','email')", name="ck_indicator_type"
        ),
    )

    id: Mapped[uuid.UUID] = _uuid()
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(16), nullable=False)
    value: Mapped[str] = mapped_column(String(1024), nullable=False, index=True)
    context: Mapped[str] = mapped_column(Text, default="")
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = _created()

    case: Mapped[Case] = relationship(back_populates="indicators")
    enrichments: Mapped[list[EnrichmentResult]] = relationship(
        back_populates="indicator", cascade="all, delete-orphan"
    )


class EnrichmentResult(Base):
    __tablename__ = "enrichment_results"
    __table_args__ = (
        CheckConstraint(
            "status IN ('success','not_configured','error','simulated','local','not_applicable')",
            name="ck_enrichment_status",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid()
    indicator_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), default="unknown")
    score: Mapped[float | None] = mapped_column(Float)
    summary: Mapped[str] = mapped_column(Text, default="")
    data: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    fetched_at: Mapped[datetime] = _created()

    indicator: Mapped[Indicator] = relationship(back_populates="enrichments")


class MITRETechnique(Base):
    __tablename__ = "mitre_techniques"

    id: Mapped[uuid.UUID] = _uuid()
    technique_id: Mapped[str] = mapped_column(String(16), unique=True, nullable=False, index=True)
    stix_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    tactics: Mapped[list[str]] = mapped_column(JSONType, default=list)
    description: Mapped[str] = mapped_column(Text, default="")
    detection: Mapped[str] = mapped_column(Text, default="")
    platforms: Mapped[list[str]] = mapped_column(JSONType, default=list)
    url: Mapped[str] = mapped_column(String(512), default="")
    is_subtechnique: Mapped[bool] = mapped_column(Boolean, default=False)
    version: Mapped[str] = mapped_column(String(16), default="")
    deprecated: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = _created()


class InvestigationResult(Base):
    __tablename__ = "investigation_results"
    __table_args__ = (
        CheckConstraint("status IN ('queued','running','completed','failed')", name="ck_investigation_status"),
    )

    id: Mapped[uuid.UUID] = _uuid()
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    status: Mapped[str] = mapped_column(String(16), default="queued", nullable=False, index=True)
    current_stage: Mapped[str] = mapped_column(String(64), default="queued")
    stages: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    auth_analysis: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    iocs: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    enrichment: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    mitre_mappings: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    rag_references: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    correlation: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    findings: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    risk_score: Mapped[int | None] = mapped_column(Integer)
    risk_level: Mapped[str | None] = mapped_column(String(16))
    risk_factors: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    analysis_mode: Mapped[str] = mapped_column(String(32), default="pending")  # llm | rule_based_fallback
    llm_model: Mapped[str | None] = mapped_column(String(128))
    llm_error: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    triggered_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    started_at: Mapped[datetime] = _created()
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    case: Mapped[Case] = relationship(back_populates="investigations")


class InvestigationReport(Base):
    __tablename__ = "investigation_reports"
    __table_args__ = (UniqueConstraint("case_id", "version", name="uq_report_case_version"),)

    id: Mapped[uuid.UUID] = _uuid()
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("investigation_results.id", ondelete="SET NULL")
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    content: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    generated_by: Mapped[str] = mapped_column(String(32), nullable=False)  # llm | rule_based_fallback
    llm_model: Mapped[str | None] = mapped_column(String(128))
    review_status: Mapped[str] = mapped_column(String(32), default="pending_review")
    reviewed_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = _created()

    case: Mapped[Case] = relationship(back_populates="reports")


class KnowledgeDocument(Base):
    __tablename__ = "knowledge_documents"
    __table_args__ = (
        CheckConstraint("status IN ('pending','indexing','indexed','failed')", name="ck_kd_status"),
    )

    id: Mapped[uuid.UUID] = _uuid()
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    filename: Mapped[str] = mapped_column(String(500), nullable=False)
    doc_type: Mapped[str] = mapped_column(String(16), nullable=False)  # pdf | txt | md | stix
    category: Mapped[str] = mapped_column(String(64), default="general", index=True)
    source: Mapped[str] = mapped_column(String(32), default="upload")  # upload | builtin | mitre
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    chunk_count: Mapped[int] = mapped_column(Integer, default=0)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    storage_path: Mapped[str | None] = mapped_column(String(1024))
    embedding_model: Mapped[str | None] = mapped_column(String(128))
    error: Mapped[str | None] = mapped_column(Text)
    uploaded_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = _created()
    indexed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CaseNote(Base):
    __tablename__ = "case_notes"

    id: Mapped[uuid.UUID] = _uuid()
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    author_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    note_type: Mapped[str] = mapped_column(String(32), default="note")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = _created()

    case: Mapped[Case] = relationship(back_populates="notes")
    author: Mapped[User | None] = relationship()


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_entity", "entity_type", "entity_id"),)

    id: Mapped[uuid.UUID] = _uuid()
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    actor_email: Mapped[str] = mapped_column(String(255), default="system")
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_id: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = _created()


class ChatMessage(Base):
    __tablename__ = "chat_messages"

    id: Mapped[uuid.UUID] = _uuid()
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    role: Mapped[str] = mapped_column(String(16), nullable=False)  # user | assistant
    content: Mapped[str] = mapped_column(Text, nullable=False)
    sources: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    mode: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = _created()


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[Any] = mapped_column(JSONType)
    is_secret: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
