from __future__ import annotations

from datetime import datetime

from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, Table, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, utcnow
from app.models.findings import Finding
from app.models.identity import JSONType

REMEDIATION_STATUSES = ("proposed", "approved", "in_progress", "resolved", "verified", "rejected")

remediation_findings = Table(
    "remediation_findings", Base.metadata,
    Column("remediation_id", ForeignKey("remediations.id", ondelete="CASCADE"), primary_key=True),
    Column("finding_id", ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True),
)


class Remediation(Base):
    __tablename__ = "remediations"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    group_key: Mapped[str] = mapped_column(String(400), index=True)
    action_type: Mapped[str] = mapped_column(String(30))  # upgrade | config_change | compensating_control | vendor_patch
    title: Mapped[str] = mapped_column(String(500))
    package_name: Mapped[str | None] = mapped_column(String(255))
    ecosystem: Mapped[str | None] = mapped_column(String(40))
    target_version: Mapped[str | None] = mapped_column(String(120))
    command: Mapped[str | None] = mapped_column(Text)
    rollback: Mapped[str | None] = mapped_column(Text)
    verification: Mapped[str | None] = mapped_column(Text)
    details: Mapped[dict] = mapped_column(JSONType, default=dict)
    sources: Mapped[list] = mapped_column(JSONType, default=list)
    confidence: Mapped[str] = mapped_column(String(20), default="verified")  # verified | scanner_only | nlp_extracted | heuristic
    risk_reduction: Mapped[float] = mapped_column(Float, default=0.0)
    effort: Mapped[float] = mapped_column(Float, default=1.0)
    priority: Mapped[float] = mapped_column(Float, default=0.0)
    status: Mapped[str] = mapped_column(String(20), default="proposed", index=True)
    approved_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    assignee_team: Mapped[str | None] = mapped_column(String(120))
    ticket_key: Mapped[str | None] = mapped_column(String(60))
    ticket_url: Mapped[str | None] = mapped_column(String(500))
    status_note: Mapped[str | None] = mapped_column(Text)
    script: Mapped[str | None] = mapped_column(Text)  # optional approval-gated script TEXT (never executed)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    findings: Mapped[list[Finding]] = relationship(secondary=remediation_findings, lazy="selectin")
