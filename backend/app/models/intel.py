"""Global (tenant-independent) threat-intelligence tables."""
from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import Boolean, Date, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, utcnow
from app.models.identity import JSONType


class Cve(Base):
    __tablename__ = "cves"
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str] = mapped_column(Text, default="")
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    last_modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    vuln_status: Mapped[str | None] = mapped_column(String(40))
    cvss_version: Mapped[str | None] = mapped_column(String(8))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str | None] = mapped_column(String(200))
    cvss_source_type: Mapped[str | None] = mapped_column(String(20))
    av: Mapped[str | None] = mapped_column(String(2))
    ac: Mapped[str | None] = mapped_column(String(2))
    pr: Mapped[str | None] = mapped_column(String(2))
    ui: Mapped[str | None] = mapped_column(String(2))
    scope: Mapped[str | None] = mapped_column(String(2))
    c: Mapped[str | None] = mapped_column(String(2))
    i: Mapped[str | None] = mapped_column(String(2))
    a: Mapped[str | None] = mapped_column(String(2))
    cwe_ids: Mapped[list] = mapped_column(JSONType, default=list)
    cpe_vendors: Mapped[list] = mapped_column(JSONType, default=list)
    cpe_products: Mapped[list] = mapped_column(JSONType, default=list)
    cpe_ranges: Mapped[list] = mapped_column(JSONType, default=list)
    reference_count: Mapped[int] = mapped_column(Integer, default=0)
    reference_urls: Mapped[list] = mapped_column(JSONType, default=list)
    source: Mapped[str] = mapped_column(String(20), default="nvd")  # nvd | stub (unknown to NVD yet)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class KevEntry(Base):
    __tablename__ = "kev_entries"
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor: Mapped[str | None] = mapped_column(String(200))
    product: Mapped[str | None] = mapped_column(String(300))
    name: Mapped[str | None] = mapped_column(String(500))
    date_added: Mapped[date] = mapped_column(Date, index=True)
    due_date: Mapped[date | None] = mapped_column(Date)
    ransomware_use: Mapped[bool] = mapped_column(Boolean, default=False)
    short_description: Mapped[str | None] = mapped_column(Text)
    required_action: Mapped[str | None] = mapped_column(Text)


class EpssScore(Base):
    __tablename__ = "epss_scores"
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    score_date: Mapped[date] = mapped_column(Date, primary_key=True)
    epss: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)


class Exploit(Base):
    __tablename__ = "exploits"
    __table_args__ = (UniqueConstraint("source", "source_id", "cve_id", name="uq_exploit"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), index=True)
    source: Mapped[str] = mapped_column(String(30), default="exploit-db")
    source_id: Mapped[str] = mapped_column(String(40))
    title: Mapped[str | None] = mapped_column(String(500))
    date_published: Mapped[date | None] = mapped_column(Date)
    exploit_type: Mapped[str | None] = mapped_column(String(40))
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    is_metasploit: Mapped[bool] = mapped_column(Boolean, default=False)


class CweEntry(Base):
    __tablename__ = "cwe_entries"
    cwe_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    name: Mapped[str] = mapped_column(String(500))
    capec_ids: Mapped[list] = mapped_column(JSONType, default=list)


class AttackTechnique(Base):
    """CAPEC -> MITRE ATT&CK technique mapping (from CAPEC taxonomy mappings)."""
    __tablename__ = "capec_attack_map"
    id: Mapped[int] = mapped_column(primary_key=True)
    capec_id: Mapped[str] = mapped_column(String(20), index=True)
    capec_name: Mapped[str | None] = mapped_column(String(300))
    technique_id: Mapped[str] = mapped_column(String(20), index=True)
    technique_name: Mapped[str] = mapped_column(String(300))


class FeedStatus(Base):
    __tablename__ = "feed_status"
    feed: Mapped[str] = mapped_column(String(40), primary_key=True)
    last_attempt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    records: Mapped[int] = mapped_column(Integer, default=0)
    version: Mapped[str | None] = mapped_column(String(80))
    last_error: Mapped[str | None] = mapped_column(Text)


class OsvCache(Base):
    __tablename__ = "osv_cache"
    key: Mapped[str] = mapped_column(String(400), primary_key=True)
    payload: Mapped[dict] = mapped_column(JSONType)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MlPrediction(Base):
    __tablename__ = "ml_predictions"
    __table_args__ = (UniqueConstraint("cve_id", "model_version", name="uq_prediction"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), index=True)
    model_version: Mapped[str] = mapped_column(String(60))
    p_ml: Mapped[float | None] = mapped_column(Float)
    p_epss_cal: Mapped[float | None] = mapped_column(Float)
    epss_raw: Mapped[float | None] = mapped_column(Float)
    p_final: Mapped[float] = mapped_column(Float)
    source: Mapped[str] = mapped_column(String(40))  # model_blend | observed_kev | fallback_*
    top_factors: Mapped[list] = mapped_column(JSONType, default=list)
    base_value: Mapped[float | None] = mapped_column(Float)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ModelRegistry(Base):
    __tablename__ = "model_registry"
    version: Mapped[str] = mapped_column(String(60), primary_key=True)
    algorithm: Mapped[str] = mapped_column(String(40))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    metrics: Mapped[dict] = mapped_column(JSONType, default=dict)
    metadata_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    path: Mapped[str] = mapped_column(String(500))
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)
