from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, utcnow
from app.models.identity import JSONType

EXPOSURES = ("internet", "dmz", "internal", "isolated")
ENVIRONMENTS = ("production", "staging", "development", "lab")
ASSET_TYPES = ("host", "container_image", "web_app", "repository", "application", "cloud_resource")
ASSET_STATUSES = ("active", "unclassified", "quarantined", "decommissioned")
CONTROL_TYPES = ("waf", "segmentation", "edr", "virtual_patch")


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("tenant_id", "identifier", name="uq_asset_identifier"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    identifier: Mapped[str] = mapped_column(String(255))  # normalised key used for matching scan targets
    asset_type: Mapped[str] = mapped_column(String(30), default="host")
    hostname: Mapped[str | None] = mapped_column(String(255))
    ip_address: Mapped[str | None] = mapped_column(String(64), index=True)
    os: Mapped[str | None] = mapped_column(String(120))
    environment: Mapped[str] = mapped_column(String(20), default="production")
    business_unit: Mapped[str | None] = mapped_column(String(120))
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    owner_team: Mapped[str | None] = mapped_column(String(120))
    criticality: Mapped[int] = mapped_column(Integer, default=3)
    exposure: Mapped[str] = mapped_column(String(20), default="internal")
    data_classification: Mapped[str | None] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(20), default="active")
    tags: Mapped[dict] = mapped_column(JSONType, default=dict)
    notes: Mapped[str | None] = mapped_column(Text)
    risk_score: Mapped[float] = mapped_column(default=0.0)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    controls: Mapped[list[AssetControl]] = relationship(cascade="all, delete-orphan", lazy="selectin")


class AssetControl(Base):
    __tablename__ = "asset_controls"
    __table_args__ = (UniqueConstraint("asset_id", "control_type", name="uq_asset_control"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    control_type: Mapped[str] = mapped_column(String(30))
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str | None] = mapped_column(String(500))


class AssetService(Base):
    """Open ports / services discovered by Nmap."""
    __tablename__ = "asset_services"
    __table_args__ = (UniqueConstraint("asset_id", "port", "protocol", name="uq_asset_service"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(10), default="tcp")
    state: Mapped[str] = mapped_column(String(20), default="open")
    service: Mapped[str | None] = mapped_column(String(80))
    product: Mapped[str | None] = mapped_column(String(160))
    version: Mapped[str | None] = mapped_column(String(80))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SbomDocument(Base):
    __tablename__ = "sbom_documents"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    format: Mapped[str] = mapped_column(String(20))  # cyclonedx | spdx
    spec_version: Mapped[str | None] = mapped_column(String(20))
    component_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SbomComponent(Base):
    __tablename__ = "sbom_components"
    id: Mapped[int] = mapped_column(primary_key=True)
    sbom_id: Mapped[int] = mapped_column(ForeignKey("sbom_documents.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    version: Mapped[str | None] = mapped_column(String(120))
    ecosystem: Mapped[str | None] = mapped_column(String(40))
    purl: Mapped[str | None] = mapped_column(String(500), index=True)
