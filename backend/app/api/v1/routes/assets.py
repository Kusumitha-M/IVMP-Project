"""Asset inventory (synopsis Module 2)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.common import Page, asset_out, finding_out, get_asset_or_404, iso, scoped
from app.auth.deps import Principal, client_ip, require
from app.core.audit import write_audit
from app.db.session import get_db
from app.models import Asset, AssetControl, AssetService, Finding, SbomComponent, SbomDocument, User
from app.models.assets import ASSET_STATUSES, ASSET_TYPES, CONTROL_TYPES, ENVIRONMENTS, EXPOSURES
from app.models.findings import OPEN_STATUSES

router = APIRouter(prefix="/assets", tags=["assets"])


class AssetIn(BaseModel):
    name: str = Field(max_length=255)
    identifier: str | None = Field(default=None, max_length=255)
    asset_type: str = "host"
    hostname: str | None = None
    ip_address: str | None = None
    os: str | None = None
    environment: str = "production"
    business_unit: str | None = None
    owner_id: int | None = None
    owner_team: str | None = None
    criticality: int = Field(default=3, ge=1, le=5)
    exposure: str = "internal"
    data_classification: str | None = None
    status: str = "active"
    tags: dict = Field(default_factory=dict)
    notes: str | None = None


class AssetPatch(BaseModel):
    name: str | None = None
    environment: str | None = None
    business_unit: str | None = None
    owner_id: int | None = None
    owner_team: str | None = None
    criticality: int | None = Field(default=None, ge=1, le=5)
    exposure: str | None = None
    data_classification: str | None = None
    status: str | None = None
    tags: dict | None = None
    notes: str | None = None


class ControlIn(BaseModel):
    control_type: str
    verified: bool = False
    notes: str | None = None


def _validate(d: dict, db: Session, tenant_id: int) -> None:
    for key, allowed in (("asset_type", ASSET_TYPES), ("environment", ENVIRONMENTS), ("exposure", EXPOSURES),
                         ("status", ASSET_STATUSES)):
        if d.get(key) is not None and d[key] not in allowed:
            raise HTTPException(422, f"{key} must be one of {allowed}")
    if d.get("owner_id") is not None:
        u = db.get(User, d["owner_id"])
        if u is None or u.tenant_id != tenant_id:
            raise HTTPException(422, "owner_id is not a user of this organisation")


def _counts(db: Session, asset_ids: list[int]) -> dict[int, dict]:
    out = {i: {"Critical": 0, "High": 0, "Medium": 0, "Low": 0} for i in asset_ids}
    if asset_ids:
        for aid, band, n in db.execute(select(Finding.asset_id, Finding.risk_band, func.count()).where(
                Finding.asset_id.in_(asset_ids), Finding.status.in_(OPEN_STATUSES)).group_by(Finding.asset_id, Finding.risk_band)):
            out[aid][band] = n
    return out


@router.get("")
def list_assets(page: Page = Depends(), search: str | None = None, exposure: str | None = None,
                status: str | None = None, environment: str | None = None, asset_type: str | None = None,
                sort: str = Query("-risk_score", pattern=r"^-?(risk_score|name|criticality|last_seen)$"),
                p: Principal = Depends(require("assets:read")), db: Session = Depends(get_db)):
    q = scoped(select(Asset).where(Asset.tenant_id == p.tenant_id), p)
    if search:
        like = f"%{search.lower()}%"
        q = q.where(or_(func.lower(Asset.name).like(like), func.lower(Asset.identifier).like(like),
                        func.lower(func.coalesce(Asset.ip_address, "")).like(like)))
    for col, val in ((Asset.exposure, exposure), (Asset.status, status), (Asset.environment, environment),
                     (Asset.asset_type, asset_type)):
        if val:
            q = q.where(col == val)
    col = getattr(Asset, sort.lstrip("-"))
    q = q.order_by(col.desc() if sort.startswith("-") else col.asc(), Asset.id)
    res = page.apply(db, q, lambda a: a)
    counts = _counts(db, [a.id for a in res["items"]])
    res["items"] = [asset_out(a, counts[a.id]) for a in res["items"]]
    return res


@router.post("", status_code=201)
def create_asset(body: AssetIn, request: Request, p: Principal = Depends(require("assets:write")), db: Session = Depends(get_db)):
    d = body.model_dump()
    _validate(d, db, p.tenant_id)
    from app.ingestion.schema import ident_host, ident_image, ident_url
    ident = d.pop("identifier") or (ident_image(body.name) if body.asset_type == "container_image" else
                                    ident_url(body.name) if body.asset_type == "web_app" else
                                    ident_host(body.ip_address, body.hostname or body.name))
    if db.execute(select(Asset.id).where(Asset.tenant_id == p.tenant_id, Asset.identifier == ident)).first():
        raise HTTPException(409, f"asset with identifier {ident} already exists")
    a = Asset(tenant_id=p.tenant_id, identifier=ident, **d)
    db.add(a)
    db.flush()
    write_audit(db, "asset.created", user=p.user, entity_type="asset", entity_id=a.id, details={"identifier": ident},
                ip=client_ip(request))
    db.commit()
    return asset_out(a)


@router.get("/{asset_id}")
def get_asset(asset_id: int, p: Principal = Depends(require("assets:read")), db: Session = Depends(get_db)):
    a = get_asset_or_404(db, p, asset_id)
    services = db.execute(select(AssetService).where(AssetService.asset_id == a.id).order_by(AssetService.port)).scalars()
    sbom = db.execute(select(SbomDocument).where(SbomDocument.asset_id == a.id).order_by(SbomDocument.id.desc())).scalars().first()
    comps = []
    if sbom:
        comps = [{"name": c.name, "version": c.version, "ecosystem": c.ecosystem, "purl": c.purl} for c in
                 db.execute(select(SbomComponent).where(SbomComponent.sbom_id == sbom.id).order_by(SbomComponent.name)).scalars()]
    findings = db.execute(select(Finding).where(Finding.asset_id == a.id, Finding.status.in_(OPEN_STATUSES))
                          .order_by(Finding.risk_score.desc()).limit(200)).scalars()
    return {**asset_out(a, _counts(db, [a.id])[a.id]),
            "services": [{"port": s.port, "protocol": s.protocol, "state": s.state, "service": s.service,
                          "product": s.product, "version": s.version, "last_seen": iso(s.last_seen)} for s in services],
            "sbom": {"format": sbom.format, "spec_version": sbom.spec_version, "created_at": iso(sbom.created_at),
                     "components": comps} if sbom else None,
            "open_findings": [finding_out(f) for f in findings]}


@router.patch("/{asset_id}")
def update_asset(asset_id: int, body: AssetPatch, request: Request, p: Principal = Depends(require("assets:write")),
                 db: Session = Depends(get_db)):
    a = get_asset_or_404(db, p, asset_id)
    changes = body.model_dump(exclude_none=True)
    _validate(changes, db, p.tenant_id)
    before = {k: getattr(a, k) for k in changes}
    for k, v in changes.items():
        setattr(a, k, v)
    if a.status == "unclassified" and ("criticality" in changes or "exposure" in changes) and "status" not in changes:
        a.status = "active"
    rescored = 0
    if {"criticality", "exposure"} & set(changes):
        from app.risk.service import rescore_tenant
        rescored = rescore_tenant(db, p.tenant_id, asset_id=a.id)
    write_audit(db, "asset.updated", user=p.user, entity_type="asset", entity_id=a.id,
                details={"before": before, "after": changes, "rescored_findings": rescored}, ip=client_ip(request))
    db.commit()
    return {**asset_out(a), "rescored_findings": rescored}


@router.put("/{asset_id}/controls")
def set_controls(asset_id: int, body: list[ControlIn], request: Request, p: Principal = Depends(require("assets:write")),
                 db: Session = Depends(get_db)):
    """Compensating controls (WAF, segmentation, EDR, virtual patch) feed the C component; only verified ones count."""
    a = get_asset_or_404(db, p, asset_id)
    for c in body:
        if c.control_type not in CONTROL_TYPES:
            raise HTTPException(422, f"control_type must be one of {CONTROL_TYPES}")
    a.controls = [AssetControl(control_type=c.control_type, verified=c.verified, notes=c.notes) for c in body]
    db.flush()
    from app.risk.service import rescore_tenant
    n = rescore_tenant(db, p.tenant_id, asset_id=a.id)
    write_audit(db, "asset.controls_set", user=p.user, entity_type="asset", entity_id=a.id,
                details={"controls": [c.model_dump() for c in body], "rescored_findings": n}, ip=client_ip(request))
    db.commit()
    return asset_out(a)


@router.delete("/{asset_id}")
def decommission(asset_id: int, request: Request, p: Principal = Depends(require("assets:write")), db: Session = Depends(get_db)):
    """Soft delete: decommissioned assets keep history but leave every risk aggregate."""
    a = get_asset_or_404(db, p, asset_id)
    a.status = "decommissioned"
    write_audit(db, "asset.decommissioned", user=p.user, entity_type="asset", entity_id=a.id, ip=client_ip(request))
    db.commit()
    return {"ok": True}
