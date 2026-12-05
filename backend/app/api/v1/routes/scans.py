"""Scan upload & history (synopsis Module 3). Uploads come from the UI, the API or CI (API key, scans:upload)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.common import Page, iso
from app.auth.deps import Principal, client_ip, require
from app.core.audit import write_audit
from app.core.config import get_settings
from app.db.session import get_db
from app.ingestion.parsers import PARSERS
from app.ingestion.service import IngestionError, process_scan, store_upload
from app.models import ScanImport, User
from app.workers.tasks import dispatch

router = APIRouter(prefix="/scans", tags=["scans"])


def scan_out(s: ScanImport, uploader: str | None = None) -> dict:
    return {"id": s.id, "scanner": s.scanner, "filename": s.filename, "file_sha256": s.file_sha256, "status": s.status,
            "error": s.error, "stats": s.stats or {}, "source": s.source, "uploaded_by": uploader or s.uploaded_by,
            "created_at": iso(s.created_at), "completed_at": iso(s.completed_at)}


@router.get("/formats")
def formats(_: Principal = Depends(require("scans:read"))):
    return sorted(PARSERS)


@router.post("", status_code=202)
async def upload(request: Request, file: UploadFile = File(...), scanner: str | None = Form(None),
                 wait: bool = Form(False), p: Principal = Depends(require("scans:upload")), db: Session = Depends(get_db)):
    limit = get_settings().ivmp_max_upload_mb * 1024 * 1024
    raw = await file.read(limit + 1)
    if len(raw) > limit:
        raise HTTPException(413, f"file exceeds {get_settings().ivmp_max_upload_mb} MB")
    try:
        scan = store_upload(db, p.tenant_id, file.filename or "report", raw, user_id=p.id,
                            source="ci" if p.api_key else "upload", scanner=scanner or None)
    except IngestionError as exc:
        raise HTTPException(422, str(exc)) from None
    write_audit(db, "scan.uploaded", user=p.user, tenant_id=p.tenant_id, entity_type="scan", entity_id=scan.id,
                details={"filename": scan.filename, "scanner": scan.scanner, "sha256": scan.file_sha256,
                         "via": p.email}, ip=client_ip(request))
    db.commit()
    if wait:  # synchronous processing (CI gate / tests)
        try:
            process_scan(db, scan.id)
        except IngestionError:
            pass
        db.refresh(scan)
        return scan_out(scan)
    job = dispatch("process_scan", scan.id)
    return {**scan_out(scan), "job": job}


@router.get("")
def list_scans(page: Page = Depends(), p: Principal = Depends(require("scans:read")), db: Session = Depends(get_db)):
    q = select(ScanImport).where(ScanImport.tenant_id == p.tenant_id).order_by(ScanImport.id.desc())
    emails = dict(db.execute(select(User.id, User.email).where(User.tenant_id == p.tenant_id)).all())
    return page.apply(db, q, lambda s: scan_out(s, emails.get(s.uploaded_by)))


@router.get("/{scan_id}")
def get_scan(scan_id: int, p: Principal = Depends(require("scans:read")), db: Session = Depends(get_db)):
    s = db.get(ScanImport, scan_id)
    if s is None or s.tenant_id != p.tenant_id:
        raise HTTPException(404, "scan not found")
    return scan_out(s)


@router.post("/{scan_id}/reprocess", status_code=202)
def reprocess(scan_id: int, request: Request, p: Principal = Depends(require("scans:upload")), db: Session = Depends(get_db)):
    s = db.get(ScanImport, scan_id)
    if s is None or s.tenant_id != p.tenant_id:
        raise HTTPException(404, "scan not found")
    if s.status == "processing":
        raise HTTPException(409, "scan is being processed")
    s.status = "queued"
    write_audit(db, "scan.reprocess", user=p.user, entity_type="scan", entity_id=s.id, ip=client_ip(request))
    db.commit()
    return {**scan_out(s), "job": dispatch("process_scan", s.id)}
