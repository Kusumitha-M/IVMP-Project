"""Tamper-evident audit log: each row stores sha256(prev_hash + canonical row content)."""
from __future__ import annotations

import hashlib
import json

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models import AuditLog

GENESIS = "0" * 64


def _digest(prev_hash: str, row: dict) -> str:
    canonical = json.dumps(row, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256((prev_hash + canonical).encode()).hexdigest()


def _content(entry: AuditLog) -> dict:
    return {"tenant_id": entry.tenant_id, "user_id": entry.user_id, "user_email": entry.user_email,
            "action": entry.action, "entity_type": entry.entity_type, "entity_id": entry.entity_id,
            "details": entry.details, "ip": entry.ip_address, "at": entry.created_at.isoformat()}


def write_audit(db: Session, action: str, *, user=None, tenant_id: int | None = None, entity_type: str | None = None,
                entity_id=None, details: dict | None = None, ip: str | None = None) -> AuditLog:
    """Append an audit row inside the caller's transaction (serialised with an advisory lock)."""
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(424242)"))
    last = db.execute(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1)).scalar()
    entry = AuditLog(tenant_id=tenant_id if tenant_id is not None else getattr(user, "tenant_id", None),
                     user_id=getattr(user, "id", None), user_email=getattr(user, "email", None), action=action,
                     entity_type=entity_type, entity_id=str(entity_id) if entity_id is not None else None,
                     details=details or {}, ip_address=ip, created_at=utcnow())
    entry.prev_hash = last or GENESIS
    entry.hash = _digest(entry.prev_hash, _content(entry))
    db.add(entry)
    db.flush()
    return entry


def verify_chain(db: Session) -> dict:
    prev = GENESIS
    count = 0
    for entry in db.execute(select(AuditLog).order_by(AuditLog.id)).scalars():
        if entry.prev_hash != prev or entry.hash != _digest(prev, _content(entry)):
            return {"valid": False, "checked": count, "broken_at_id": entry.id}
        prev = entry.hash
        count += 1
    return {"valid": True, "checked": count, "broken_at_id": None}
