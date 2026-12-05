"""User / role management and API keys (admin)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.common import iso, user_out
from app.auth.deps import Principal, client_ip, require
from app.auth.rbac import API_KEY_SCOPES, PERMISSIONS
from app.core.audit import write_audit
from app.core.security import generate_api_key, hash_password, validate_password_strength
from app.db.session import get_db
from app.models import ApiKey, User
from app.models.identity import ROLES

router = APIRouter(tags=["users"])


class UserIn(BaseModel):
    email: str = Field(max_length=255, pattern=r"^[^@\s]+@[^@\s]+$")
    full_name: str = Field(default="", max_length=200)
    role: str
    team: str | None = Field(default=None, max_length=120)
    password: str


class UserPatch(BaseModel):
    full_name: str | None = Field(default=None, max_length=200)
    role: str | None = None
    team: str | None = Field(default=None, max_length=120)
    is_active: bool | None = None
    password: str | None = None
    unlock: bool | None = None


class ApiKeyIn(BaseModel):
    name: str = Field(max_length=120)
    scopes: list[str]


@router.get("/roles")
def roles(_: Principal = Depends(require("users:read"))):
    return [{"role": r, "permissions": sorted(PERMISSIONS[r])} for r in ROLES]


@router.get("/users")
def list_users(p: Principal = Depends(require("users:read")), db: Session = Depends(get_db)):
    return [user_out(u) for u in db.execute(select(User).where(User.tenant_id == p.tenant_id).order_by(User.email)).scalars()]


@router.post("/users", status_code=201)
def create_user(body: UserIn, request: Request, p: Principal = Depends(require("users:write")), db: Session = Depends(get_db)):
    if body.role not in ROLES:
        raise HTTPException(422, f"role must be one of {ROLES}")
    try:
        validate_password_strength(body.password)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    if db.execute(select(User.id).where(func.lower(User.email) == body.email.lower())).first():
        raise HTTPException(409, "email already registered")
    u = User(tenant_id=p.tenant_id, email=body.email.lower(), full_name=body.full_name, role=body.role, team=body.team,
             hashed_password=hash_password(body.password))
    db.add(u)
    db.flush()
    write_audit(db, "user.created", user=p.user, entity_type="user", entity_id=u.id,
                details={"email": u.email, "role": u.role}, ip=client_ip(request))
    db.commit()
    return user_out(u)


@router.patch("/users/{user_id}")
def update_user(user_id: int, body: UserPatch, request: Request, p: Principal = Depends(require("users:write")),
                db: Session = Depends(get_db)):
    u = db.get(User, user_id)
    if u is None or u.tenant_id != p.tenant_id:
        raise HTTPException(404, "user not found")
    changes = body.model_dump(exclude_none=True)
    if "role" in changes and changes["role"] not in ROLES:
        raise HTTPException(422, f"role must be one of {ROLES}")
    if u.id == p.user.id and (changes.get("role", "admin") != "admin" or changes.get("is_active") is False):
        raise HTTPException(400, "you cannot demote or deactivate yourself")
    if "password" in changes:
        try:
            validate_password_strength(changes["password"])
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        u.hashed_password = hash_password(changes.pop("password"))
        changes["password"] = "(reset)"
    if changes.pop("unlock", None):
        u.locked_until, u.failed_logins = None, 0
        changes["unlocked"] = True
    for k in ("full_name", "role", "team", "is_active"):
        if k in changes:
            setattr(u, k, changes[k])
    write_audit(db, "user.updated", user=p.user, entity_type="user", entity_id=u.id, details=changes, ip=client_ip(request))
    db.commit()
    return user_out(u)


@router.get("/api-keys")
def list_keys(p: Principal = Depends(require("users:write")), db: Session = Depends(get_db)):
    return [{"id": k.id, "name": k.name, "prefix": k.prefix, "scopes": k.scopes, "created_at": iso(k.created_at),
             "last_used": iso(k.last_used), "revoked": k.revoked}
            for k in db.execute(select(ApiKey).where(ApiKey.tenant_id == p.tenant_id).order_by(ApiKey.id)).scalars()]


@router.post("/api-keys", status_code=201)
def create_key(body: ApiKeyIn, request: Request, p: Principal = Depends(require("users:write")), db: Session = Depends(get_db)):
    bad = set(body.scopes) - API_KEY_SCOPES
    if bad or not body.scopes:
        raise HTTPException(422, f"scopes must be a non-empty subset of {sorted(API_KEY_SCOPES)}")
    plain, prefix, digest = generate_api_key()
    k = ApiKey(tenant_id=p.tenant_id, name=body.name, prefix=prefix, key_hash=digest, scopes=sorted(set(body.scopes)),
               created_by=p.user.id)
    db.add(k)
    db.flush()
    write_audit(db, "api_key.created", user=p.user, entity_type="api_key", entity_id=k.id,
                details={"name": k.name, "scopes": k.scopes}, ip=client_ip(request))
    db.commit()
    return {"id": k.id, "name": k.name, "prefix": prefix, "scopes": k.scopes, "key": plain,
            "warning": "Store this key now; it is shown only once."}


@router.delete("/api-keys/{key_id}")
def revoke_key(key_id: int, request: Request, p: Principal = Depends(require("users:write")), db: Session = Depends(get_db)):
    k = db.get(ApiKey, key_id)
    if k is None or k.tenant_id != p.tenant_id:
        raise HTTPException(404, "key not found")
    k.revoked = True
    write_audit(db, "api_key.revoked", user=p.user, entity_type="api_key", entity_id=k.id, ip=client_ip(request))
    db.commit()
    return {"ok": True}
