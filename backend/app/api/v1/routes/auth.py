"""Authentication: password + optional TOTP MFA, account lockout, rate limiting, JWT access/refresh tokens."""
from __future__ import annotations

from datetime import timedelta

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.common import user_out
from app.auth.deps import Principal, client_ip, get_principal
from app.core import ratelimit
from app.core.audit import write_audit
from app.core.config import get_settings
from app.core.security import (
    create_token, decode_token, hash_password, new_totp_secret, totp_uri, validate_password_strength, verify_password,
    verify_totp,
)
from app.db.base import utcnow
from app.db.session import get_db
from app.models import User

router = APIRouter(prefix="/auth", tags=["auth"])
_DUMMY_HASH = hash_password("timing-equaliser-not-a-real-password")


class LoginIn(BaseModel):
    email: str = Field(max_length=255)
    password: str = Field(max_length=256)
    totp: str | None = Field(default=None, max_length=10)


class RefreshIn(BaseModel):
    refresh_token: str


class PasswordChangeIn(BaseModel):
    current_password: str
    new_password: str


class TotpIn(BaseModel):
    code: str


def _tokens(user: User) -> dict:
    return {"access_token": create_token(str(user.id), "access", {"role": user.role}),
            "refresh_token": create_token(str(user.id), "refresh"), "token_type": "bearer",
            "expires_in": get_settings().ivmp_access_token_minutes * 60, "user": user_out(user)}


@router.post("/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request) or "unknown"
    s = get_settings()
    if not ratelimit.allow(f"login:{ip}", 20) or not ratelimit.allow(f"login-user:{body.email.lower()}", 10):
        raise HTTPException(429, "Too many login attempts, try again in a minute")
    user = db.execute(select(User).where(func.lower(User.email) == body.email.lower().strip())).scalar()
    if user is None:
        verify_password(body.password, _DUMMY_HASH)  # equalise timing: no user enumeration
        write_audit(db, "auth.login_failed", details={"email": body.email[:255], "reason": "unknown_user"}, ip=ip)
        db.commit()
        raise HTTPException(401, "Invalid email or password")
    now = utcnow()
    if user.locked_until and user.locked_until > now:
        write_audit(db, "auth.login_blocked", user=user, details={"reason": "locked"}, ip=ip)
        db.commit()
        raise HTTPException(423, "Account temporarily locked after repeated failures")
    if not user.is_active or not verify_password(body.password, user.hashed_password):
        user.failed_logins = (user.failed_logins or 0) + 1
        details = {"reason": "inactive" if not user.is_active else "bad_password", "failures": user.failed_logins}
        if user.failed_logins >= s.ivmp_lockout_threshold:
            user.locked_until, user.failed_logins = now + timedelta(minutes=s.ivmp_lockout_minutes), 0
            details["locked_minutes"] = s.ivmp_lockout_minutes
        write_audit(db, "auth.login_failed", user=user, details=details, ip=ip)
        db.commit()
        raise HTTPException(401, "Invalid email or password")
    if user.mfa_enabled:
        if not body.totp:
            raise HTTPException(401, "MFA code required", headers={"X-MFA-Required": "true"})
        if not verify_totp(user.mfa_secret, body.totp):
            user.failed_logins = (user.failed_logins or 0) + 1
            write_audit(db, "auth.login_failed", user=user, details={"reason": "bad_totp"}, ip=ip)
            db.commit()
            raise HTTPException(401, "Invalid MFA code")
    user.failed_logins, user.locked_until, user.last_login = 0, None, now
    write_audit(db, "auth.login", user=user, ip=ip)
    db.commit()
    return _tokens(user)


@router.post("/refresh")
def refresh(body: RefreshIn, db: Session = Depends(get_db)):
    try:
        payload = decode_token(body.refresh_token, "refresh")
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid refresh token") from None
    user = db.get(User, int(payload["sub"]))
    if not user or not user.is_active:
        raise HTTPException(401, "User inactive")
    return _tokens(user)


@router.get("/me")
def me(p: Principal = Depends(get_principal)):
    if p.user is None:
        return {"api_key": p.api_key.name, "scopes": sorted(p.scopes), "tenant_id": p.tenant_id}
    from app.auth.rbac import PERMISSIONS
    return {**user_out(p.user), "tenant_id": p.tenant_id, "permissions": sorted(PERMISSIONS.get(p.role, set()))}


@router.post("/password")
def change_password(body: PasswordChangeIn, request: Request, p: Principal = Depends(get_principal),
                    db: Session = Depends(get_db)):
    if p.user is None:
        raise HTTPException(403, "API keys cannot change passwords")
    user = db.get(User, p.user.id)
    if not verify_password(body.current_password, user.hashed_password):
        raise HTTPException(400, "Current password is incorrect")
    try:
        validate_password_strength(body.new_password)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    user.hashed_password = hash_password(body.new_password)
    write_audit(db, "auth.password_changed", user=user, ip=client_ip(request))
    db.commit()
    return {"ok": True}


@router.post("/mfa/setup")
def mfa_setup(p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    if p.user is None:
        raise HTTPException(403, "users only")
    user = db.get(User, p.user.id)
    if user.mfa_enabled:
        raise HTTPException(400, "MFA already enabled")
    user.mfa_secret = new_totp_secret()
    db.commit()
    return {"secret": user.mfa_secret, "otpauth_uri": totp_uri(user.mfa_secret, user.email)}


@router.post("/mfa/enable")
def mfa_enable(body: TotpIn, request: Request, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    user = db.get(User, p.user.id) if p.user else None
    if user is None or not user.mfa_secret:
        raise HTTPException(400, "call /auth/mfa/setup first")
    if not verify_totp(user.mfa_secret, body.code):
        raise HTTPException(400, "invalid code")
    user.mfa_enabled = True
    write_audit(db, "auth.mfa_enabled", user=user, ip=client_ip(request))
    db.commit()
    return {"ok": True}


@router.post("/mfa/disable")
def mfa_disable(body: TotpIn, request: Request, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    user = db.get(User, p.user.id) if p.user else None
    if user is None or not user.mfa_enabled or not verify_totp(user.mfa_secret, body.code):
        raise HTTPException(400, "invalid code")
    user.mfa_enabled, user.mfa_secret = False, None
    write_audit(db, "auth.mfa_disabled", user=user, ip=client_ip(request))
    db.commit()
    return {"ok": True}
