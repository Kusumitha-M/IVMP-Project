"""FastAPI dependencies: authentication (JWT bearer or API key) and permission checks."""
from __future__ import annotations

from dataclasses import dataclass, field

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.auth.rbac import SCOPED_ROLES, has_permission
from app.core import ratelimit
from app.core.config import get_settings
from app.core.security import decode_token, hash_api_key
from app.db.base import utcnow
from app.db.session import get_db
from app.models import ApiKey, Asset, User

bearer = HTTPBearer(auto_error=False)


@dataclass
class Principal:
    tenant_id: int
    role: str
    user: User | None = None
    api_key: ApiKey | None = None
    scopes: set[str] = field(default_factory=set)

    @property
    def id(self):
        return self.user.id if self.user else None

    @property
    def email(self):
        return self.user.email if self.user else f"api-key:{self.api_key.name}"

    def can(self, perm: str) -> bool:
        if self.api_key is not None:
            return perm in self.scopes
        return has_permission(self.role, perm)

    @property
    def scoped(self) -> bool:
        return self.user is not None and self.role in SCOPED_ROLES


def _unauthorized(detail="Not authenticated"):
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"})


def get_principal(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(bearer),
                  db: Session = Depends(get_db)) -> Principal:
    api_key = request.headers.get("X-API-Key")
    if api_key:
        key = db.execute(select(ApiKey).where(ApiKey.key_hash == hash_api_key(api_key), ApiKey.revoked.is_(False))).scalar()
        if not key:
            raise _unauthorized("Invalid API key")
        if not ratelimit.allow(f"key:{key.id}", get_settings().ivmp_rate_limit_per_minute):
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Rate limit exceeded")
        key.last_used = utcnow()
        db.commit()
        return Principal(tenant_id=key.tenant_id, role="api_key", api_key=key, scopes=set(key.scopes or []))
    if creds is None:
        raise _unauthorized()
    try:
        payload = decode_token(creds.credentials, "access")
    except jwt.PyJWTError:
        raise _unauthorized("Invalid or expired token") from None
    user = db.get(User, int(payload["sub"]))
    if not user or not user.is_active:
        raise _unauthorized("User inactive")
    request.state.user_email = user.email
    return Principal(tenant_id=user.tenant_id, role=user.role, user=user)


def require(permission: str):
    def checker(p: Principal = Depends(get_principal)) -> Principal:
        if not p.can(permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Missing permission: {permission}")
        return p
    return checker


def asset_scope_clause(p: Principal):
    """SQL filter restricting developers to assets they own or that belong to their team."""
    if not p.scoped:
        return None
    conds = [Asset.owner_id == p.user.id]
    if p.user.team:
        conds.append(Asset.owner_team == p.user.team)
    return or_(*conds)


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None
