"""IVMP FastAPI application."""
from __future__ import annotations

import logging
import time

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from sqlalchemy import func, select, text

from app.api.v1.routes import admin, assets, auth, dashboard, findings, remediation, reports, risk, scans, users
from app.core.config import get_settings
from app.db.session import SessionLocal

log = logging.getLogger("ivmp")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

REQUESTS = Counter("ivmp_http_requests_total", "HTTP requests", ["method", "route", "status"])
LATENCY = Histogram("ivmp_http_request_seconds", "Request latency", ["route"])
OPEN_FINDINGS = Gauge("ivmp_open_findings", "Open findings by band", ["band"])
SCANS = Gauge("ivmp_scans", "Scan imports by status", ["status"])
MODEL_UP = Gauge("ivmp_model_available", "1 if the trained ML model is loaded")


def bootstrap() -> None:
    """First start: create the default organisation and an admin from environment variables (never hard-coded)."""
    from app.core.audit import write_audit
    from app.core.security import hash_password, validate_password_strength
    from app.models import Tenant, User
    s = get_settings()
    with SessionLocal() as db:
        if db.execute(select(func.count()).select_from(User)).scalar():
            return
        if not s.ivmp_bootstrap_admin_password:
            log.warning("No users exist and IVMP_BOOTSTRAP_ADMIN_PASSWORD is not set – no admin created.")
            return
        validate_password_strength(s.ivmp_bootstrap_admin_password)
        tenant = db.execute(select(Tenant)).scalars().first() or Tenant(name="Default Organisation")
        db.add(tenant)
        db.flush()
        admin_user = User(tenant_id=tenant.id, email=s.ivmp_bootstrap_admin_email.lower(), full_name="Administrator",
                          role="admin", hashed_password=hash_password(s.ivmp_bootstrap_admin_password))
        db.add(admin_user)
        db.flush()
        write_audit(db, "system.bootstrap_admin", user=admin_user, details={"email": admin_user.email})
        db.commit()
        log.info("bootstrap admin %s created", admin_user.email)


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(title="IVMP – Intelligent Vulnerability Management Platform", version="1.0.0",
                  docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)
    app.add_middleware(CORSMiddleware, allow_origins=s.cors_origins, allow_credentials=True,
                       allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                       allow_headers=["Authorization", "Content-Type", "X-API-Key"])

    @app.middleware("http")
    async def metrics_and_headers(request: Request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        route = request.scope.get("route")
        path = getattr(route, "path", "unmatched")
        REQUESTS.labels(request.method, path, response.status_code).inc()
        LATENCY.labels(path).observe(time.perf_counter() - start)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):  # never leak stack traces to clients
        log.exception("unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    for r in (auth, users, assets, scans, findings, remediation, risk, dashboard, reports, admin):
        app.include_router(r.router, prefix="/api/v1")

    @app.get("/api/health", tags=["system"])
    def health():
        db_ok = True
        try:
            with SessionLocal() as db:
                db.execute(text("SELECT 1"))
        except Exception:  # noqa: BLE001
            db_ok = False
        from app.ml_serving.predictor import ModelService
        svc = ModelService.get()
        return {"status": "ok" if db_ok else "degraded", "database": db_ok, "model_version": svc.version,
                "model_available": svc.available}

    @app.get("/metrics", include_in_schema=False)
    def metrics():
        from app.ml_serving.predictor import ModelService
        from app.models import Finding, ScanImport
        from app.models.findings import OPEN_STATUSES
        try:
            with SessionLocal() as db:
                counts = dict(db.execute(select(Finding.risk_band, func.count()).where(
                    Finding.status.in_(OPEN_STATUSES)).group_by(Finding.risk_band)).all())
                for b in ("Critical", "High", "Medium", "Low"):
                    OPEN_FINDINGS.labels(b).set(counts.get(b, 0))
                for st, n in db.execute(select(ScanImport.status, func.count()).group_by(ScanImport.status)).all():
                    SCANS.labels(st).set(n)
        except Exception:  # noqa: BLE001
            log.warning("metrics: database unavailable")
        MODEL_UP.set(1 if ModelService.get().available else 0)
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.on_event("startup")
    def _startup():
        try:
            bootstrap()
        except Exception:  # noqa: BLE001
            log.exception("bootstrap failed")
        from app.ml_serving.predictor import ModelService
        svc = ModelService.get()
        log.info("model %s available=%s %s", svc.version, svc.available, svc.load_error or "")
        try:
            with SessionLocal() as db:
                svc.register(db)
                db.commit()
        except Exception:  # noqa: BLE001
            log.warning("model registry update skipped (database unavailable?)")

    return app


app = create_app()
