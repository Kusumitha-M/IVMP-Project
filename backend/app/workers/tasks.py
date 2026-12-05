"""Background jobs. IVMP_TASK_BACKEND=inline runs them in a worker thread of the API process (single-machine
demo); IVMP_TASK_BACKEND=celery sends them to Celery workers via Redis (Phase 2, docker-compose `worker`/`beat`)."""
from __future__ import annotations

import logging
import threading

from app.core.config import get_settings
from app.db.session import SessionLocal

log = logging.getLogger(__name__)


# ----------------------------------------------------------------------------- job bodies (backend independent)
def job_process_scan(scan_id: int) -> dict:
    from app.ingestion.service import IngestionError, process_scan
    with SessionLocal() as db:
        try:
            return process_scan(db, scan_id)
        except IngestionError as exc:
            return {"error": str(exc)}


def job_sync_feeds() -> list[dict]:
    from app.threat_intel.service import sync_all, sync_nvd_modified
    with SessionLocal() as db:
        out = sync_all(db)
        if get_settings().ivmp_nvd_on_demand:
            out.append(sync_nvd_modified(db, days=2))
        return out


def job_rescore_all() -> dict:
    from app.models import Tenant
    from app.remediation.engine import generate_for_tenant
    from app.risk.service import rescore_tenant
    out = {}
    with SessionLocal() as db:
        for t in db.query(Tenant).all():
            out[t.id] = rescore_tenant(db, t.id)
            generate_for_tenant(db, t.id, use_osv=get_settings().ivmp_nvd_on_demand)
            db.commit()
    return out


def job_daily() -> dict:
    """SLA digest, risk-acceptance expiry and anomaly detection for every tenant."""
    from app.integrations.notify import notify_sla
    from app.ml_serving.anomaly import run_anomaly_detection
    from app.models import Tenant
    from app.risk.acceptance import expire_acceptances
    out = {}
    with SessionLocal() as db:
        for t in db.query(Tenant).all():
            out[t.id] = {"sla": notify_sla(db, t.id), "expired_acceptances": expire_acceptances(db, t.id),
                         "anomalies": run_anomaly_detection(db, t.id)}
            db.commit()
    return out


JOBS = {"process_scan": job_process_scan, "sync_feeds": job_sync_feeds, "rescore_all": job_rescore_all,
        "daily": job_daily}


def dispatch(name: str, *args) -> str:
    """Queue a job; returns 'celery:<id>' or 'inline'."""
    if get_settings().ivmp_task_backend == "celery":
        from app.workers.celery_app import celery_app
        res = celery_app.send_task(f"ivmp.{name}", args=list(args))
        return f"celery:{res.id}"

    def _run():
        try:
            JOBS[name](*args)
        except Exception:  # noqa: BLE001
            log.exception("inline job %s failed", name)
    threading.Thread(target=_run, name=f"ivmp-{name}", daemon=True).start()
    return "inline"
