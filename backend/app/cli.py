"""IVMP administration CLI.

    python -m app.cli init-db                      # Alembic (PostgreSQL) or create_all (SQLite demo/test DB)
    python -m app.cli create-admin EMAIL           # password read from IVMP_BOOTSTRAP_ADMIN_PASSWORD (never a CLI arg)
    python -m app.cli load-ti [--raw ml/data/raw]  # load KEV/EPSS/Exploit-DB/CWE/CAPEC from downloaded files (offline)
    python -m app.cli load-nvd [--only-findings]   # bulk-load NVD JSONL files (all CVEs, or only CVEs present in findings)
    python -m app.cli sync-feeds                   # download + load the live feeds (network)
    python -m app.cli rescore                      # recompute all risk scores + remediation
    python -m app.cli verify-audit                 # verify the audit hash chain
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from sqlalchemy import select

REPO = Path(__file__).resolve().parents[2]
log = logging.getLogger("ivmp.cli")


def init_db() -> None:
    from app.db.session import engine
    if engine.dialect.name == "postgresql":
        from alembic import command
        from alembic.config import Config
        cfg = Config(str(REPO / "backend" / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO / "backend" / "alembic"))
        command.upgrade(cfg, "head")
    else:
        import app.models  # noqa: F401
        from app.db.base import Base
        Base.metadata.create_all(engine)
    print(f"database schema ready ({engine.dialect.name})")


def create_admin(email: str) -> None:
    import os

    from app.core.audit import write_audit
    from app.core.security import hash_password, validate_password_strength
    from app.db.session import SessionLocal
    from app.models import Tenant, User
    pw = os.environ.get("IVMP_BOOTSTRAP_ADMIN_PASSWORD")
    if not pw:
        sys.exit("set IVMP_BOOTSTRAP_ADMIN_PASSWORD in the environment (.env) first")
    validate_password_strength(pw)
    with SessionLocal() as db:
        if db.execute(select(User).where(User.email == email.lower())).scalar():
            sys.exit(f"{email} already exists")
        tenant = db.execute(select(Tenant)).scalars().first()
        if tenant is None:
            tenant = Tenant(name="Default Organisation")
            db.add(tenant)
            db.flush()
        u = User(tenant_id=tenant.id, email=email.lower(), full_name="Administrator", role="admin", hashed_password=hash_password(pw))
        db.add(u)
        db.flush()
        write_audit(db, "system.admin_created_cli", user=u)
        db.commit()
    print(f"admin {email} created")


def _latest(folder: Path, pattern: str, n: int = 1) -> list[Path]:
    return sorted(folder.glob(pattern))[-n:]


def load_ti(raw: Path) -> None:
    from app.db.session import SessionLocal
    from app.threat_intel import service as ti
    with SessionLocal() as db:
        results = []
        for feed, path in (("kev", _latest(raw / "kev", "kev_*.json")), ("exploitdb", _latest(raw / "exploitdb", "*.csv")),
                           ("cwe", _latest(raw / "mitre", "cwe_*.zip")), ("capec", _latest(raw / "mitre", "capec_*.zip"))):
            if not path:
                results.append({"feed": feed, "ok": False, "error": "raw file missing"})
                continue
            results.append(getattr(ti, f"sync_{feed}")(db, path[0].read_bytes()))
        # two most recent EPSS files -> current scores + "EPSS movers"
        for p in _latest(raw / "epss", "epss_*.csv.gz", 2):
            results.append({**ti.sync_epss(db, p.read_bytes()), "file": p.name})
    for r in results:
        print(json.dumps(r, default=str))


def load_nvd(raw: Path, only_findings: bool) -> None:
    from app.db.session import SessionLocal
    from app.models import Finding
    from app.db.base import utcnow
    from app.threat_intel.service import _status, load_nvd_files
    files = sorted((raw / "nvd").glob("nvd_*.jsonl.gz"))
    if not files:
        sys.exit(f"no NVD files in {raw / 'nvd'} (run `python -m ivmp_ml.collect nvd` first)")
    with SessionLocal() as db:
        ids = set(db.execute(select(Finding.cve_id).where(Finding.cve_id.is_not(None))).scalars()) if only_findings else None
        n = load_nvd_files(db, files, only_ids=ids)
        st = _status(db, "nvd")  # record the offline bulk load so feed health reflects it
        st.last_attempt = st.last_success = utcnow()
        st.records, st.last_error = n, None
        st.version = f"bulk files {files[0].name} .. {files[-1].name}" + (" (finding CVEs only)" if only_findings else "")
        db.commit()
    print(f"loaded {n} NVD records")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    ap = argparse.ArgumentParser(prog="python -m app.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db")
    p = sub.add_parser("create-admin")
    p.add_argument("email")
    p = sub.add_parser("load-ti")
    p.add_argument("--raw", type=Path, default=REPO / "ml" / "data" / "raw")
    p = sub.add_parser("load-nvd")
    p.add_argument("--raw", type=Path, default=REPO / "ml" / "data" / "raw")
    p.add_argument("--only-findings", action="store_true")
    sub.add_parser("sync-feeds")
    sub.add_parser("rescore")
    sub.add_parser("verify-audit")
    a = ap.parse_args()
    if a.cmd == "init-db":
        init_db()
    elif a.cmd == "create-admin":
        create_admin(a.email)
    elif a.cmd == "load-ti":
        load_ti(a.raw)
    elif a.cmd == "load-nvd":
        load_nvd(a.raw, a.only_findings)
    elif a.cmd == "sync-feeds":
        from app.workers.tasks import job_sync_feeds
        print(json.dumps(job_sync_feeds(), default=str, indent=1))
    elif a.cmd == "rescore":
        from app.workers.tasks import job_rescore_all
        print(job_rescore_all())
    elif a.cmd == "verify-audit":
        from app.core.audit import verify_chain
        from app.db.session import SessionLocal
        with SessionLocal() as db:
            print(verify_chain(db))


if __name__ == "__main__":
    main()
