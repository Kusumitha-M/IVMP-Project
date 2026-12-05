"""Test configuration.

By default tests run against a throw-away SQLite database. Set IVMP_TEST_DATABASE_URL (e.g. the `ivmp_test`
PostgreSQL database from docker-compose) to run the same suite against PostgreSQL.
Environment must be set before any `app.*` module creates the engine.
"""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="ivmp-test-", dir=os.environ.get("TMP")))
os.environ["DATABASE_URL"] = os.environ.get("IVMP_TEST_DATABASE_URL", f"sqlite:///{(_TMP / 'test.db').as_posix()}")
os.environ["IVMP_STORAGE_DIR"] = str(_TMP / "storage")
os.environ["IVMP_NVD_ON_DEMAND"] = "false"     # tests never call external services
os.environ["IVMP_TASK_BACKEND"] = "inline"
os.environ["SMTP_HOST"] = ""
os.environ["SLACK_WEBHOOK_URL"] = ""
os.environ["JIRA_BASE_URL"] = ""
os.environ.setdefault("IVMP_SECRET_KEY", "test-only-secret-key-not-used-anywhere-else-0123456789")

import pytest  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
REAL = FIXTURES / "real"
RAW = Path(__file__).resolve().parents[2] / "ml" / "data" / "raw"


@pytest.fixture(scope="session")
def engine():
    from app.db.base import Base
    from app.db.session import engine as eng
    import app.models  # noqa: F401
    Base.metadata.drop_all(eng)
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()
    shutil.rmtree(_TMP, ignore_errors=True)


@pytest.fixture()
def db(engine):
    from app.db.base import Base
    from app.db.session import SessionLocal
    from app.core import ratelimit
    with engine.begin() as conn:
        for table in reversed(Base.metadata.sorted_tables):
            conn.execute(table.delete())
    ratelimit.reset()
    s = SessionLocal()
    yield s
    s.close()


@pytest.fixture()
def tenant(db):
    from app.models import Tenant
    t = Tenant(name="Test Org")
    db.add(t)
    db.commit()
    return t


@pytest.fixture()
def make_user(db, tenant):
    from app.core.security import hash_password
    from app.models import User

    def _make(role="analyst", email=None, password="Str0ng!Passw0rd", team=None):
        u = User(tenant_id=tenant.id, email=email or f"{role}@test.local", full_name=role.title(),
                 hashed_password=hash_password(password), role=role, team=team)
        db.add(u)
        db.commit()
        return u
    return _make


def latest_raw(kind: str) -> Path | None:
    files = sorted((RAW / kind).glob("*")) if (RAW / kind).exists() else []
    return files[-1] if files else None
