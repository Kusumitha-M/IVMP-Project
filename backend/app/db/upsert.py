"""Dialect-aware INSERT ... ON CONFLICT helper (PostgreSQL in production, SQLite in unit/integration tests)."""
from __future__ import annotations

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session


def insert_for(db: Session):
    return pg_insert if db.bind.dialect.name == "postgresql" else sqlite_insert


def upsert(db: Session, model, rows: list[dict], conflict_cols: list[str], chunk: int = 2000,
           update_cols: list[str] | None = None) -> None:
    if not rows:
        return
    cols = update_cols if update_cols is not None else [c for c in rows[0] if c not in conflict_cols]
    insert = insert_for(db)
    if insert is sqlite_insert:
        chunk = min(chunk, max(1, 30000 // max(1, len(rows[0]))))  # SQLite bound-parameter limit
    for i in range(0, len(rows), chunk):
        stmt = insert(model).values(rows[i:i + chunk])
        if cols:
            stmt = stmt.on_conflict_do_update(index_elements=conflict_cols, set_={c: stmt.excluded[c] for c in cols})
        else:
            stmt = stmt.on_conflict_do_nothing(index_elements=conflict_cols)
        db.execute(stmt)
