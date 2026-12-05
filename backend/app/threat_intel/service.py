"""Threat-intelligence synchronisation (synopsis Module 4).

Feeds: CISA KEV, FIRST EPSS, Exploit-DB, MITRE CWE + CAPEC (-> ATT&CK), NVD (on demand / incremental).
Raw feed parsing lives in the shared `ivmp_ml.sources` / `ivmp_ml.nvd` modules.
"""
from __future__ import annotations

import gzip
import io
import json
import logging
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
from ivmp_ml import sources
from ivmp_ml.nvd import NvdClient, parse_cve, read_jsonl_gz
from sqlalchemy import delete, func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.base import utcnow
from app.models import AttackTechnique, Cve, CweEntry, EpssScore, Exploit, FeedStatus, KevEntry

log = logging.getLogger(__name__)
CVE_COLUMNS = [c.name for c in Cve.__table__.columns]
STALE_AFTER = {"kev": timedelta(days=2), "epss": timedelta(days=2), "exploitdb": timedelta(days=8),
               "cwe": timedelta(days=60), "capec": timedelta(days=60), "nvd": timedelta(days=2)}


def _status(db: Session, feed: str) -> FeedStatus:
    st = db.get(FeedStatus, feed)
    if st is None:
        st = FeedStatus(feed=feed)
        db.add(st)
    return st


def _run_feed(db: Session, feed: str, fn, *args) -> dict:
    st = _status(db, feed)
    st.last_attempt = utcnow()
    db.commit()
    try:
        result = fn(db, *args)
        st = _status(db, feed)
        st.last_success, st.records, st.version, st.last_error = utcnow(), result["records"], result.get("version"), None
        db.commit()
        log.info("feed %s synced: %s", feed, result)
        return {"feed": feed, "ok": True, **result}
    except Exception as exc:  # noqa: BLE001 - record any feed failure, never crash the platform
        db.rollback()
        st = _status(db, feed)
        st.last_error = f"{type(exc).__name__}: {exc}"[:2000]
        db.commit()
        log.exception("feed %s failed", feed)
        return {"feed": feed, "ok": False, "error": st.last_error}


def _chunked_upsert(db: Session, model, rows: list[dict], conflict_cols: list[str], chunk: int = 2000) -> None:
    if not rows:
        return
    cols = [c for c in rows[0] if c not in conflict_cols]
    for i in range(0, len(rows), chunk):
        stmt = pg_insert(model).values(rows[i:i + chunk])
        if cols:
            stmt = stmt.on_conflict_do_update(index_elements=conflict_cols, set_={c: stmt.excluded[c] for c in cols})
        else:
            stmt = stmt.on_conflict_do_nothing(index_elements=conflict_cols)
        db.execute(stmt)


# ------------------------------------------------------------------ KEV
def _load_kev(db: Session, raw: bytes | None = None) -> dict:
    raw = raw or sources.download_kev()
    df, meta = sources.parse_kev(raw)
    rows = [{k: r[k] for k in ("cve_id", "vendor", "product", "name", "date_added", "due_date", "ransomware_use",
                               "short_description", "required_action")} for r in df.to_dict("records")]
    _chunked_upsert(db, KevEntry, rows, ["cve_id"])
    db.commit()
    return {"records": len(rows), "version": meta.get("catalog_version")}


def sync_kev(db: Session, raw: bytes | None = None) -> dict:
    return _run_feed(db, "kev", _load_kev, raw)


# ------------------------------------------------------------------ EPSS
def _load_epss(db: Session, raw: bytes | None = None) -> dict:
    raw = raw or sources.download_epss(None)
    df, meta = sources.parse_epss(raw)
    score_date = date.fromisoformat(meta["score_date"][:10]) if meta.get("score_date") else date.today()
    buf = io.StringIO()
    df.assign(score_date=score_date.isoformat())[["cve_id", "score_date", "epss", "percentile"]].to_csv(
        buf, index=False, header=False)
    conn = db.connection().connection  # raw psycopg connection for COPY
    with conn.cursor() as cur:
        cur.execute("CREATE TEMP TABLE IF NOT EXISTS epss_stage (cve_id text, score_date date, epss float8, percentile float8) ON COMMIT DROP")
        with cur.copy("COPY epss_stage FROM STDIN WITH (FORMAT csv)") as cp:
            cp.write(buf.getvalue())
        cur.execute("""INSERT INTO epss_scores (cve_id, score_date, epss, percentile)
                       SELECT cve_id, score_date, epss, percentile FROM epss_stage
                       ON CONFLICT (cve_id, score_date) DO UPDATE SET epss = EXCLUDED.epss, percentile = EXCLUDED.percentile""")
    # keep the latest score date plus the previous one (for "EPSS movers")
    dates = [d for (d,) in db.execute(select(EpssScore.score_date).distinct().order_by(EpssScore.score_date.desc()))]
    if len(dates) > 2:
        db.execute(delete(EpssScore).where(EpssScore.score_date < dates[1]))
    db.commit()
    return {"records": len(df), "version": f"{meta.get('model_version', '')} {score_date}"}


def sync_epss(db: Session, raw: bytes | None = None) -> dict:
    return _run_feed(db, "epss", _load_epss, raw)


# ------------------------------------------------------------------ Exploit-DB
def _load_exploitdb(db: Session, raw: bytes | None = None) -> dict:
    df = sources.parse_exploitdb(raw or sources.download_exploitdb())
    rows = [{"cve_id": r["cve_id"], "source": "exploit-db", "source_id": str(r["edb_id"]), "title": (r["title"] or "")[:500],
             "date_published": r["date_published"] if pd.notna(r["date_published"]) else None,
             "exploit_type": r["type"], "verified": bool(r["verified"]), "is_metasploit": bool(r["is_metasploit"])}
            for r in df.to_dict("records")]
    _chunked_upsert(db, Exploit, rows, ["source", "source_id", "cve_id"])
    db.commit()
    return {"records": len(rows)}


def sync_exploitdb(db: Session, raw: bytes | None = None) -> dict:
    return _run_feed(db, "exploitdb", _load_exploitdb, raw)


# ------------------------------------------------------------------ CWE + CAPEC -> ATT&CK
def _load_cwe(db: Session, raw: bytes | None = None) -> dict:
    df = sources.parse_cwe(raw or sources.download_cwe())
    rows = [{"cwe_id": r["cwe_id"], "name": r["name"][:500], "capec_ids": list(r["capec_ids"])} for r in df.to_dict("records")]
    _chunked_upsert(db, CweEntry, rows, ["cwe_id"])
    db.commit()
    return {"records": len(rows)}


def _load_capec(db: Session, raw: bytes | None = None) -> dict:
    df = sources.parse_capec(raw or sources.download_capec())
    db.execute(delete(AttackTechnique))
    rows = [{"capec_id": r["capec_id"], "capec_name": r["name"][:300], "technique_id": tid, "technique_name": tname[:300]}
            for r in df.to_dict("records") for tid, tname in r["attack_techniques"]]
    if rows:
        db.execute(pg_insert(AttackTechnique).values(rows))
    db.commit()
    return {"records": len(rows)}


def sync_cwe(db: Session, raw: bytes | None = None) -> dict:
    return _run_feed(db, "cwe", _load_cwe, raw)


def sync_capec(db: Session, raw: bytes | None = None) -> dict:
    return _run_feed(db, "capec", _load_capec, raw)


def sync_all(db: Session) -> list[dict]:
    return [sync_kev(db), sync_epss(db), sync_exploitdb(db), sync_cwe(db), sync_capec(db)]


# ------------------------------------------------------------------ NVD
def _cve_row(parsed: dict) -> dict:
    row = {k: parsed.get(k) for k in CVE_COLUMNS if k in parsed}
    row["source"] = "nvd"
    row["fetched_at"] = utcnow()
    return row


def upsert_cves(db: Session, parsed_records: list[dict]) -> int:
    rows = [_cve_row(p) for p in parsed_records]
    _chunked_upsert(db, Cve, rows, ["cve_id"], chunk=500)
    return len(rows)


def get_or_fetch_cve(db: Session, cve_id: str, client: NvdClient | None = None, allow_network: bool | None = None) -> Cve | None:
    """Return the local CVE; fetch on demand from NVD if missing (or a stub if NVD has no record yet)."""
    cve_id = cve_id.upper().strip()
    cve = db.get(Cve, cve_id)
    if cve is not None and cve.source == "nvd":
        return cve
    allow = get_settings().ivmp_nvd_on_demand if allow_network is None else allow_network
    if not allow:
        return cve
    own = client is None
    client = client or NvdClient(api_key=get_settings().nvd_api_key)
    try:
        item = client.fetch_cve(cve_id)
    except Exception as exc:  # noqa: BLE001
        log.warning("NVD lookup failed for %s: %s", cve_id, exc)
        item = None
    finally:
        if own:
            client.close()
    if item:
        upsert_cves(db, [parse_cve(item)])
        db.commit()
        return db.get(Cve, cve_id)
    if cve is None:
        db.add(Cve(cve_id=cve_id, description="", source="stub"))
        db.commit()
    return db.get(Cve, cve_id)


def sync_nvd_modified(db: Session, days: int = 1) -> dict:
    """Incremental update of CVEs already stored locally (by lastModified)."""
    def _run(db_: Session) -> dict:
        until = datetime.now(timezone.utc)
        since = until - timedelta(days=days)
        known = set(db_.execute(select(Cve.cve_id)).scalars())
        client = NvdClient(api_key=get_settings().nvd_api_key)
        updated = []
        try:
            for item in client.iter_modified(since, until):
                if item["cve"]["id"] in known:
                    updated.append(parse_cve(item))
        finally:
            client.close()
        upsert_cves(db_, updated)
        db_.commit()
        return {"records": len(updated)}
    return _run_feed(db, "nvd", _run)


def load_nvd_files(db: Session, paths: list[Path], only_ids: set[str] | None = None) -> int:
    """Bulk-load NVD JSONL.GZ files produced by `ivmp_ml.collect nvd` (avoids API calls)."""
    batch, total = [], 0
    for p in paths:
        for item in read_jsonl_gz(p):
            if only_ids is not None and item["cve"]["id"] not in only_ids:
                continue
            batch.append(parse_cve(item))
            if len(batch) >= 2000:
                total += upsert_cves(db, batch)
                db.commit()
                batch = []
    if batch:
        total += upsert_cves(db, batch)
        db.commit()
    return total


# ------------------------------------------------------------------ status + offline snapshots
def feed_health(db: Session) -> list[dict]:
    now = utcnow()
    out = []
    for feed in ("kev", "epss", "exploitdb", "cwe", "capec", "nvd"):
        st = db.get(FeedStatus, feed)
        last = st.last_success if st else None
        out.append({"feed": feed, "last_success": last, "last_attempt": st.last_attempt if st else None,
                    "records": st.records if st else 0, "version": st.version if st else None,
                    "last_error": st.last_error if st else None,
                    "stale": last is None or (now - last) > STALE_AFTER[feed]})
    out.append({"feed": "cves_local", "records": db.execute(select(func.count()).select_from(Cve)).scalar(),
                "stale": False, "last_success": None, "last_attempt": None, "version": None, "last_error": None})
    return out


SNAPSHOT_TABLES = ("kev_entries", "epss_scores", "exploits", "cwe_entries", "capec_attack_map", "cves", "feed_status")


def export_snapshot(db: Session, path: Path) -> dict:
    """Write an offline threat-intel bundle (for air-gapped deployments, synopsis Module 4)."""
    counts = {}
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        for table in SNAPSHOT_TABLES:
            rows = db.execute(text(f"SELECT row_to_json(t) FROM {table} t")).scalars().all()  # noqa: S608 (fixed list)
            fh.write(json.dumps({"table": table, "rows": rows}, default=str) + "\n")
            counts[table] = len(rows)
    return counts


def import_snapshot(db: Session, path: Path) -> dict:
    models = {"kev_entries": (KevEntry, ["cve_id"]), "epss_scores": (EpssScore, ["cve_id", "score_date"]),
              "exploits": (Exploit, ["source", "source_id", "cve_id"]), "cwe_entries": (CweEntry, ["cwe_id"]),
              "cves": (Cve, ["cve_id"]), "feed_status": (FeedStatus, ["feed"])}
    counts = {}
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            block = json.loads(line)
            table, rows = block["table"], block["rows"]
            if table == "capec_attack_map":
                db.execute(delete(AttackTechnique))
                if rows:
                    db.execute(pg_insert(AttackTechnique).values([{k: v for k, v in r.items() if k != "id"} for r in rows]))
            elif table in models:
                model, keys = models[table]
                _chunked_upsert(db, model, rows, keys)
            counts[table] = len(rows)
            db.commit()
    return counts
