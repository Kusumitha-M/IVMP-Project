"""Generate documentation artefacts from the code itself, so diagrams and API docs cannot drift from the implementation.

    python scripts/gen_docs_artifacts.py
Writes:
  docs/architecture/er_full.mmd       Mermaid ER diagram of all tables (from SQLAlchemy metadata)
  docs/architecture/er_core.mmd       ER diagram of the core vulnerability-management tables
  docs/architecture/data_dictionary.md  every table / column / type / key
  docs/api/openapi.json               OpenAPI 3 specification exported from the FastAPI app
  docs/api/ENDPOINTS.md               endpoint list grouped by tag, with required permission
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "ml" / "src")]
os.environ.setdefault("IVMP_SECRET_KEY", "docs-generation-only-not-a-secret-0123456789")
os.environ.setdefault("DATABASE_URL", "sqlite://")

import app.models  # noqa: E402,F401
from app.db.base import Base  # noqa: E402

CORE = ["tenants", "users", "assets", "scan_imports", "findings", "finding_observations", "cves", "risk_scores",
        "ml_predictions", "remediations", "remediation_findings", "kev_entries", "epss_scores", "risk_acceptances",
        "audit_log"]


def _type(col) -> str:
    t = type(col.type).__name__
    return {"UTCDateTime": "timestamptz", "String": "varchar", "Text": "text", "Integer": "int", "BigInteger": "bigint",
            "Float": "float", "Boolean": "bool", "JSON": "json", "JSONB": "jsonb", "Date": "date", "Numeric": "numeric",
            "LargeBinary": "bytes"}.get(t, t.lower())


def er(tables: list[str] | None, with_columns: bool) -> str:
    md = Base.metadata
    names = [t for t in md.tables if tables is None or t in tables]
    out = ["erDiagram"]
    for name in names:
        tbl = md.tables[name]
        if with_columns:
            out.append(f"  {name} {{")
            for c in tbl.columns:
                key = "PK" if c.primary_key else ("FK" if c.foreign_keys else "")
                out.append(f"    {_type(c)} {c.name} {key}".rstrip())
            out.append("  }")
    for name in names:
        for fk in md.tables[name].foreign_key_constraints:
            ref = fk.referred_table.name
            if ref not in names:
                continue
            col = fk.column_keys[0]
            nullable = all(md.tables[name].c[k].nullable for k in fk.column_keys)
            unique = any(set(u.columns.keys()) == set(fk.column_keys) for u in md.tables[name].constraints
                         if u.__class__.__name__ == "UniqueConstraint")
            left = "|o" if nullable else "||"
            right = "o|" if unique else "o{"
            out.append(f'  {ref} {left}--{right} {name} : "{col}"')
    return "\n".join(out) + "\n"


def data_dictionary() -> str:
    lines = ["# Data dictionary", "", "_Generated from the SQLAlchemy models by `scripts/gen_docs_artifacts.py`._", ""]
    for name, tbl in Base.metadata.tables.items():
        lines += [f"## `{name}`", "", "| Column | Type | Null | Key | References |", "|---|---|---|---|---|"]
        for c in tbl.columns:
            refs = ", ".join(f"{fk.column.table.name}.{fk.column.name}" for fk in c.foreign_keys)
            key = "PK" if c.primary_key else ("FK" if c.foreign_keys else "")
            lines.append(f"| {c.name} | {_type(c)} | {'yes' if c.nullable else 'no'} | {key} | {refs} |")
        uniques = [", ".join(u.columns.keys()) for u in tbl.constraints if u.__class__.__name__ == "UniqueConstraint"]
        if uniques:
            lines += ["", "Unique: " + "; ".join(f"({u})" for u in uniques)]
        lines.append("")
    return "\n".join(lines)


def endpoints(spec: dict) -> str:
    perm_re = re.compile(r'require\("([^"]+)"\)')
    perms: dict[str, str] = {}
    for f in (ROOT / "backend" / "app" / "api" / "v1" / "routes").glob("*.py"):
        src = f.read_text(encoding="utf-8")
        prefix = re.search(r'APIRouter\((?:prefix="([^"]*)")?', src)
        pre = prefix.group(1) or "" if prefix else ""
        for m in re.finditer(r'@router\.(get|post|put|patch|delete)\("([^"]*)"[^\n]*\n(?:@[^\n]*\n)*(?:async )?def \w+\((.*?)\):', src, re.S):
            p = perm_re.search(m.group(3))
            perms[(m.group(1).upper(), "/api/v1" + pre + m.group(2))] = p.group(1) if p else ""
    by_tag: dict[str, list] = {}
    for path, ops in spec["paths"].items():
        for method, op in ops.items():
            by_tag.setdefault((op.get("tags") or ["system"])[0], []).append(
                (path, method.upper(), op.get("summary", ""), perms.get((method.upper(), path), "")))
    lines = ["# REST API endpoints", "",
             f"_Generated from the FastAPI app ({sum(len(v) for v in by_tag.values())} operations). Interactive docs: "
             "`/api/docs`. Machine-readable: [openapi.json](openapi.json)._", "",
             "Authentication: `Authorization: Bearer <access token>` (from `POST /api/v1/auth/login`) or `X-API-Key` "
             "for API keys (scopes `scans:upload`, `scans:read`, `findings:read`, `gate:check`).", ""]
    for tag in sorted(by_tag):
        lines += [f"## {tag}", "", "| Method | Path | Summary | Permission |", "|---|---|---|---|"]
        for path, method, summary, perm in sorted(by_tag[tag]):
            lines.append(f"| {method} | `{path}` | {summary} | {perm or ('public' if 'login' in path or 'health' in path else 'authenticated')} |")
        lines.append("")
    return "\n".join(lines)


def main() -> None:
    arch, api = ROOT / "docs" / "architecture", ROOT / "docs" / "api"
    arch.mkdir(parents=True, exist_ok=True)
    api.mkdir(parents=True, exist_ok=True)
    (arch / "er_full.mmd").write_text(er(None, with_columns=False), encoding="utf-8", newline="\n")
    (arch / "er_core.mmd").write_text(er(CORE, with_columns=True), encoding="utf-8", newline="\n")
    (arch / "data_dictionary.md").write_text(data_dictionary(), encoding="utf-8", newline="\n")
    from app.main import create_app
    spec = create_app().openapi()
    (api / "openapi.json").write_text(json.dumps(spec, indent=1), encoding="utf-8", newline="\n")
    (api / "ENDPOINTS.md").write_text(endpoints(spec), encoding="utf-8", newline="\n")
    print(f"tables={len(Base.metadata.tables)} paths={len(spec['paths'])}")


if __name__ == "__main__":
    main()
