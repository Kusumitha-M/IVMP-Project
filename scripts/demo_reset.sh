#!/usr/bin/env bash
# Create a FRESH local demo instance (SQLite, no Docker) and start the API on it.
#
#   export IVMP_BOOTSTRAP_ADMIN_PASSWORD='…'  IVMP_E2E_ANALYST_PASSWORD='…'   # or put them in a git-ignored env file
#   bash scripts/demo_reset.sh [port] [data-dir]        # default 8000, .tmp/demo-fresh
#
# Steps: new SQLite DB -> schema -> threat intel from ml/data/raw (KEV, EPSS x2, Exploit-DB, CWE, CAPEC) ->
#        NVD records from ml/data/raw/nvd -> start uvicorn (bootstrap admin created from the environment).
# Never touches an existing data directory unless it is the one given, and then only after confirmation (-y skips).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${1:-8000}"
DATA="${2:-$ROOT/.tmp/demo-fresh}"
PY="$ROOT/.venv/Scripts/python.exe"; [ -x "$PY" ] || PY="$ROOT/.venv/bin/python"
: "${IVMP_BOOTSTRAP_ADMIN_PASSWORD:?export IVMP_BOOTSTRAP_ADMIN_PASSWORD first}"

if [ -e "$DATA" ]; then
  if [ "${YES:-}" != "1" ]; then
    read -r -p "Delete existing demo data in $DATA? [y/N] " a; [ "$a" = "y" ] || exit 1
  fi
  rm -rf "$DATA"
fi
mkdir -p "$DATA/storage"
DATA_ABS="$(cd "$DATA" && pwd -W 2>/dev/null || pwd)"
export DATABASE_URL="sqlite:///$DATA_ABS/ivmp.db" IVMP_STORAGE_DIR="$DATA_ABS/storage" PYTHONUTF8=1
export IVMP_SECRET_KEY="${IVMP_SECRET_KEY:-$("$PY" -c 'import secrets; print(secrets.token_urlsafe(48))')}"
export IVMP_CORS_ORIGINS="${IVMP_CORS_ORIGINS:-http://localhost:5173}"

cd "$ROOT/backend"
"$PY" -m app.cli init-db
"$PY" -m app.cli load-ti
"$PY" -m app.cli load-nvd
echo "starting API on http://127.0.0.1:$PORT  (DB: $DATABASE_URL)"
exec "$PY" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT"
