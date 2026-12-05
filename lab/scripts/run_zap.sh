#!/usr/bin/env bash
# Usage: run_zap.sh <lab-url> <output.json>   (ZAP baseline = spider + passive scan; no active attacks)
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/_guard.sh"
TARGET="$1"; OUT="$2"
check_target "$TARGET"
OUT_DIR="$(cd "$(dirname "$OUT")" && pwd)"; OUT_FILE="$(basename "$OUT")"
export MSYS_NO_PATHCONV=1
docker run --rm --network ivmp_lab -v "$OUT_DIR":/zap/wrk:rw zaproxy/zap-stable:latest \
  zap-baseline.py -t "$TARGET" -J "$OUT_FILE" -m 2 -I >/dev/null || true
echo "wrote $OUT"
