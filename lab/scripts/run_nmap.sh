#!/usr/bin/env bash
# Usage: run_nmap.sh <lab-host> <output.xml>   (service detection only, lab network only)
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/_guard.sh"
TARGET="$1"; OUT="$2"
check_target "$TARGET"
OUT_DIR="$(cd "$(dirname "$OUT")" && pwd)"; OUT_FILE="$(basename "$OUT")"
export MSYS_NO_PATHCONV=1
docker run --rm --network ivmp_lab -v "$OUT_DIR":/out instrumentisto/nmap:latest -sV -Pn --top-ports 200 -oX "/out/$OUT_FILE" "$TARGET" >/dev/null
echo "wrote $OUT"
