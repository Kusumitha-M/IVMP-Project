#!/usr/bin/env bash
# Usage: run_trivy.sh <image> <output.json> [cyclonedx]
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/_guard.sh"
IMAGE="$1"; OUT="$2"; FMT="${3:-json}"
check_target "$IMAGE"
OUT_DIR="$(cd "$(dirname "$OUT")" && pwd)"; OUT_FILE="$(basename "$OUT")"
export MSYS_NO_PATHCONV=1
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v ivmp_trivy_cache:/root/.cache \
  -v "$OUT_DIR":/out aquasec/trivy:latest image --quiet --scanners vuln --format "$FMT" -o "/out/$OUT_FILE" "$IMAGE"
echo "wrote $OUT"
