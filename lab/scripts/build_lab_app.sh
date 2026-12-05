#!/usr/bin/env bash
# Usage: build_lab_app.sh v1|v2|v3   Always tags ivmp-lab-app:prod (the asset keeps its identity across rebuilds).
#   v1 = deliberately outdated, v2 = partial fix (2025 pins), v3 = IVMP-recommended + analyst-approved fixes.
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-v1}"
case "$VERSION" in
  v1) BASE=python:3.9-slim-bullseye; LOG4J=2.14.1 ;;
  v2) BASE=python:3.12-slim; LOG4J=2.25.1 ;;
  v3) BASE=python:3.12-slim; LOG4J=2.25.4 ;;
  *) echo "unknown version $VERSION" >&2; exit 2 ;;
esac
docker build -q --build-arg VERSION="$VERSION" --build-arg BASE="$BASE" --build-arg LOG4J="$LOG4J" -t ivmp-lab-app:prod "$LAB_DIR/app"
