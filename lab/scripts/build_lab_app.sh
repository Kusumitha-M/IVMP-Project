#!/usr/bin/env bash
# Usage: build_lab_app.sh v1|v2   (v1 = outdated, v2 = remediated). Always tags ivmp-lab-app:prod.
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-v1}"
if [ "$VERSION" = "v1" ]; then BASE=python:3.9-slim-bullseye; LOG4J=2.14.1; else BASE=python:3.12-slim; LOG4J=2.25.1; fi
docker build -q --build-arg VERSION="$VERSION" --build-arg BASE="$BASE" --build-arg LOG4J="$LOG4J" -t ivmp-lab-app:prod "$LAB_DIR/app"
