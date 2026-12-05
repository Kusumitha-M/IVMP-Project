#!/usr/bin/env bash
# Refuse any target that is not on the lab allow-list.
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
check_target() {
  local t="$1"
  if ! grep -vE '^\s*(#|$)' "$LAB_DIR/targets.txt" | grep -qxF "$t"; then
    echo "REFUSED: '$t' is not an authorised lab target (see lab/targets.txt, lab/RULES.md)" >&2
    exit 2
  fi
}
