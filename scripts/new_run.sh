#!/usr/bin/env bash
set -euo pipefail
SCENARIO="${1:-original_chain}"
shift || true
.venv/bin/python -m backend.cli new-run --scenario "$SCENARIO" "$@"
