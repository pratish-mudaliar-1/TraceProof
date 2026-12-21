#!/usr/bin/env bash
set -euo pipefail
PYTHON_BIN="${PYTHON_BIN:-python3}"
if [ ! -d ".venv" ]; then
  "$PYTHON_BIN" -m venv .venv
fi
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
(cd frontend && (npm ci || npm install) && npx playwright install chromium)
.venv/bin/python -m backend.cli setup
(cd frontend && npm run build)
.venv/bin/python -m backend.cli doctor
