"""Disposable uvicorn server launcher for Playwright E2E tests."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import uvicorn

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.main import create_app, initialize_system  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", required=True)
    parser.add_argument("--keys", required=True)
    parser.add_argument("--port", type=int, default=8199)
    args = parser.parse_args()

    db_path = Path(args.db)
    keys_dir = Path(args.keys)
    passwords = {
        "analyst": "E2EAnalyst!2026",
        "reviewer": "E2EReviewer!2026",
        "auditor": "E2EAuditor!2026",
    }
    os.environ["TRACEPROOF_DB_PATH"] = str(db_path)
    os.environ["TRACEPROOF_KEYS_DIR"] = str(keys_dir)
    os.environ["TRACEPROOF_KEY_PASSPHRASE"] = "e2e-passphrase"

    initialize_system(
        db_path=db_path,
        keys_dir=keys_dir,
        passphrase="e2e-passphrase",
        explicit_passwords=passwords,
    )
    app = create_app(db_path=db_path, keys_dir=keys_dir, passphrase="e2e-passphrase")
    uvicorn.run(app, host="127.0.0.1", port=args.port, workers=1, log_level="warning")


if __name__ == "__main__":
    main()
