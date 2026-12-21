"""SQLite connection management, transaction helpers, and idempotent migrations."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator, TypeVar

from backend.config import BASE_DIR, settings

T = TypeVar("T")

_WRITE_LOCK = threading.RLock()


def now_ms() -> int:
    return int(time.time() * 1000)


def sha3_hex(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def open_connection(db_path: Path | str | None = None) -> sqlite3.Connection:
    target = str(db_path or settings.db_path)
    if target != ":memory:":
        Path(target).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target, timeout=10.0, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    if target != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
    return conn


@contextmanager
def read_tx(db_path: Path | str | None = None) -> Iterator[sqlite3.Connection]:
    conn = open_connection(db_path)
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def write_tx(db_path: Path | str | None = None, max_retries: int = 5) -> Iterator[sqlite3.Connection]:
    """Serialize writes and run an immediate SQLite transaction with bounded retries."""
    with _WRITE_LOCK:
        attempt = 0
        while True:
            conn = open_connection(db_path)
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    yield conn
                    conn.execute("COMMIT")
                    return
                except BaseException:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
            except sqlite3.OperationalError as exc:
                conn.close()
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt < max_retries:
                    attempt += 1
                    time.sleep(0.02 * (2**attempt))
                    continue
                raise
            finally:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass


def run_with_write_tx(fn: Callable[[sqlite3.Connection], T], db_path: Path | str | None = None) -> T:
    with write_tx(db_path) as conn:
        return fn(conn)


def _strip_tx_wrappers(sql_text: str) -> str:
    """Strip explicit BEGIN;/COMMIT;/PRAGMA lines when running inside our migration transaction."""
    lines = []
    for line in sql_text.splitlines():
        stripped = line.strip().upper()
        if stripped in {"BEGIN;", "COMMIT;", "PRAGMA FOREIGN_KEYS=ON;"}:
            continue
        lines.append(line)
    return "\n".join(lines)


def run_migrations(db_path: Path | str | None = None, sql_dir: Path | None = None) -> list[str]:
    """Apply SQL migrations once using the schema_migrations ledger."""
    sql_root = sql_dir or (BASE_DIR / "sql")
    migrations = sorted(
        p for p in sql_root.iterdir()
        if p.is_file() and p.suffix == ".sql" and p.name[0:3].isdigit()
    )
    applied_now: list[str] = []

    with _WRITE_LOCK:
        conn = open_connection(db_path)
        try:
            has_ledger = bool(
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
                ).fetchone()
            )
            has_users = bool(
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'"
                ).fetchone()
            )

            existing: dict[str, str] = {}
            if has_ledger:
                for row in conn.execute("SELECT version, sha3 FROM schema_migrations").fetchall():
                    existing[row["version"]] = row["sha3"]

            for mig_path in migrations:
                raw_bytes = mig_path.read_bytes()
                digest = sha3_hex(raw_bytes)
                version = mig_path.name

                if version in existing:
                    continue
                if version == "001_init.sql" and has_users and not has_ledger:
                    # 001_init was applied previously before ledger existed
                    continue

                sql_text = raw_bytes.decode("utf-8")
                conn.executescript(sql_text)
                # Ensure ledger table exists after 002_extensions.sql
                has_ledger_now = bool(
                    conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
                    ).fetchone()
                )
                if has_ledger_now:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        # Record 001_init if we just ran 002_extensions for the first time
                        init_path = sql_root / "001_init.sql"
                        if init_path.exists():
                            init_digest = sha3_hex(init_path.read_bytes())
                            conn.execute(
                                "INSERT OR IGNORE INTO schema_migrations(version, applied_at, sha3) VALUES (?, ?, ?)",
                                ("001_init.sql", now_ms(), init_digest),
                            )
                        conn.execute(
                            "INSERT OR IGNORE INTO schema_migrations(version, applied_at, sha3) VALUES (?, ?, ?)",
                            (version, now_ms(), digest),
                        )
                        conn.execute("COMMIT")
                    except BaseException:
                        conn.execute("ROLLBACK")
                        raise
                applied_now.append(version)
        finally:
            conn.close()

    return applied_now
