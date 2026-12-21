"""Authentication, Argon2id password hashing, opaque sessions, CSRF, and RBAC."""

from __future__ import annotations

import hmac
import secrets
import sqlite3
from typing import Any
from urllib.parse import urlparse

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from backend.audit import append_audit
from backend.config import settings
from backend.crypto import sha3_256_hex
from backend.db import now_ms

_PH = PasswordHasher()  # Argon2id by default in argon2-cffi

SESSION_COOKIE_NAME = "traceproof_session"
CSRF_COOKIE_NAME = "traceproof_csrf"

DEFAULT_USERS = [
    {"id": "u-analyst", "username": "analyst", "role": "analyst"},
    {"id": "u-reviewer", "username": "reviewer", "role": "reviewer"},
    {"id": "u-auditor", "username": "auditor", "role": "auditor"},
]


def hash_password(password: str) -> str:
    return _PH.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _PH.verify(password_hash, password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def hash_token(raw_token: str) -> str:
    return sha3_256_hex(raw_token.encode("utf-8"))


def seed_default_users(
    conn: sqlite3.Connection,
    explicit_passwords: dict[str, str] | None = None,
) -> dict[str, dict[str, str]]:
    """Create analyst, reviewer, and auditor users once if not already present.

    Returns newly created credentials {username: {role, password}} without rotating existing ones.
    """
    created: dict[str, dict[str, str]] = {}
    for u in DEFAULT_USERS:
        existing = conn.execute(
            "SELECT id, username, role FROM users WHERE username = ?",
            (u["username"],),
        ).fetchone()
        if existing:
            continue
        pw = (
            explicit_passwords[u["username"]]
            if explicit_passwords and u["username"] in explicit_passwords
            else secrets.token_urlsafe(14)
        )
        pw_hash = hash_password(pw)
        conn.execute(
            "INSERT INTO users(id, username, password_hash, role, active) VALUES (?, ?, ?, ?, 1)",
            (u["id"], u["username"], pw_hash, u["role"]),
        )
        created[u["username"]] = {"role": u["role"], "password": pw}
    return created


def check_loopback_host(host_header: str | None) -> bool:
    if not host_header:
        return False
    host = host_header.split(":")[0].strip("[]").lower()
    return host in {"127.0.0.1", "localhost", "::1", "testserver"}


def check_same_origin(origin: str | None, host_header: str | None) -> bool:
    if not origin:
        return True
    parsed = urlparse(origin)
    if parsed.scheme not in {"http", "https"}:
        return False
    origin_host = (parsed.hostname or "").lower()
    if origin_host not in {"127.0.0.1", "localhost", "::1", "testserver"}:
        return False
    if host_header:
        expected_host = host_header.split(":")[0].strip("[]").lower()
        # Allow localhost <-> 127.0.0.1 loopback equivalence only if exact match or both loopback
        if origin_host != expected_host and not (
            origin_host in {"127.0.0.1", "localhost"} and expected_host in {"127.0.0.1", "localhost"}
        ):
            return False
    return True


def authenticate_user(
    conn: sqlite3.Connection,
    *,
    username: str,
    password: str,
    client_ip: str = "127.0.0.1",
) -> tuple[dict[str, Any] | None, str | None, int]:
    """Authenticate username/password with throttling.

    Returns (user_dict, error_message, status_code).
    """
    ts = now_ms()
    uname = username.strip()
    attempt = conn.execute(
        "SELECT failed_count, locked_until FROM login_attempts WHERE username = ? AND ip = ?",
        (uname, client_ip),
    ).fetchone()
    if attempt and int(attempt["locked_until"]) > ts:
        append_audit(
            conn,
            run_id=None,
            actor=uname or "unknown",
            verb="auth.login_throttled",
            object_id=uname or "unknown",
            body={"ip": client_ip, "locked_until": int(attempt["locked_until"])},
            at_ms=ts,
        )
        return None, "Too many failed login attempts; temporarily locked.", 429

    user = conn.execute(
        "SELECT id, username, password_hash, role, active FROM users WHERE username = ?",
        (uname,),
    ).fetchone()

    if not user or int(user["active"]) != 1 or not verify_password(user["password_hash"], password):
        new_count = (int(attempt["failed_count"]) + 1) if attempt else 1
        locked_until = ts + settings.login_lockout_ms if new_count >= settings.login_max_failures else 0
        conn.execute(
            """
            INSERT INTO login_attempts(username, ip, failed_count, locked_until, last_attempt_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(username, ip) DO UPDATE SET
                failed_count = excluded.failed_count,
                locked_until = excluded.locked_until,
                last_attempt_at = excluded.last_attempt_at
            """,
            (uname, client_ip, new_count, locked_until, ts),
        )
        append_audit(
            conn,
            run_id=None,
            actor=uname or "unknown",
            verb="auth.login_failed",
            object_id=uname or "unknown",
            body={"ip": client_ip, "failed_count": new_count},
            at_ms=ts,
        )
        return None, "Invalid credentials.", 401

    # Reset failed attempts on success
    conn.execute("DELETE FROM login_attempts WHERE username = ? AND ip = ?", (uname, client_ip))

    raw_session = secrets.token_urlsafe(32)
    raw_csrf = secrets.token_urlsafe(32)
    expires_at = ts + settings.session_ttl_ms
    conn.execute(
        "INSERT INTO sessions(token_hash, user_id, csrf_hash, expires_at) VALUES (?, ?, ?, ?)",
        (hash_token(raw_session), user["id"], hash_token(raw_csrf), expires_at),
    )
    append_audit(
        conn,
        run_id=None,
        actor=user["username"],
        verb="auth.login_success",
        object_id=user["id"],
        body={"role": user["role"], "ip": client_ip, "expires_at": expires_at},
        at_ms=ts,
    )
    return (
        {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
            "session_token": raw_session,
            "csrf_token": raw_csrf,
            "expires_at": expires_at,
        },
        None,
        200,
    )


def get_session_user(conn: sqlite3.Connection, raw_session_token: str | None) -> dict[str, Any] | None:
    if not raw_session_token:
        return None
    ts = now_ms()
    th = hash_token(raw_session_token)
    row = conn.execute(
        """
        SELECT s.token_hash, s.csrf_hash, s.expires_at, u.id, u.username, u.role, u.active
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
        """,
        (th,),
    ).fetchone()
    if not row:
        return None
    if int(row["expires_at"]) <= ts or int(row["active"]) != 1:
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "csrf_hash": row["csrf_hash"],
        "expires_at": int(row["expires_at"]),
        "token_hash": row["token_hash"],
    }


def verify_csrf(session_user: dict[str, Any], csrf_header: str | None) -> bool:
    if not csrf_header:
        return False
    return hmac.compare_digest(session_user["csrf_hash"], hash_token(csrf_header))


def verify_fresh_user_password(conn: sqlite3.Connection, user_id: str, password: str) -> bool:
    if not password:
        return False
    row = conn.execute(
        "SELECT password_hash, active FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if not row or int(row["active"]) != 1:
        return False
    return verify_password(row["password_hash"], password)


def logout_session(conn: sqlite3.Connection, raw_session_token: str | None) -> None:
    if not raw_session_token:
        return
    th = hash_token(raw_session_token)
    row = conn.execute(
        """
        SELECT s.token_hash, u.id, u.username
        FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
        """,
        (th,),
    ).fetchone()
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (th,))
    if row:
        append_audit(
            conn,
            run_id=None,
            actor=row["username"],
            verb="auth.logout",
            object_id=row["id"],
            body={},
        )
