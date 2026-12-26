"""Configuration and policy constants for TraceProof."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_env_file(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


_load_env_file(BASE_DIR / ".env")


@dataclass(frozen=True)
class Settings:
    base_dir: Path = BASE_DIR
    host: str = os.environ.get("TRACEPROOF_HOST", "127.0.0.1")
    port: int = int(os.environ.get("TRACEPROOF_PORT", "8000"))
    runtime_dir: Path = Path(os.environ.get("TRACEPROOF_RUNTIME_DIR", str(BASE_DIR / "runtime")))
    db_path: Path = Path(os.environ.get("TRACEPROOF_DB_PATH", str(BASE_DIR / "runtime" / "traceproof.db")))
    keys_dir: Path = Path(os.environ.get("TRACEPROOF_KEYS_DIR", str(BASE_DIR / "runtime" / "keys")))
    key_passphrase: str | None = os.environ.get("TRACEPROOF_KEY_PASSPHRASE") or None
    approval_ttl_ms: int = int(os.environ.get("TRACEPROOF_APPROVAL_TTL_SECONDS", "120")) * 1000
    monitoring_clean_ms: int = int(os.environ.get("TRACEPROOF_MONITORING_CLEAN_MINUTES", "5")) * 60 * 1000
    session_ttl_ms: int = int(os.environ.get("TRACEPROOF_SESSION_TTL_SECONDS", "28800")) * 1000
    secondary_tz: str = os.environ.get("TRACEPROOF_TIMEZONE_SECONDARY", "Asia/Kolkata")
    bulk_read_mb_threshold: int = 1000
    window_ms: int = 15 * 60 * 1000  # 15 minutes inclusive
    max_packet_bytes: int = 65536
    max_upload_bytes: int = 10 * 1024 * 1024
    login_max_failures: int = 5
    login_lockout_ms: int = 300_000


settings = Settings()

# Anchored UTC virtual clock start: 2026-12-21T01:50:00Z
ANCHOR_VIRTUAL_MS = 1797817800000
# Event times relative to 2026-12-21T00:00:00Z:
BASE_DAY_UTC_MS = 1797811200000  # 2026-12-21T00:00:00Z

SOURCES: list[dict[str, str]] = [
    {"id": "id-collector", "kind": "identity", "label": "Identity Collector (IdP)"},
    {"id": "edr-collector", "kind": "endpoint", "label": "Endpoint Collector (EDR)"},
    {"id": "db-collector", "kind": "database", "label": "Database Collector (DB-Audit)"},
    {"id": "cloud-collector", "kind": "cloud", "label": "Cloud Control-Plane Collector (Cloud Audit)"},
    {"id": "web-collector", "kind": "webapp", "label": "Web Application Collector (WAF / Access)"},
    {"id": "report-signer", "kind": "system", "label": "Offline Report Signer"},
    {"id": "checkpoint-signer", "kind": "system", "label": "Audit Checkpoint Signer"},
]

# Telemetry collectors that sign event packets (excludes system signers)
COLLECTOR_IDS: list[str] = ["id-collector", "edr-collector", "db-collector", "cloud-collector", "web-collector"]

PERMITTED_ACTIONS_BY_SOURCE: dict[str, set[str]] = {
    "id-collector": {"login", "logout", "session_check"},
    "edr-collector": {"role_change", "normal_read", "process_start", "host_health", "access_check", "lateral_move"},
    "db-collector": {"bulk_read", "query_read", "access_check", "followup_access_check"},
    "cloud-collector": {"iam_policy_change", "storage_read", "query_read", "access_check"},
    "web-collector": {"login_attempt", "http_request", "file_upload"},
}

ASSET_SENSITIVITY: dict[str, int] = {
    "DB-02": 90,
    "CLD-01": 85,
    "SRV-01": 70,
    "WS-07": 60,
    "WEB-01": 55,
    "identity": 50,
    "IdP": 50,
    "DB-01": 40,
    "WS-12": 30,
}

RISK_WEIGHTS: dict[str, float] = {
    "A": 0.30,
    "C": 0.30,
    "I": 0.20,
    "S": 0.20,
}

SEVERITY_THRESHOLDS: dict[str, int] = {
    "low_max": 25,
    "medium_max": 50,
    "high_max": 75,
}

ALLOWED_CONTAINMENT_ACTIONS: dict[str, dict[str, str]] = {
    "revoke_session": {
        "label": "Revoke Session",
        "resource_kind": "session",
        "expected_state": "revoked",
        "disruption": "Terminates active session tokens for target session; user must re-authenticate.",
        "rollback_limit": "Revoked session IDs stay permanently invalid; recovery requires provisioning a new session ID.",
    },
    "isolate_host": {
        "label": "Isolate Endpoint",
        "resource_kind": "host",
        "expected_state": "isolated",
        "disruption": "Blocks simulated lateral movement and DB access from the endpoint until released.",
        "rollback_limit": "Isolation can be lifted after health check and independent recovery approval.",
    },
}

ALLOWED_RECOVERY_ACTIONS: dict[str, dict[str, str]] = {
    "release_host": {
        "label": "Release Endpoint Isolation",
        "resource_kind": "host",
        "expected_state": "active",
        "disruption": "Restores simulated endpoint network access after clean monitoring interval.",
        "rollback_limit": "Monitor for renewed alerts; re-isolation requires a new containment cycle.",
    },
    "provision_session": {
        "label": "Provision New Session",
        "resource_kind": "session",
        "expected_state": "active",
        "disruption": "Creates a fresh session ID (e.g., S502) while keeping S501 permanently revoked.",
        "rollback_limit": "Old session S501 cannot be reactivated.",
    },
}

DEFAULT_DETECTOR_SETTINGS = {
    "id": "default",
    "version": "1.0.0",
    "bulk_read_mb_threshold": 1000,
    "window_ms": 900_000,
    "approval_ttl_ms": 120_000,
    "monitoring_clean_ms": 300_000,
    "risk_weights": RISK_WEIGHTS,
    "severity_thresholds": SEVERITY_THRESHOLDS,
}
