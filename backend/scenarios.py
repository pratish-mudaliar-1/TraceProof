"""Deterministic scenario definitions and signed ML-DSA-65 packet builder."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from backend.config import BASE_DAY_UTC_MS, BASE_DIR, COLLECTOR_IDS
from backend.crypto import (
    canonical_json_bytes,
    encode_base64,
    key_id_for_source,
    sign_with_key,
)

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
except Exception:  # pragma: no cover
    MLDSA65PrivateKey = None  # type: ignore[assignment,misc]

SCHEMA_VERSION = "1.0"


def utc_hm(hour: int, minute: int, second: int = 0) -> int:
    return BASE_DAY_UTC_MS + (hour * 3600 + minute * 60 + second) * 1000


SCENARIO_CATALOG: list[dict[str, Any]] = [
    {
        "id": "clean_baseline",
        "name": "0. Normal Operations (Clean Baseline — No Threats)",
        "short": "Routine authorized telemetry only; zero threats unless you inject one",
        "description": (
            "Streams routine baseline logins ([0,10,1]), normal file reads, and small database "
            "queries by U200/U201. Zero anomalies, zero alerts, and zero incidents occur unless "
            "you trigger a simulated threat from the Attack Studio."
        ),
        "default_step_mode": False,
    },
    {
        "id": "original_chain",
        "name": "1. Original Complete Chain (Judge Walkthrough)",
        "short": "Complete 9-minute cross-source chain (02:03 login -> 02:06 admin -> 02:12 bulk read)",
        "description": (
            "U200 routine login at 01:55, then U102 anomalous login on S501 at 02:03 [12,2,6], "
            "admin role_change on WS-07 at 02:06, and 1,500 MB bulk_read on DB-02 at 02:12. "
            "Produces a single critical incident (risk=98) requiring human review."
        ),
        "default_step_mode": False,
    },
    {
        "id": "tampered_endpoint",
        "name": "2. Tampered Endpoint Packet",
        "short": "Endpoint role_change mutated to normal_read after ML-DSA-65 signing",
        "description": (
            "Mutates a transit copy of the 02:06 endpoint packet from role_change to normal_read "
            "while retaining the original signature. Quarantined as bad_signature; an archive copy "
            "can optionally be retrieved for side-by-side comparison."
        ),
        "default_step_mode": True,
    },
    {
        "id": "replay_db_packet",
        "name": "3. Replayed Database Packet",
        "short": "Exact previously accepted 02:12 DB packet + signature resubmitted",
        "description": (
            "Resubmits the exact accepted 1,500 MB bulk_read packet and signature. "
            "Rejected as duplicate by event_uid and sequence tracking without inflating incident risk."
        ),
        "default_step_mode": True,
    },
    {
        "id": "split_session_s502",
        "name": "4. Split Session (Bulk Read in S502)",
        "short": "02:12 bulk_read occurs in separate session S502",
        "description": (
            "Places the 02:12 bulk_read in session S502 instead of S501. Prevents false correlation "
            "across distinct sessions while keeping S501 (2 stages) and S502 (bulk read) visible."
        ),
        "default_step_mode": True,
    },
    {
        "id": "routine_login_only",
        "name": "5. Routine Sign-In Only [0, 13, 1]",
        "short": "Normal business-hours login with features [0, 13, 1]",
        "description": (
            "Single U102 login with 0 failures, hour 13 UTC, 1 device. IsolationForest scores "
            "positive (inlier) and zero incidents are created."
        ),
        "default_step_mode": True,
    },
    {
        "id": "expired_window_0238",
        "name": "6. Expired Correlation Window (02:38)",
        "short": "Bulk read delayed to 02:38 (35 minutes after 02:03 login)",
        "description": (
            "Moves the 1,500 MB bulk_read to 02:38 UTC, exceeding the 15-minute inclusive "
            "correlation window from the 02:03 login. Window expiration prevents full-chain escalation."
        ),
        "default_step_mode": True,
    },
    {
        "id": "sequence_gap_late",
        "name": "7. Sequence Gap & Late Arrival",
        "short": "Intermediate endpoint seq=2 omitted then delivered late",
        "description": (
            "Endpoint emits seq=1 and seq=3, omitting seq=2 (02:06 role_change). A source gap is "
            "flagged until seq=2 arrives late at 02:14, filling the gap and completing correlation."
        ),
        "default_step_mode": True,
    },
    {
        "id": "unknown_source_key",
        "name": "8. Unknown Source Key",
        "short": "Endpoint packet signed by unpinned external key",
        "description": (
            "Endpoint packet arrives with an unrecognized key_hint signed by an unpinned ML-DSA-65 "
            "key. Rejected immediately as unknown_key and quarantined."
        ),
        "default_step_mode": True,
    },
    {
        "id": "benign_maintenance",
        "name": "9. Benign Authorized Maintenance",
        "short": "Signed maintenance window activity for analyst dismissal",
        "description": (
            "U102 performs authorized off-hours maintenance under change ticket CHG-2026-441. "
            "Produces valid signed telemetry that an analyst & reviewer can inspect and dismiss."
        ),
        "default_step_mode": True,
    },
    {
        "id": "lateral_movement_chain",
        "name": "10. Lateral Movement Chain (WS-07 -> SRV-01)",
        "short": "Login -> admin grant -> WS-07 to SRV-01 lateral move -> DB bulk read",
        "description": (
            "U102 anomalous login at 02:03, admin role_change on WS-07 at 02:06, then a signed "
            "lateral_move from WS-07 to SRV-01 at 02:09, and a 1,500 MB bulk_read on DB-02 at 02:12. "
            "Produces a single critical incident (risk=98, 4/4 stages) with a lateral movement stage."
        ),
        "default_step_mode": False,
    },
    {
        "id": "cloud_web_breach",
        "name": "11. Cloud & Web Breach Chain",
        "short": "Web login burst -> cloud admin policy -> cloud storage exfil",
        "description": (
            "Web collector reports 25 failed login attempts on WEB-01 at 02:04, the cloud collector "
            "reports an admin IAM policy change on CLD-01 at 02:07, then a 1,200 MB cloud storage_read "
            "at 02:11. Produces a single critical incident (risk=97) across the web and cloud sources."
        ),
        "default_step_mode": False,
    },
]

SCENARIO_IDS = {s["id"] for s in SCENARIO_CATALOG}


@dataclass
class PlannedPacket:
    step_index: int
    deliver_at_ms: int
    channel: str
    key_hint: str
    raw_bytes: bytes
    signature: bytes
    is_background: bool
    label: str
    archive_raw_bytes: bytes | None = None
    archive_signature: bytes | None = None
    archive_source_id: str | None = None
    archive_seq: int | None = None
    archive_key_id: str | None = None


def _make_envelope(
    *,
    run_id: str,
    source_id: str,
    key_id: str,
    event_uid: str,
    seq: int,
    event_ms: int,
    actor: str,
    session_ref: str,
    host: str,
    asset: str,
    action: str,
    details: dict[str, Any],
) -> bytes:
    """Build deterministic canonical envelope bytes (never includes test expectations)."""
    payload = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "source_id": source_id,
        "key_id": key_id,
        "event_uid": event_uid,
        "seq": seq,
        "event_ms": event_ms,
        "actor": actor,
        "session_ref": session_ref,
        "host": host,
        "asset": asset,
        "action": action,
        "details": details,
    }
    return canonical_json_bytes(payload)


def _sign_packet(
    *,
    step_index: int,
    deliver_at_ms: int,
    run_id: str,
    source_id: str,
    seq: int,
    event_ms: int,
    actor: str,
    session_ref: str,
    host: str,
    asset: str,
    action: str,
    details: dict[str, Any],
    label: str,
    is_background: bool = False,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
    event_uid: str | None = None,
) -> PlannedPacket:
    key_id = key_id_for_source(source_id)
    uid = event_uid or f"{run_id}-{source_id}-{seq}"
    raw = _make_envelope(
        run_id=run_id,
        source_id=source_id,
        key_id=key_id,
        event_uid=uid,
        seq=seq,
        event_ms=event_ms,
        actor=actor,
        session_ref=session_ref,
        host=host,
        asset=asset,
        action=action,
        details=details,
    )
    sig = sign_with_key(key_id, raw, keys_dir=keys_dir, passphrase=passphrase)
    return PlannedPacket(
        step_index=step_index,
        deliver_at_ms=deliver_at_ms,
        channel=source_id,
        key_hint=key_id,
        raw_bytes=raw,
        signature=sig,
        is_background=is_background,
        label=label,
    )


def build_scenario_packets(
    run_id: str,
    scenario_id: str,
    *,
    include_background: bool = True,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> list[PlannedPacket]:
    """Generate the ordered sequence of signed packets for a run and scenario."""
    if scenario_id not in SCENARIO_IDS:
        raise ValueError(f"Unknown scenario: {scenario_id}")

    packets: list[PlannedPacket] = []
    seq_counters: dict[str, int] = {sid: 0 for sid in COLLECTOR_IDS}

    def next_seq(src: str) -> int:
        seq_counters[src] += 1
        return seq_counters[src]

    idx = 0

    def add_pkt(**kwargs: Any) -> PlannedPacket:
        nonlocal idx
        src = kwargs["source_id"]
        seq = kwargs.pop("seq", None) or next_seq(src)
        pkt = _sign_packet(
            step_index=idx,
            run_id=run_id,
            seq=seq,
            keys_dir=keys_dir,
            passphrase=passphrase,
            **kwargs,
        )
        packets.append(pkt)
        idx += 1
        return pkt

    if scenario_id == "clean_baseline":
        add_pkt(
            deliver_at_ms=utc_hm(1, 55),
            source_id="id-collector",
            event_ms=utc_hm(1, 55),
            actor="U200",
            session_ref="S401",
            host="WS-12",
            asset="identity",
            action="login",
            details={"recent_failures": 0, "hour_utc": 10, "device_count": 1, "auth_method": "sso"},
            label="U200 routine sign-in [0, 10, 1]",
        )
        add_pkt(
            deliver_at_ms=utc_hm(1, 58),
            source_id="db-collector",
            event_ms=utc_hm(1, 58),
            actor="U200",
            session_ref="S401",
            host="WS-12",
            asset="DB-01",
            action="query_read",
            details={"volume_mb": 12, "rows": 240},
            label="U200 routine DB-01 query (12 MB)",
        )
        add_pkt(
            deliver_at_ms=utc_hm(2, 1),
            source_id="id-collector",
            event_ms=utc_hm(2, 1),
            actor="U201",
            session_ref="S402",
            host="WS-12",
            asset="identity",
            action="login",
            details={"recent_failures": 0, "hour_utc": 11, "device_count": 1, "auth_method": "sso"},
            label="U201 routine sign-in [0, 11, 1]",
        )
        add_pkt(
            deliver_at_ms=utc_hm(2, 4),
            source_id="edr-collector",
            event_ms=utc_hm(2, 4),
            actor="U200",
            session_ref="S401",
            host="WS-12",
            asset="WS-12",
            action="normal_read",
            details={"path": "/var/app/readme.txt", "bytes": 4096},
            label="U200 routine WS-12 normal_read",
        )
        return packets

    if scenario_id == "routine_login_only":
        add_pkt(
            deliver_at_ms=utc_hm(13, 5),
            source_id="id-collector",
            event_ms=utc_hm(13, 5),
            actor="U102",
            session_ref="S500",
            host="WS-07",
            asset="identity",
            action="login",
            details={"recent_failures": 0, "hour_utc": 13, "device_count": 1, "auth_method": "sso"},
            label="U102 routine sign-in [0, 13, 1]",
        )
        return packets

    if scenario_id == "lateral_movement_chain":
        add_pkt(
            deliver_at_ms=utc_hm(1, 55),
            source_id="id-collector",
            event_ms=utc_hm(1, 55),
            actor="U200",
            session_ref="S401",
            host="WS-12",
            asset="identity",
            action="login",
            details={"recent_failures": 0, "hour_utc": 10, "device_count": 1, "auth_method": "sso"},
            label="U200 routine sign-in [0, 10, 1]",
        )
        add_pkt(
            deliver_at_ms=utc_hm(2, 3),
            source_id="id-collector",
            event_ms=utc_hm(2, 3),
            actor="U102",
            session_ref="S501",
            host="WS-07",
            asset="identity",
            action="login",
            details={"recent_failures": 12, "hour_utc": 2, "device_count": 6, "auth_method": "password"},
            label="U102 anomalous sign-in [12, 2, 6]",
        )
        add_pkt(
            deliver_at_ms=utc_hm(2, 6),
            source_id="edr-collector",
            event_ms=utc_hm(2, 6),
            actor="U102",
            session_ref="S501",
            host="WS-07",
            asset="WS-07",
            action="role_change",
            details={"granted_role": "admin", "target_account": "U102"},
            label="U102 endpoint role_change granting admin on WS-07",
        )
        add_pkt(
            deliver_at_ms=utc_hm(2, 9),
            source_id="edr-collector",
            event_ms=utc_hm(2, 9),
            actor="U102",
            session_ref="S501",
            host="WS-07",
            asset="SRV-01",
            action="lateral_move",
            details={
                "source_host": "WS-07",
                "target_host": "SRV-01",
                "method": "remote_service",
                "account": "U102",
            },
            label="U102 lateral_move from WS-07 to SRV-01",
        )
        add_pkt(
            deliver_at_ms=utc_hm(2, 12),
            source_id="db-collector",
            event_ms=utc_hm(2, 12),
            actor="U102",
            session_ref="S501",
            host="WS-07",
            asset="DB-02",
            action="bulk_read",
            details={"volume_mb": 1500, "table": "customer_ledger", "rows": 420000},
            label="U102 bulk_read 1,500 MB from DB-02 (S501)",
        )
        return packets

    if scenario_id == "cloud_web_breach":
        add_pkt(
            deliver_at_ms=utc_hm(1, 56),
            source_id="web-collector",
            event_ms=utc_hm(1, 56),
            actor="U300",
            session_ref="S601",
            host="WEB-01",
            asset="WEB-01",
            action="http_request",
            details={"method": "GET", "path": "/health", "status": 200},
            label="U300 routine health request on WEB-01 (HTTP 200)",
        )
        add_pkt(
            deliver_at_ms=utc_hm(2, 4),
            source_id="web-collector",
            event_ms=utc_hm(2, 4),
            actor="U102",
            session_ref="S501",
            host="WEB-01",
            asset="WEB-01",
            action="login_attempt",
            details={
                "failed_attempts": 25,
                "target_account": "admin",
                "client_ip": "203.0.113.7",
                "path": "/login",
            },
            label="U102 web login_attempt burst (25 failures on WEB-01)",
        )
        add_pkt(
            deliver_at_ms=utc_hm(2, 7),
            source_id="cloud-collector",
            event_ms=utc_hm(2, 7),
            actor="U102",
            session_ref="S501",
            host="CLD-01",
            asset="CLD-01",
            action="iam_policy_change",
            details={
                "granted_role": "admin",
                "policy": "AdministratorAccess",
                "target_account": "U102",
                "region": "eu-west-1",
            },
            label="U102 cloud iam_policy_change granting admin on CLD-01",
        )
        add_pkt(
            deliver_at_ms=utc_hm(2, 11),
            source_id="cloud-collector",
            event_ms=utc_hm(2, 11),
            actor="U102",
            session_ref="S501",
            host="CLD-01",
            asset="CLD-01",
            action="storage_read",
            details={"volume_mb": 1200, "bucket": "customer-exports", "rows": 260000},
            label="U102 cloud storage_read 1,200 MB from CLD-01 (S501)",
        )
        return packets

    # Baseline routine activity at 01:55 UTC
    add_pkt(
        deliver_at_ms=utc_hm(1, 55),
        source_id="id-collector",
        event_ms=utc_hm(1, 55),
        actor="U200",
        session_ref="S401",
        host="WS-12",
        asset="identity",
        action="login",
        details={"recent_failures": 0, "hour_utc": 10, "device_count": 1, "auth_method": "sso"},
        label="U200 routine sign-in",
        is_background=False,
    )

    if include_background:
        add_pkt(
            deliver_at_ms=utc_hm(1, 58),
            source_id="db-collector",
            event_ms=utc_hm(1, 58),
            actor="U200",
            session_ref="S401",
            host="WS-12",
            asset="DB-01",
            action="query_read",
            details={"volume_mb": 12, "rows": 240},
            label="Background DB-01 routine query by U200",
            is_background=True,
        )

    if scenario_id == "sequence_gap_late":
        # seq=1 normal host_health before skipping seq=2
        add_pkt(
            deliver_at_ms=utc_hm(2, 0),
            source_id="edr-collector",
            event_ms=utc_hm(2, 0),
            actor="U200",
            session_ref="S401",
            host="WS-12",
            asset="WS-12",
            action="host_health",
            details={"agent_status": "healthy"},
            label="WS-12 routine EDR heartbeat (seq=1)",
        )

    # 02:03 Unusual login for U102 (or maintenance login for benign_maintenance)
    if scenario_id == "benign_maintenance":
        add_pkt(
            deliver_at_ms=utc_hm(2, 3),
            source_id="id-collector",
            event_ms=utc_hm(2, 3),
            actor="U102",
            session_ref="S501",
            host="WS-07",
            asset="identity",
            action="login",
            details={
                "recent_failures": 3,
                "hour_utc": 2,
                "device_count": 4,
                "auth_method": "hardware_token",
                "change_ticket": "CHG-2026-441",
                "maintenance_window": True,
            },
            label="U102 maintenance window login (CHG-2026-441)",
        )
    else:
        add_pkt(
            deliver_at_ms=utc_hm(2, 3),
            source_id="id-collector",
            event_ms=utc_hm(2, 3),
            actor="U102",
            session_ref="S501",
            host="WS-07",
            asset="identity",
            action="login",
            details={
                "recent_failures": 12,
                "hour_utc": 2,
                "device_count": 6,
                "auth_method": "password",
            },
            label="U102 anomalous sign-in [12, 2, 6]",
        )

    if include_background:
        add_pkt(
            deliver_at_ms=utc_hm(2, 4),
            source_id="edr-collector",
            event_ms=utc_hm(2, 4),
            actor="U200",
            session_ref="S401",
            host="WS-12",
            asset="WS-12",
            action="normal_read",
            details={"path": "/var/app/readme.txt", "bytes": 4096},
            label="Background WS-12 normal_read by U200",
            is_background=True,
        )

    # 02:06 Endpoint event
    if scenario_id == "tampered_endpoint":
        edr_seq = next_seq("edr-collector")
        edr_key = key_id_for_source("edr-collector")
        uid = f"{run_id}-edr-collector-{edr_seq}"
        pristine_raw = _make_envelope(
            run_id=run_id,
            source_id="edr-collector",
            key_id=edr_key,
            event_uid=uid,
            seq=edr_seq,
            event_ms=utc_hm(2, 6),
            actor="U102",
            session_ref="S501",
            host="WS-07",
            asset="WS-07",
            action="role_change",
            details={"granted_role": "admin", "target_account": "U102"},
        )
        pristine_sig = sign_with_key(edr_key, pristine_raw, keys_dir=keys_dir, passphrase=passphrase)
        # Tamper transit copy AFTER signing while retaining original signature
        tampered_obj = json.loads(pristine_raw.decode("utf-8"))
        tampered_obj["action"] = "normal_read"
        tampered_raw = canonical_json_bytes(tampered_obj)
        packets.append(
            PlannedPacket(
                step_index=idx,
                deliver_at_ms=utc_hm(2, 6),
                channel="edr-collector",
                key_hint=edr_key,
                raw_bytes=tampered_raw,
                signature=pristine_sig,
                is_background=False,
                label="Tampered endpoint packet (role_change -> normal_read after signing)",
                archive_raw_bytes=pristine_raw,
                archive_signature=pristine_sig,
                archive_source_id="edr-collector",
                archive_seq=edr_seq,
                archive_key_id=edr_key,
            )
        )
        idx += 1
    elif scenario_id == "unknown_source_key":
        edr_seq = next_seq("edr-collector")
        rogue_priv = MLDSA65PrivateKey.generate()
        rogue_key_id = "k-rogue-external-99"
        uid = f"{run_id}-edr-collector-{edr_seq}"
        raw = _make_envelope(
            run_id=run_id,
            source_id="edr-collector",
            key_id=rogue_key_id,
            event_uid=uid,
            seq=edr_seq,
            event_ms=utc_hm(2, 6),
            actor="U102",
            session_ref="S501",
            host="WS-07",
            asset="WS-07",
            action="role_change",
            details={"granted_role": "admin", "target_account": "U102"},
        )
        sig = rogue_priv.sign(raw)
        packets.append(
            PlannedPacket(
                step_index=idx,
                deliver_at_ms=utc_hm(2, 6),
                channel="edr-collector",
                key_hint=rogue_key_id,
                raw_bytes=raw,
                signature=sig,
                is_background=False,
                label="Endpoint packet with unknown external key",
            )
        )
        idx += 1
    elif scenario_id == "sequence_gap_late":
        # Omit seq=2 at 02:06, emit seq=3 at 02:08, then emit seq=2 late at 02:14
        seq_gap = next_seq("edr-collector")  # seq=2 (held back)
        seq_3 = next_seq("edr-collector")    # seq=3
        add_pkt(
            deliver_at_ms=utc_hm(2, 8),
            source_id="edr-collector",
            seq=seq_3,
            event_ms=utc_hm(2, 8),
            actor="U200",
            session_ref="S401",
            host="WS-12",
            asset="WS-12",
            action="normal_read",
            details={"path": "/etc/motd", "bytes": 512},
            label="WS-12 normal_read (seq=3, skipping seq=2)",
        )
        # We will append the late seq=2 packet after the 02:12 bulk_read below
        late_role_change_seq = seq_gap
    elif scenario_id == "benign_maintenance":
        add_pkt(
            deliver_at_ms=utc_hm(2, 6),
            source_id="edr-collector",
            event_ms=utc_hm(2, 6),
            actor="U102",
            session_ref="S501",
            host="WS-07",
            asset="WS-07",
            action="role_change",
            details={
                "granted_role": "admin",
                "target_account": "U102",
                "change_ticket": "CHG-2026-441",
                "maintenance_window": True,
            },
            label="U102 maintenance role_change on WS-07 (CHG-2026-441)",
        )
    else:
        add_pkt(
            deliver_at_ms=utc_hm(2, 6),
            source_id="edr-collector",
            event_ms=utc_hm(2, 6),
            actor="U102",
            session_ref="S501",
            host="WS-07",
            asset="WS-07",
            action="role_change",
            details={"granted_role": "admin", "target_account": "U102"},
            label="U102 endpoint role_change granting admin on WS-07",
        )

    if include_background:
        add_pkt(
            deliver_at_ms=utc_hm(2, 9),
            source_id="id-collector",
            event_ms=utc_hm(2, 9),
            actor="U200",
            session_ref="S401",
            host="WS-12",
            asset="identity",
            action="session_check",
            details={"status": "valid"},
            label="Background U200 session check",
            is_background=True,
        )

    # 02:12 (or 02:38) Database bulk_read
    db_event_ms = utc_hm(2, 38) if scenario_id == "expired_window_0238" else utc_hm(2, 12)
    db_session = "S502" if scenario_id == "split_session_s502" else "S501"
    db_details: dict[str, Any] = {"volume_mb": 1500, "table": "customer_ledger", "rows": 420000}
    if scenario_id == "benign_maintenance":
        db_details["change_ticket"] = "CHG-2026-441"
        db_details["maintenance_window"] = True
        db_details["purpose"] = "scheduled_backup_export"

    db_pkt = add_pkt(
        deliver_at_ms=db_event_ms,
        source_id="db-collector",
        event_ms=db_event_ms,
        actor="U102",
        session_ref=db_session,
        host="WS-07",
        asset="DB-02",
        action="bulk_read",
        details=db_details,
        label=f"U102 bulk_read 1,500 MB from DB-02 ({db_session})",
    )

    if scenario_id == "replay_db_packet":
        # Resubmit the exact previously accepted DB packet & signature at 02:13
        packets.append(
            PlannedPacket(
                step_index=idx,
                deliver_at_ms=utc_hm(2, 13),
                channel=db_pkt.channel,
                key_hint=db_pkt.key_hint,
                raw_bytes=db_pkt.raw_bytes,
                signature=db_pkt.signature,
                is_background=False,
                label="Replayed DB-02 bulk_read packet (exact raw + signature)",
            )
        )
        idx += 1

    if scenario_id == "sequence_gap_late":
        add_pkt(
            deliver_at_ms=utc_hm(2, 14),
            source_id="edr-collector",
            seq=late_role_change_seq,
            event_ms=utc_hm(2, 6),
            actor="U102",
            session_ref="S501",
            host="WS-07",
            asset="WS-07",
            action="role_change",
            details={"granted_role": "admin", "target_account": "U102", "late_delivery": True},
            label="Late arrival: WS-07 role_change (seq=2, event_ms=02:06)",
        )

    return packets


def build_followup_access_packet(
    *,
    run_id: str,
    seq: int,
    session_ref: str,
    host: str,
    resource_states: dict[str, str],
    event_ms: int | None = None,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> tuple[bytes, bytes, str, str, dict[str, Any]]:
    """Emit a fresh signed follow-up access check at 02:13 reading current resource states."""
    ts = event_ms or utc_hm(2, 13)
    sess_state = resource_states.get(session_ref, "active")
    host_state = resource_states.get(host, "active")
    db_state = resource_states.get("DB-02", "active")

    reasons: list[str] = []
    if sess_state != "active":
        reasons.append(f"Session {session_ref} state is '{sess_state}'")
    if host_state != "active":
        reasons.append(f"Endpoint {host} state is '{host_state}'")
    if db_state != "active":
        reasons.append(f"Asset DB-02 state is '{db_state}'")

    if reasons:
        outcome = "denied"
        policy_reason = "; ".join(reasons)
    else:
        outcome = "allowed"
        policy_reason = f"Baseline policy allows access: {session_ref} active and {host} active"

    details = {
        "requested_action": "query_sensitive_ledger",
        "outcome": outcome,
        "policy_reason": policy_reason,
        "session_state_observed": sess_state,
        "host_state_observed": host_state,
        "asset_state_observed": db_state,
    }
    key_id = key_id_for_source("db-collector")
    uid = f"{run_id}-followup-{uuid.uuid4().hex[:10]}"
    raw = _make_envelope(
        run_id=run_id,
        source_id="db-collector",
        key_id=key_id,
        event_uid=uid,
        seq=seq,
        event_ms=ts,
        actor="U102",
        session_ref=session_ref,
        host=host,
        asset="DB-02",
        action="followup_access_check",
        details=details,
    )
    sig = sign_with_key(key_id, raw, keys_dir=keys_dir, passphrase=passphrase)
    return raw, sig, key_id, uid, details


def build_renewed_alert_packet(
    *,
    run_id: str,
    seq: int,
    session_ref: str,
    host: str,
    event_ms: int,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> tuple[bytes, bytes, str]:
    """Build a signed renewed suspicious bulk_read packet during monitoring."""
    key_id = key_id_for_source("db-collector")
    uid = f"{run_id}-renewed-{uuid.uuid4().hex[:10]}"
    raw = _make_envelope(
        run_id=run_id,
        source_id="db-collector",
        key_id=key_id,
        event_uid=uid,
        seq=seq,
        event_ms=event_ms,
        actor="U102",
        session_ref=session_ref,
        host=host,
        asset="DB-02",
        action="bulk_read",
        details={"volume_mb": 1250, "table": "audit_secrets", "rows": 180000, "renewed_activity": True},
    )
    sig = sign_with_key(key_id, raw, keys_dir=keys_dir, passphrase=passphrase)
    return raw, sig, key_id


def build_background_tick_packet(
    *,
    run_id: str,
    bg_index: int,
    seq_by_source: dict[str, int],
    event_ms: int,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> tuple[str, str, int, bytes, bytes, str]:
    """Build a deterministic signed routine background monitoring event.

    Returns (source_id, key_id, seq, raw_bytes, signature_bytes, label).
    """
    cycle = bg_index % 5
    if cycle == 0:
        source_id = "db-collector"
        action = "query_read"
        asset = "DB-01"
        details: dict[str, Any] = {"volume_mb": 6 + (bg_index % 14), "rows": 110 + (bg_index * 13) % 400}
        label = "Background DB-01 routine query by U200"
    elif cycle == 1:
        source_id = "edr-collector"
        action = "normal_read"
        asset = "WS-12"
        details = {"path": "/var/log/service.log", "bytes": 1024 + (bg_index % 5) * 512}
        label = "Background WS-12 normal_read by U200"
    elif cycle == 2:
        source_id = "id-collector"
        action = "session_check"
        asset = "identity"
        details = {"status": "valid", "heartbeat": bg_index}
        label = "Background U200 session check"
    elif cycle == 3:
        source_id = "cloud-collector"
        action = "query_read"
        asset = "CLD-01"
        details = {"volume_mb": 2 + (bg_index % 6), "rows": 15 + (bg_index % 30), "service": "object_store"}
        label = "Background CLD-01 routine cloud query by U200"
    else:
        source_id = "web-collector"
        action = "http_request"
        asset = "WEB-01"
        details = {"method": "GET", "path": "/health", "status": 200, "heartbeat": bg_index}
        label = "Background WEB-01 routine request by U200"

    seq = int(seq_by_source.get(source_id, 1))
    key_id = key_id_for_source(source_id)
    uid = f"{run_id}-bg-{source_id}-{seq}-{bg_index}"
    raw = _make_envelope(
        run_id=run_id,
        source_id=source_id,
        key_id=key_id,
        event_uid=uid,
        seq=seq,
        event_ms=event_ms,
        actor="U200",
        session_ref="S401",
        host="WS-12",
        asset=asset,
        action=action,
        details=details,
    )
    sig = sign_with_key(key_id, raw, keys_dir=keys_dir, passphrase=passphrase)
    return source_id, key_id, seq, raw, sig, label


THREAT_CATALOG: list[dict[str, Any]] = [
    {
        "id": "full_attack_chain",
        "scenario_id": "original_chain",
        "category": "Multi-Stage Attacks",
        "name": "Full 3-Stage Exfiltration Chain",
        "summary": "Anomalous login [12,2,6] -> WS-07 admin role_change -> 1,500 MB DB-02 bulk_read (9m span).",
        "crypto_verdict": "All 3 packets accepted (valid ML-DSA-65)",
        "detector_behavior": "IsolationForest (-0.0128) + rule_admin_grant + rule_bulk_read",
        "correlation_behavior": "3/3 ordered stages in 15m window -> Complete verified attack graph",
        "expected_risk": "98 (CRITICAL)",
        "human_action": "Propose Revoke S501 & Isolate WS-07; requires separate Reviewer approval.",
    },
    {
        "id": "anomalous_login_only",
        "scenario_id": "routine_login_only",
        "category": "Multi-Stage Attacks",
        "name": "Anomalous Login Only (Stage 1)",
        "summary": "Single U102 off-hours login with 12 failures and 6 devices, no privilege or DB follow-up.",
        "crypto_verdict": "Accepted (valid ML-DSA-65)",
        "detector_behavior": "IsolationForest outlier (-0.0128); no rule detectors triggered",
        "correlation_behavior": "1/3 stage only; missing admin_grant & bulk_read gaps",
        "expected_risk": "40 (MEDIUM)",
        "human_action": "Monitor or investigate; low impact without escalation stages.",
    },
    {
        "id": "admin_grant_only",
        "scenario_id": "original_chain",
        "category": "Multi-Stage Attacks",
        "name": "Privilege Escalation Only (Stage 2)",
        "summary": "Endpoint reports role_change granting admin on WS-07 without anomalous login or DB exfil.",
        "crypto_verdict": "Accepted (valid ML-DSA-65)",
        "detector_behavior": "Deterministic rule_admin_grant only (ML login model not involved)",
        "correlation_behavior": "1/3 stage only; missing login & bulk_read gaps",
        "expected_risk": "24 (LOW)",
        "human_action": "Verify whether privilege change had an authorized ticket.",
    },
    {
        "id": "tampered_endpoint_log",
        "scenario_id": "tampered_endpoint",
        "category": "Crypto & Integrity Attacks",
        "name": "Tampered Endpoint Log (Post-Signing Edit)",
        "summary": "Mutates endpoint role_change -> normal_read AFTER signing while keeping original signature.",
        "crypto_verdict": "Endpoint quarantined as bad_signature (login & DB accepted)",
        "detector_behavior": "Tampered packet blocked BEFORE ML/rules; DB bulk_read still flagged",
        "correlation_behavior": "2/3 partial match + missing admin_grant gap + warning badge",
        "expected_risk": "83 (CRITICAL, partial_with_warning)",
        "human_action": "Investigate quarantine & retrieve pristine archive copy before deciding.",
    },
    {
        "id": "replay_packet_attack",
        "scenario_id": "replay_db_packet",
        "category": "Crypto & Integrity Attacks",
        "name": "Packet Replay Attack (Duplicate Submission)",
        "summary": "Resubmits the exact previously accepted 1,500 MB bulk_read packet + valid signature.",
        "crypto_verdict": "2nd submission quarantined as duplicate (caught by event_uid & seq)",
        "detector_behavior": "Duplicate blocked from event ingestion; ML-DSA-65 alone cannot stop replay",
        "correlation_behavior": "Incident risk & case version remain invariant under replay",
        "expected_risk": "Unchanged (no inflation)",
        "human_action": "Review duplicate alert in Evidence ledger.",
    },
    {
        "id": "unknown_key_spoof",
        "scenario_id": "unknown_source_key",
        "category": "Crypto & Integrity Attacks",
        "name": "Unknown / Rogue Key Spoof",
        "summary": "Endpoint packet signed by an unpinned external ML-DSA-65 key (k-rogue-external-99).",
        "crypto_verdict": "Quarantined as unknown_key (never reaches events table)",
        "detector_behavior": "Rejected at key-pinning gate before schema/ML evaluation",
        "correlation_behavior": "Flagged as integrity warning; never treated as support evidence",
        "expected_risk": "Integrity warning only (or partial if other stages present)",
        "human_action": "Inspect quarantine preview; verify key inventory.",
    },
    {
        "id": "sequence_gap_attack",
        "scenario_id": "sequence_gap_late",
        "category": "Crypto & Integrity Attacks",
        "name": "Sequence Gap (Missing Intermediate Record)",
        "summary": "Emits seq=N+1 skipping seq=N (admin grant) to simulate dropped/withheld endpoint telemetry.",
        "crypto_verdict": "Accepted seq=N+1; source_gaps flags seq=N as missing",
        "detector_behavior": "Gap recorded in streams/source_gaps until missing seq arrives late",
        "correlation_behavior": "Partial graph with missing stage gap; completes if late packet arrives",
        "expected_risk": "83 -> 98 when late packet fills gap",
        "human_action": "Inspect gap in Evidence; optionally trigger Late Arrival to restore chain.",
    },
    {
        "id": "split_session_evasion",
        "scenario_id": "split_session_s502",
        "category": "Correlation & Evasion",
        "name": "Cross-Session Split (S501 vs S502)",
        "summary": "Login & admin grant occur in S501, while 1,500 MB bulk_read executes in separate session S502.",
        "crypto_verdict": "All packets accepted (valid ML-DSA-65)",
        "detector_behavior": "All 3 stage detectors fire across two distinct sessions",
        "correlation_behavior": "Session boundary prevents false single-chain join; opens 2 separate cases",
        "expected_risk": "75 (S501) & 38 (S502) instead of 98",
        "human_action": "Review both session episodes separately.",
    },
    {
        "id": "expired_window_evasion",
        "scenario_id": "expired_window_0238",
        "category": "Correlation & Evasion",
        "name": "Expired 15-Minute Correlation Window",
        "summary": "Bulk read arrives +35 minutes after login, outside the 15-minute inclusive window.",
        "crypto_verdict": "All packets accepted (valid ML-DSA-65)",
        "detector_behavior": "All 3 detectors fire, but temporal distance exceeds 900,000 ms",
        "correlation_behavior": "Window expiry blocks 3/3 match; marks expired_window_detected",
        "expected_risk": "83 (CRITICAL, partial_with_warning)",
        "human_action": "Inspect timeline gap before escalating.",
    },
    {
        "id": "benign_maintenance",
        "scenario_id": "benign_maintenance",
        "category": "Benign / False Positive",
        "name": "Authorized Off-Hours Maintenance (CHG-2026-441)",
        "summary": "Valid signed off-hours login [3,2,4], admin grant, and backup export under change ticket.",
        "crypto_verdict": "All packets accepted (valid ML-DSA-65)",
        "detector_behavior": "IsolationForest flags off-hours outlier (-0.0128) + rules fire (false positive)",
        "correlation_behavior": "3/3 stages match, with change_ticket=CHG-2026-441 in signed details",
        "expected_risk": "98 (CRITICAL until reviewed)",
        "human_action": "Analyst proposes Dismissal; Reviewer approves dismissal with 0 resource changes.",
    },
    {
        "id": "lateral_movement_chain",
        "scenario_id": "lateral_movement_chain",
        "category": "Multi-Stage Attacks",
        "name": "Lateral Movement Chain (WS-07 -> SRV-01)",
        "summary": "Login [12,2,6] -> WS-07 admin role_change -> lateral_move WS-07 to SRV-01 -> 1,500 MB DB-02 bulk_read.",
        "crypto_verdict": "All 4 packets accepted (valid ML-DSA-65)",
        "detector_behavior": "IsolationForest (-0.0128) + rule_admin_grant + rule_lateral_movement + rule_bulk_read",
        "correlation_behavior": "4/4 ordered stages in 15m window -> Complete verified attack graph with lateral movement",
        "expected_risk": "98 (CRITICAL)",
        "human_action": "Propose Revoke S501 & Isolate WS-07; require separate Reviewer approval.",
    },
    {
        "id": "cloud_web_breach",
        "scenario_id": "cloud_web_breach",
        "category": "Multi-Stage Attacks",
        "name": "Cloud & Web Breach Chain",
        "summary": "Web login burst on WEB-01 -> cloud admin IAM policy change on CLD-01 -> 1,200 MB cloud storage_read.",
        "crypto_verdict": "All 3 packets accepted (valid ML-DSA-65)",
        "detector_behavior": "rule_web_bruteforce + rule_cloud_admin_grant + rule_cloud_bulk_read",
        "correlation_behavior": "3/3 ordered stages across web & cloud collectors in 15m window",
        "expected_risk": "97 (CRITICAL)",
        "human_action": "Propose Revoke S501 & Isolate WS-07; require separate Reviewer approval.",
    },
]

THREAT_IDS = {t["id"] for t in THREAT_CATALOG}


def build_threat_injection_packets(
    *,
    run_id: str,
    threat_id: str,
    base_event_ms: int,
    seq_by_source: dict[str, int],
    session_ref: str = "S501",
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> tuple[list[PlannedPacket], PlannedPacket | None]:
    """Build signed packets for on-demand threat injection into an active run.

    Returns (packets_to_ingest_now, optional_late_gap_packet_held_in_archive).
    """
    if threat_id not in THREAT_IDS:
        raise ValueError(f"Unknown threat_id: {threat_id}")

    counters = {sid: int(seq_by_source.get(sid, 1)) - 1 for sid in COLLECTOR_IDS}

    def next_seq(src: str) -> int:
        counters[src] += 1
        return counters[src]

    pkts: list[PlannedPacket] = []
    late_archive_pkt: PlannedPacket | None = None
    idx = 0

    def mk_signed(
        source_id: str,
        event_ms: int,
        action: str,
        asset: str,
        details: dict[str, Any],
        label: str,
        *,
        sess: str = session_ref,
        seq: int | None = None,
        host: str = "WS-07",
        actor: str = "U102",
    ) -> PlannedPacket:
        nonlocal idx
        s = seq if seq is not None else next_seq(source_id)
        p = _sign_packet(
            step_index=idx,
            deliver_at_ms=event_ms,
            run_id=run_id,
            source_id=source_id,
            seq=s,
            event_ms=event_ms,
            actor=actor,
            session_ref=sess,
            host=host,
            asset=asset,
            action=action,
            details=details,
            label=label,
            keys_dir=keys_dir,
            passphrase=passphrase,
            event_uid=f"{run_id}-inj-{threat_id}-{source_id}-{s}-{uuid.uuid4().hex[:6]}",
        )
        idx += 1
        return p

    if threat_id == "full_attack_chain":
        pkts.append(mk_signed("id-collector", base_event_ms, "login", "identity", {"recent_failures": 12, "hour_utc": 2, "device_count": 6, "auth_method": "password"}, "U102 anomalous sign-in [12,2,6]"))
        pkts.append(mk_signed("edr-collector", base_event_ms + 3 * 60_000, "role_change", "WS-07", {"granted_role": "admin", "target_account": "U102"}, "WS-07 role_change granting admin"))
        pkts.append(mk_signed("db-collector", base_event_ms + 9 * 60_000, "bulk_read", "DB-02", {"volume_mb": 1500, "table": "customer_ledger", "rows": 420000}, "DB-02 bulk_read 1,500 MB"))

    elif threat_id == "anomalous_login_only":
        pkts.append(mk_signed("id-collector", base_event_ms, "login", "identity", {"recent_failures": 12, "hour_utc": 2, "device_count": 6, "auth_method": "password"}, "U102 anomalous sign-in [12,2,6]"))

    elif threat_id == "admin_grant_only":
        pkts.append(mk_signed("edr-collector", base_event_ms, "role_change", "WS-07", {"granted_role": "admin", "target_account": "U102"}, "WS-07 role_change granting admin"))

    elif threat_id == "tampered_endpoint_log":
        pkts.append(mk_signed("id-collector", base_event_ms, "login", "identity", {"recent_failures": 12, "hour_utc": 2, "device_count": 6, "auth_method": "password"}, "U102 anomalous sign-in [12,2,6]"))
        edr_seq = next_seq("edr-collector")
        edr_key = key_id_for_source("edr-collector")
        uid = f"{run_id}-inj-tamper-{edr_seq}-{uuid.uuid4().hex[:6]}"
        pristine_raw = _make_envelope(
            run_id=run_id, source_id="edr-collector", key_id=edr_key, event_uid=uid,
            seq=edr_seq, event_ms=base_event_ms + 3 * 60_000, actor="U102",
            session_ref=session_ref, host="WS-07", asset="WS-07",
            action="role_change", details={"granted_role": "admin", "target_account": "U102"},
        )
        pristine_sig = sign_with_key(edr_key, pristine_raw, keys_dir=keys_dir, passphrase=passphrase)
        tampered_obj = json.loads(pristine_raw.decode("utf-8"))
        tampered_obj["action"] = "normal_read"
        pkts.append(
            PlannedPacket(
                step_index=idx,
                deliver_at_ms=base_event_ms + 3 * 60_000,
                channel="edr-collector",
                key_hint=edr_key,
                raw_bytes=canonical_json_bytes(tampered_obj),
                signature=pristine_sig,
                is_background=False,
                label="Tampered endpoint packet (role_change -> normal_read)",
                archive_raw_bytes=pristine_raw,
                archive_signature=pristine_sig,
                archive_source_id="edr-collector",
                archive_seq=edr_seq,
                archive_key_id=edr_key,
            )
        )
        idx += 1
        pkts.append(mk_signed("db-collector", base_event_ms + 9 * 60_000, "bulk_read", "DB-02", {"volume_mb": 1500, "table": "customer_ledger", "rows": 420000}, "DB-02 bulk_read 1,500 MB"))

    elif threat_id == "replay_packet_attack":
        db_p = mk_signed("db-collector", base_event_ms, "bulk_read", "DB-02", {"volume_mb": 1500, "table": "customer_ledger", "rows": 420000}, "DB-02 bulk_read 1,500 MB")
        pkts.append(db_p)
        pkts.append(
            PlannedPacket(
                step_index=idx,
                deliver_at_ms=base_event_ms + 60_000,
                channel=db_p.channel,
                key_hint=db_p.key_hint,
                raw_bytes=db_p.raw_bytes,
                signature=db_p.signature,
                is_background=False,
                label="Replayed DB-02 bulk_read packet (exact raw + sig)",
            )
        )
        idx += 1

    elif threat_id == "unknown_key_spoof":
        edr_seq = next_seq("edr-collector")
        rogue_priv = MLDSA65PrivateKey.generate()
        rogue_kid = "k-rogue-external-99"
        raw = _make_envelope(
            run_id=run_id, source_id="edr-collector", key_id=rogue_kid,
            event_uid=f"{run_id}-inj-rogue-{edr_seq}-{uuid.uuid4().hex[:6]}",
            seq=edr_seq, event_ms=base_event_ms, actor="U102",
            session_ref=session_ref, host="WS-07", asset="WS-07",
            action="role_change", details={"granted_role": "admin", "target_account": "U102"},
        )
        pkts.append(
            PlannedPacket(
                step_index=idx,
                deliver_at_ms=base_event_ms,
                channel="edr-collector",
                key_hint=rogue_kid,
                raw_bytes=raw,
                signature=rogue_priv.sign(raw),
                is_background=False,
                label="Spoofed endpoint packet signed by unknown external key",
            )
        )
        idx += 1

    elif threat_id == "sequence_gap_attack":
        pkts.append(mk_signed("id-collector", base_event_ms, "login", "identity", {"recent_failures": 12, "hour_utc": 2, "device_count": 6, "auth_method": "password"}, "U102 anomalous sign-in [12,2,6]"))
        missing_seq = next_seq("edr-collector")
        present_seq = next_seq("edr-collector")
        # Hold missing_seq in archive so user can inject it late on demand!
        late_archive_pkt = mk_signed("edr-collector", base_event_ms + 3 * 60_000, "role_change", "WS-07", {"granted_role": "admin", "target_account": "U102", "late_delivery": True}, f"Late role_change seq={missing_seq}", seq=missing_seq)
        pkts.append(mk_signed("edr-collector", base_event_ms + 5 * 60_000, "normal_read", "WS-12", {"path": "/etc/motd", "bytes": 512}, f"WS-12 normal_read seq={present_seq} (skips seq={missing_seq})", seq=present_seq))
        pkts.append(mk_signed("db-collector", base_event_ms + 9 * 60_000, "bulk_read", "DB-02", {"volume_mb": 1500, "table": "customer_ledger", "rows": 420000}, "DB-02 bulk_read 1,500 MB"))

    elif threat_id == "split_session_evasion":
        alt_sess = "S502" if session_ref != "S502" else "S503"
        pkts.append(mk_signed("id-collector", base_event_ms, "login", "identity", {"recent_failures": 12, "hour_utc": 2, "device_count": 6, "auth_method": "password"}, f"U102 anomalous sign-in ({session_ref})"))
        pkts.append(mk_signed("edr-collector", base_event_ms + 3 * 60_000, "role_change", "WS-07", {"granted_role": "admin", "target_account": "U102"}, f"WS-07 role_change ({session_ref})"))
        pkts.append(mk_signed("db-collector", base_event_ms + 9 * 60_000, "bulk_read", "DB-02", {"volume_mb": 1500, "table": "customer_ledger", "rows": 420000}, f"DB-02 bulk_read ({alt_sess})", sess=alt_sess))

    elif threat_id == "expired_window_evasion":
        pkts.append(mk_signed("id-collector", base_event_ms, "login", "identity", {"recent_failures": 12, "hour_utc": 2, "device_count": 6, "auth_method": "password"}, "U102 anomalous sign-in"))
        pkts.append(mk_signed("edr-collector", base_event_ms + 3 * 60_000, "role_change", "WS-07", {"granted_role": "admin", "target_account": "U102"}, "WS-07 role_change"))
        pkts.append(mk_signed("db-collector", base_event_ms + 35 * 60_000, "bulk_read", "DB-02", {"volume_mb": 1500, "table": "customer_ledger", "rows": 420000}, "DB-02 bulk_read (+35m expired window)"))

    elif threat_id == "benign_maintenance":
        pkts.append(mk_signed("id-collector", base_event_ms, "login", "identity", {"recent_failures": 3, "hour_utc": 2, "device_count": 4, "auth_method": "hardware_token", "change_ticket": "CHG-2026-441", "maintenance_window": True}, "U102 maintenance login (CHG-2026-441)"))
        pkts.append(mk_signed("edr-collector", base_event_ms + 3 * 60_000, "role_change", "WS-07", {"granted_role": "admin", "target_account": "U102", "change_ticket": "CHG-2026-441", "maintenance_window": True}, "WS-07 maintenance role_change (CHG-2026-441)"))
        pkts.append(mk_signed("db-collector", base_event_ms + 9 * 60_000, "bulk_read", "DB-02", {"volume_mb": 1500, "table": "customer_ledger", "rows": 420000, "change_ticket": "CHG-2026-441", "maintenance_window": True, "purpose": "scheduled_backup_export"}, "DB-02 maintenance export (CHG-2026-441)"))

    elif threat_id == "lateral_movement_chain":
        pkts.append(mk_signed("id-collector", base_event_ms, "login", "identity", {"recent_failures": 12, "hour_utc": 2, "device_count": 6, "auth_method": "password"}, "U102 anomalous sign-in [12,2,6]"))
        pkts.append(mk_signed("edr-collector", base_event_ms + 3 * 60_000, "role_change", "WS-07", {"granted_role": "admin", "target_account": "U102"}, "WS-07 role_change granting admin"))
        pkts.append(mk_signed("edr-collector", base_event_ms + 6 * 60_000, "lateral_move", "SRV-01", {"source_host": "WS-07", "target_host": "SRV-01", "method": "remote_service", "account": "U102"}, "WS-07 -> SRV-01 lateral movement"))
        pkts.append(mk_signed("db-collector", base_event_ms + 9 * 60_000, "bulk_read", "DB-02", {"volume_mb": 1500, "table": "customer_ledger", "rows": 420000}, "DB-02 bulk_read 1,500 MB"))

    elif threat_id == "cloud_web_breach":
        pkts.append(mk_signed("web-collector", base_event_ms, "login_attempt", "WEB-01", {"failed_attempts": 25, "target_account": "admin", "client_ip": "203.0.113.7", "path": "/login"}, "WEB-01 web login_attempt burst (25 failures)", host="WEB-01"))
        pkts.append(mk_signed("cloud-collector", base_event_ms + 3 * 60_000, "iam_policy_change", "CLD-01", {"granted_role": "admin", "policy": "AdministratorAccess", "target_account": "U102", "region": "eu-west-1"}, "CLD-01 cloud admin policy change", host="CLD-01"))
        pkts.append(mk_signed("cloud-collector", base_event_ms + 7 * 60_000, "storage_read", "CLD-01", {"volume_mb": 1200, "bucket": "customer-exports", "rows": 260000}, "CLD-01 cloud storage_read 1,200 MB", host="CLD-01"))

    return pkts, late_archive_pkt


def export_static_fixtures() -> Path:
    """Write deterministic scenario catalog metadata to fixtures/scenario_catalog.json."""
    fixtures_dir = BASE_DIR / "fixtures"
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    out_path = fixtures_dir / "scenario_catalog.json"
    out_path.write_text(
        json.dumps({"scenarios": SCENARIO_CATALOG}, indent=2),
        encoding="utf-8",
    )
    return out_path
