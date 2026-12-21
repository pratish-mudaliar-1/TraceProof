"""Collector packet verification, strict envelope parsing, quarantine, and gap tracking."""

from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

from backend.audit import append_audit
from backend.config import PERMITTED_ACTIONS_BY_SOURCE, settings
from backend.correlation import correlate_run
from backend.crypto import (
    canonical_json_bytes,
    get_crypto_health,
    parse_strict_json_bytes,
    sha3_256_hex,
    verify_with_public_der,
)
from backend.db import now_ms
from backend.ml import evaluate_event_findings

REQUIRED_ENVELOPE_FIELDS = {
    "schema_version": str,
    "run_id": str,
    "source_id": str,
    "key_id": str,
    "event_uid": str,
    "seq": int,
    "event_ms": int,
    "actor": str,
    "session_ref": str,
    "host": str,
    "asset": str,
    "action": str,
    "details": dict,
}


def _emit_outbox(conn: sqlite3.Connection, run_id: str, topic: str, payload: dict[str, Any], at_ms: int) -> None:
    conn.execute(
        "INSERT INTO outbox(run_id, topic, payload_json, at_ms) VALUES (?, ?, ?, ?)",
        (run_id, topic, canonical_json_bytes(payload).decode("utf-8"), at_ms),
    )


def _record_quarantine_alert(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    packet_id: int,
    channel: str,
    verdict: str,
    reason: str,
    at_ms: int,
) -> None:
    alert_id = f"alt-{uuid.uuid4().hex[:10]}"
    conn.execute(
        """
        INSERT INTO alerts(id, run_id, incident_id, packet_id, severity, category, title, message, acknowledged, created_at)
        VALUES (?, ?, NULL, ?, 'warning', 'integrity', ?, ?, 0, ?)
        """,
        (
            alert_id,
            run_id,
            packet_id,
            f"Packet quarantined ({verdict}) on {channel}",
            reason,
            at_ms,
        ),
    )


def ingest_packet(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    channel: str,
    key_hint: str | None,
    raw_bytes: bytes,
    signature_bytes: bytes,
    received_at: int | None = None,
) -> dict[str, Any]:
    """Verify ML-DSA-65 packet, enforce schema & sequence invariants, persist verdict, and run detectors."""
    health = get_crypto_health()
    if not health.available:
        raise RuntimeError(f"ML-DSA-65 crypto unavailable; ingestion blocked: {health.error}")

    ts = received_at if received_at is not None else now_ms()

    if len(raw_bytes) > settings.max_packet_bytes:
        verdict = "malformed"
        reason = f"Packet size {len(raw_bytes)} exceeds max {settings.max_packet_bytes} bytes"
        cur = conn.execute(
            """
            INSERT INTO packets(run_id, channel, key_hint, received_at, raw, signature, verdict, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (run_id, channel, key_hint, ts, raw_bytes[:1024], signature_bytes[:1024], verdict, reason),
        )
        pkt_id = int(cur.lastrowid)
        _record_quarantine_alert(conn, run_id=run_id, packet_id=pkt_id, channel=channel, verdict=verdict, reason=reason, at_ms=ts)
        append_audit(conn, run_id=run_id, actor=channel, verb="packet.quarantined", object_id=str(pkt_id), body={"verdict": verdict, "reason": reason}, at_ms=ts)
        _emit_outbox(conn, run_id, "packet", {"packet_id": pkt_id, "verdict": verdict, "channel": channel}, ts)
        return {"packet_id": pkt_id, "verdict": verdict, "reason": reason, "event_id": None}

    # Verify channel exists
    src_row = conn.execute("SELECT id FROM sources WHERE id = ?", (channel,)).fetchone()
    if not src_row:
        verdict = "wrong_context"
        reason = f"Unregistered collector channel: {channel}"
        cur = conn.execute(
            "INSERT INTO packets(run_id, channel, key_hint, received_at, raw, signature, verdict, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, channel, key_hint, ts, raw_bytes, signature_bytes, verdict, reason),
        )
        pkt_id = int(cur.lastrowid)
        _record_quarantine_alert(conn, run_id=run_id, packet_id=pkt_id, channel=channel, verdict=verdict, reason=reason, at_ms=ts)
        append_audit(conn, run_id=run_id, actor=channel, verb="packet.quarantined", object_id=str(pkt_id), body={"verdict": verdict, "reason": reason}, at_ms=ts)
        _emit_outbox(conn, run_id, "packet", {"packet_id": pkt_id, "verdict": verdict, "channel": channel}, ts)
        return {"packet_id": pkt_id, "verdict": verdict, "reason": reason, "event_id": None}

    # Lookup pinned key for channel + key_hint (never accept keys supplied in packets)
    if not key_hint:
        verdict = "unknown_key"
        reason = "Missing key_hint for pinned source lookup"
        cur = conn.execute(
            "INSERT INTO packets(run_id, channel, key_hint, received_at, raw, signature, verdict, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, channel, key_hint, ts, raw_bytes, signature_bytes, verdict, reason),
        )
        pkt_id = int(cur.lastrowid)
        _record_quarantine_alert(conn, run_id=run_id, packet_id=pkt_id, channel=channel, verdict=verdict, reason=reason, at_ms=ts)
        append_audit(conn, run_id=run_id, actor=channel, verb="packet.quarantined", object_id=str(pkt_id), body={"verdict": verdict, "reason": reason}, at_ms=ts)
        _emit_outbox(conn, run_id, "packet", {"packet_id": pkt_id, "verdict": verdict, "channel": channel}, ts)
        return {"packet_id": pkt_id, "verdict": verdict, "reason": reason, "event_id": None}

    key_row = conn.execute(
        "SELECT id, source_id, purpose, public_der, fingerprint, retired_at FROM signing_keys WHERE id = ? AND source_id = ?",
        (key_hint, channel),
    ).fetchone()
    if not key_row:
        verdict = "unknown_key"
        reason = f"Key '{key_hint}' is not pinned for channel '{channel}'"
        cur = conn.execute(
            "INSERT INTO packets(run_id, channel, key_hint, received_at, raw, signature, verdict, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, channel, key_hint, ts, raw_bytes, signature_bytes, verdict, reason),
        )
        pkt_id = int(cur.lastrowid)
        _record_quarantine_alert(conn, run_id=run_id, packet_id=pkt_id, channel=channel, verdict=verdict, reason=reason, at_ms=ts)
        append_audit(conn, run_id=run_id, actor=channel, verb="packet.quarantined", object_id=str(pkt_id), body={"verdict": verdict, "reason": reason, "key_hint": key_hint}, at_ms=ts)
        _emit_outbox(conn, run_id, "packet", {"packet_id": pkt_id, "verdict": verdict, "channel": channel}, ts)
        return {"packet_id": pkt_id, "verdict": verdict, "reason": reason, "event_id": None}

    if key_row["purpose"] != "event":
        verdict = "wrong_context"
        reason = f"Key '{key_hint}' has purpose='{key_row['purpose']}', expected 'event'"
        cur = conn.execute(
            "INSERT INTO packets(run_id, channel, key_hint, received_at, raw, signature, verdict, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, channel, key_hint, ts, raw_bytes, signature_bytes, verdict, reason),
        )
        pkt_id = int(cur.lastrowid)
        _record_quarantine_alert(conn, run_id=run_id, packet_id=pkt_id, channel=channel, verdict=verdict, reason=reason, at_ms=ts)
        append_audit(conn, run_id=run_id, actor=channel, verb="packet.quarantined", object_id=str(pkt_id), body={"verdict": verdict, "reason": reason}, at_ms=ts)
        _emit_outbox(conn, run_id, "packet", {"packet_id": pkt_id, "verdict": verdict, "channel": channel}, ts)
        return {"packet_id": pkt_id, "verdict": verdict, "reason": reason, "event_id": None}

    if key_row["retired_at"] is not None:
        verdict = "retired_key"
        reason = f"Key '{key_hint}' was retired at {key_row['retired_at']}"
        cur = conn.execute(
            "INSERT INTO packets(run_id, channel, key_hint, received_at, raw, signature, verdict, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, channel, key_hint, ts, raw_bytes, signature_bytes, verdict, reason),
        )
        pkt_id = int(cur.lastrowid)
        _record_quarantine_alert(conn, run_id=run_id, packet_id=pkt_id, channel=channel, verdict=verdict, reason=reason, at_ms=ts)
        append_audit(conn, run_id=run_id, actor=channel, verb="packet.quarantined", object_id=str(pkt_id), body={"verdict": verdict, "reason": reason}, at_ms=ts)
        _emit_outbox(conn, run_id, "packet", {"packet_id": pkt_id, "verdict": verdict, "channel": channel}, ts)
        return {"packet_id": pkt_id, "verdict": verdict, "reason": reason, "event_id": None}

    # Verify ML-DSA-65 signature over exact original raw bytes BEFORE trusting any payload field
    sig_ok, verify_ms, sig_err = verify_with_public_der(bytes(key_row["public_der"]), signature_bytes, raw_bytes)
    if not sig_ok:
        verdict = "bad_signature"
        reason = sig_err or "ML-DSA-65 signature verification failed"
        cur = conn.execute(
            "INSERT INTO packets(run_id, channel, key_hint, received_at, raw, signature, verdict, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, channel, key_hint, ts, raw_bytes, signature_bytes, verdict, reason),
        )
        pkt_id = int(cur.lastrowid)
        _record_quarantine_alert(conn, run_id=run_id, packet_id=pkt_id, channel=channel, verdict=verdict, reason=reason, at_ms=ts)
        append_audit(
            conn,
            run_id=run_id,
            actor=channel,
            verb="packet.bad_signature",
            object_id=str(pkt_id),
            body={"verdict": verdict, "key_hint": key_hint, "sig_len": len(signature_bytes), "verify_ms": verify_ms},
            at_ms=ts,
        )
        correlate_run(conn, run_id, at_ms=ts)
        _emit_outbox(conn, run_id, "packet", {"packet_id": pkt_id, "verdict": verdict, "channel": channel}, ts)
        return {"packet_id": pkt_id, "verdict": verdict, "reason": reason, "event_id": None, "verify_ms": verify_ms}

    # Now parse strictly and enforce schema & context
    try:
        payload = parse_strict_json_bytes(raw_bytes)
        for field, expected_type in REQUIRED_ENVELOPE_FIELDS.items():
            if field not in payload:
                raise ValueError(f"Missing required field: {field}")
            val = payload[field]
            if expected_type is int and (isinstance(val, bool) or not isinstance(val, int)):
                raise ValueError(f"Field '{field}' must be an integer")
            if expected_type is not int and not isinstance(val, expected_type):
                raise ValueError(f"Field '{field}' has invalid type")
        if payload["seq"] <= 0:
            raise ValueError("Field 'seq' must be > 0")
        if payload["event_ms"] <= 0:
            raise ValueError("Field 'event_ms' must be > 0")
        if set(payload.keys()) != set(REQUIRED_ENVELOPE_FIELDS.keys()):
            extra = sorted(set(payload.keys()) - set(REQUIRED_ENVELOPE_FIELDS.keys()))
            raise ValueError(f"Unexpected fields in envelope: {extra}")
    except Exception as exc:
        verdict = "malformed"
        reason = f"Schema validation failed: {exc}"
        cur = conn.execute(
            "INSERT INTO packets(run_id, channel, key_hint, received_at, raw, signature, verdict, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, channel, key_hint, ts, raw_bytes, signature_bytes, verdict, reason),
        )
        pkt_id = int(cur.lastrowid)
        _record_quarantine_alert(conn, run_id=run_id, packet_id=pkt_id, channel=channel, verdict=verdict, reason=reason, at_ms=ts)
        append_audit(conn, run_id=run_id, actor=channel, verb="packet.malformed", object_id=str(pkt_id), body={"reason": reason}, at_ms=ts)
        _emit_outbox(conn, run_id, "packet", {"packet_id": pkt_id, "verdict": verdict, "channel": channel}, ts)
        return {"packet_id": pkt_id, "verdict": verdict, "reason": reason, "event_id": None}

    # Check run, source, key_id, permitted actions
    if payload["run_id"] != run_id or payload["source_id"] != channel or payload["key_id"] != key_hint:
        verdict = "wrong_context"
        reason = (
            f"Envelope context mismatch: run={payload['run_id']} (expected {run_id}), "
            f"source={payload['source_id']} (expected {channel}), key={payload['key_id']} (expected {key_hint})"
        )
        cur = conn.execute(
            "INSERT INTO packets(run_id, channel, key_hint, received_at, raw, signature, verdict, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, channel, key_hint, ts, raw_bytes, signature_bytes, verdict, reason),
        )
        pkt_id = int(cur.lastrowid)
        _record_quarantine_alert(conn, run_id=run_id, packet_id=pkt_id, channel=channel, verdict=verdict, reason=reason, at_ms=ts)
        append_audit(conn, run_id=run_id, actor=channel, verb="packet.wrong_context", object_id=str(pkt_id), body={"reason": reason}, at_ms=ts)
        _emit_outbox(conn, run_id, "packet", {"packet_id": pkt_id, "verdict": verdict, "channel": channel}, ts)
        return {"packet_id": pkt_id, "verdict": verdict, "reason": reason, "event_id": None}

    permitted = PERMITTED_ACTIONS_BY_SOURCE.get(channel, set())
    if payload["action"] not in permitted:
        verdict = "wrong_context"
        reason = f"Action '{payload['action']}' is not permitted for channel '{channel}'"
        cur = conn.execute(
            "INSERT INTO packets(run_id, channel, key_hint, received_at, raw, signature, verdict, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, channel, key_hint, ts, raw_bytes, signature_bytes, verdict, reason),
        )
        pkt_id = int(cur.lastrowid)
        _record_quarantine_alert(conn, run_id=run_id, packet_id=pkt_id, channel=channel, verdict=verdict, reason=reason, at_ms=ts)
        append_audit(conn, run_id=run_id, actor=channel, verb="packet.wrong_context", object_id=str(pkt_id), body={"reason": reason}, at_ms=ts)
        _emit_outbox(conn, run_id, "packet", {"packet_id": pkt_id, "verdict": verdict, "channel": channel}, ts)
        return {"packet_id": pkt_id, "verdict": verdict, "reason": reason, "event_id": None}

    raw_sha3 = sha3_256_hex(raw_bytes)
    seq = int(payload["seq"])
    event_uid = payload["event_uid"]

    # Replay & conflict detection by event_uid or (source_id, seq)
    existing_uid = conn.execute(
        "SELECT id, sha3, seq FROM events WHERE run_id = ? AND event_uid = ?",
        (run_id, event_uid),
    ).fetchone()
    existing_seq = conn.execute(
        "SELECT id, sha3, event_uid FROM events WHERE run_id = ? AND source_id = ? AND seq = ?",
        (run_id, channel, seq),
    ).fetchone()

    existing = existing_uid or existing_seq
    if existing:
        if existing["sha3"] == raw_sha3:
            verdict = "duplicate"
            reason = f"Duplicate replay of previously accepted event (seq={seq}, event_uid={event_uid})"
        else:
            verdict = "conflict"
            reason = f"Conflicting reuse of seq={seq} or event_uid={event_uid} with different signed content"

        cur = conn.execute(
            "INSERT INTO packets(run_id, channel, key_hint, received_at, raw, signature, verdict, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, channel, key_hint, ts, raw_bytes, signature_bytes, verdict, reason),
        )
        pkt_id = int(cur.lastrowid)
        _record_quarantine_alert(conn, run_id=run_id, packet_id=pkt_id, channel=channel, verdict=verdict, reason=reason, at_ms=ts)
        append_audit(
            conn,
            run_id=run_id,
            actor=channel,
            verb=f"packet.{verdict}",
            object_id=str(pkt_id),
            body={"verdict": verdict, "seq": seq, "event_uid": event_uid, "sha3": raw_sha3[:16]},
            at_ms=ts,
        )
        # Note: duplicates must NOT alter incident risk!
        _emit_outbox(conn, run_id, "packet", {"packet_id": pkt_id, "verdict": verdict, "channel": channel}, ts)
        return {"packet_id": pkt_id, "verdict": verdict, "reason": reason, "event_id": None}

    # Accepted packet!
    reason = f"Verified ML-DSA-65 ({len(signature_bytes)}B) in {verify_ms:.2f}ms; sha3={raw_sha3[:12]}..."
    cur = conn.execute(
        "INSERT INTO packets(run_id, channel, key_hint, received_at, raw, signature, verdict, reason) VALUES (?, ?, ?, ?, ?, ?, 'accepted', ?)",
        (run_id, channel, key_hint, ts, raw_bytes, signature_bytes, reason),
    )
    pkt_id = int(cur.lastrowid)

    details_json = canonical_json_bytes(payload["details"]).decode("utf-8")
    ev_cur = conn.execute(
        """
        INSERT INTO events(run_id, packet_id, source_id, key_id, event_uid, seq, event_ms, actor, session_ref, host, action, asset, details_json, sha3)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            pkt_id,
            channel,
            key_hint,
            event_uid,
            seq,
            int(payload["event_ms"]),
            payload["actor"],
            payload["session_ref"],
            payload["host"],
            payload["action"],
            payload["asset"],
            details_json,
            raw_sha3,
        ),
    )
    event_id = int(ev_cur.lastrowid)

    # Sequence stream & gap tracking (per run, per source)
    stream_row = conn.execute(
        "SELECT next_expected_seq, last_seq FROM streams WHERE run_id = ? AND source_id = ?",
        (run_id, channel),
    ).fetchone()
    if not stream_row:
        if seq > 1:
            conn.execute(
                "INSERT INTO source_gaps(run_id, source_id, seq_start, seq_end, status, detected_at) VALUES (?, ?, 1, ?, 'missing', ?)",
                (run_id, channel, seq - 1, ts),
            )
        conn.execute(
            "INSERT INTO streams(run_id, source_id, next_expected_seq, last_seq, last_event_ms, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (run_id, channel, seq + 1, seq, int(payload["event_ms"]), ts),
        )
    else:
        next_exp = int(stream_row["next_expected_seq"])
        last_seq = int(stream_row["last_seq"])
        if seq > next_exp:
            # Missing range [next_exp, seq - 1]
            conn.execute(
                "INSERT OR IGNORE INTO source_gaps(run_id, source_id, seq_start, seq_end, status, detected_at) VALUES (?, ?, ?, ?, 'missing', ?)",
                (run_id, channel, next_exp, seq - 1, ts),
            )
        elif seq < next_exp:
            # Check if this late arrival fills a missing gap!
            missing_gaps = conn.execute(
                "SELECT id, seq_start, seq_end FROM source_gaps WHERE run_id = ? AND source_id = ? AND status = 'missing' AND seq_start <= ? AND seq_end >= ?",
                (run_id, channel, seq, seq),
            ).fetchall()
            for mg in missing_gaps:
                gs, ge = int(mg["seq_start"]), int(mg["seq_end"])
                if gs == ge == seq:
                    conn.execute(
                        "UPDATE source_gaps SET status = 'filled', resolved_at = ?, resolution_packet_id = ? WHERE id = ?",
                        (ts, pkt_id, mg["id"]),
                    )
                else:
                    # Split range around filled seq
                    conn.execute(
                        "UPDATE source_gaps SET status = 'filled', resolved_at = ?, resolution_packet_id = ? WHERE id = ?",
                        (ts, pkt_id, mg["id"]),
                    )
                    if gs < seq:
                        conn.execute(
                            "INSERT OR IGNORE INTO source_gaps(run_id, source_id, seq_start, seq_end, status, detected_at) VALUES (?, ?, ?, ?, 'missing', ?)",
                            (run_id, channel, gs, seq - 1, ts),
                        )
                    if seq < ge:
                        conn.execute(
                            "INSERT OR IGNORE INTO source_gaps(run_id, source_id, seq_start, seq_end, status, detected_at) VALUES (?, ?, ?, ?, 'missing', ?)",
                            (run_id, channel, seq + 1, ge, ts),
                        )
                append_audit(
                    conn,
                    run_id=run_id,
                    actor=channel,
                    verb="stream.gap_filled",
                    object_id=f"{channel}:{seq}",
                    body={"seq": seq, "packet_id": pkt_id},
                    at_ms=ts,
                )

        new_last = max(last_seq, seq)
        new_next = max(next_exp, seq + 1)
        conn.execute(
            "UPDATE streams SET next_expected_seq = ?, last_seq = ?, last_event_ms = ?, updated_at = ? WHERE run_id = ? AND source_id = ?",
            (new_next, new_last, int(payload["event_ms"]), ts, run_id, channel),
        )

    # Run ML + rule detectors
    settings_row = conn.execute("SELECT bulk_read_mb_threshold FROM detector_settings WHERE id = 'default'").fetchone()
    threshold = int(settings_row["bulk_read_mb_threshold"]) if settings_row else settings.bulk_read_mb_threshold

    ev_dict = {
        "id": event_id,
        "source_id": channel,
        "action": payload["action"],
        "host": payload["host"],
        "asset": payload["asset"],
        "details_json": details_json,
    }
    findings = evaluate_event_findings(ev_dict, bulk_read_mb_threshold=threshold)
    for f in findings:
        conn.execute(
            "INSERT INTO findings(run_id, event_id, detector, version, score, reason_json) VALUES (?, ?, ?, ?, ?, ?)",
            (
                run_id,
                event_id,
                f["detector"],
                f["version"],
                f["score"],
                canonical_json_bytes(f["reason"]).decode("utf-8"),
            ),
        )

    # Run episode correlation
    incidents = correlate_run(conn, run_id, at_ms=ts)

    append_audit(
        conn,
        run_id=run_id,
        actor=channel,
        verb="packet.accepted",
        object_id=str(pkt_id),
        body={"event_id": event_id, "seq": seq, "action": payload["action"], "actor": payload["actor"], "sha3": raw_sha3[:16]},
        at_ms=ts,
    )
    _emit_outbox(
        conn,
        run_id,
        "event",
        {
            "packet_id": pkt_id,
            "event_id": event_id,
            "verdict": "accepted",
            "source_id": channel,
            "action": payload["action"],
            "incident_count": len(incidents),
        },
        ts,
    )

    return {
        "packet_id": pkt_id,
        "verdict": "accepted",
        "reason": reason,
        "event_id": event_id,
        "verify_ms": verify_ms,
        "signature_bytes": len(signature_bytes),
        "sha3": raw_sha3,
        "incidents": incidents,
    }
