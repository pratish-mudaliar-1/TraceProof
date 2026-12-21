"""Tests for ML-DSA-65 crypto, strict ingestion, replay/conflict, and DB triggers."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from backend.crypto import (
    canonical_json_bytes,
    encode_base64,
    key_id_for_source,
    run_mldsa_smoke_test,
    sign_with_key,
)
from backend.db import open_connection, write_tx
from backend.ingestion import ingest_packet
from backend.main import create_app
from backend.scenarios import _make_envelope, utc_hm
from backend.simulator import create_run


def test_mldsa65_smoke_and_signature_size() -> None:
    health = run_mldsa_smoke_test()
    assert health.available is True
    assert health.algorithm == "ML-DSA-65"
    assert health.signature_bytes == 3309
    assert health.reload_verified is True


def test_ingestion_security_rejections_and_replay(env_paths: tuple[Path, Path]) -> None:
    db_path, keys_dir = env_paths
    pw = "test-key-passphrase"

    with write_tx(db_path) as conn:
        run = create_run(conn, scenario="routine_login_only", step_mode=True, keys_dir=keys_dir, passphrase=pw)
        run_id = run["id"]

        # 1. Unknown key
        rogue = MLDSA65PrivateKey.generate()
        raw_unk = _make_envelope(
            run_id=run_id, source_id="id-collector", key_id="k-unknown",
            event_uid="u1", seq=1, event_ms=utc_hm(10, 0), actor="U102",
            session_ref="S1", host="WS-07", asset="identity", action="login",
            details={"recent_failures": 0, "hour_utc": 10, "device_count": 1},
        )
        r_unk = ingest_packet(conn, run_id=run_id, channel="id-collector", key_hint="k-unknown", raw_bytes=raw_unk, signature_bytes=rogue.sign(raw_unk))
        assert r_unk["verdict"] == "unknown_key"

        # 2. Forged key hint (report key used on event channel)
        r_forged = ingest_packet(conn, run_id=run_id, channel="id-collector", key_hint=key_id_for_source("report-signer"), raw_bytes=raw_unk, signature_bytes=b"bad")
        assert r_forged["verdict"] == "unknown_key"

        # 3. Malformed payload (duplicate JSON keys signed by real key)
        edr_key = key_id_for_source("edr-collector")
        dup_json = b'{"action":"normal_read","action":"role_change","actor":"U102","asset":"WS-07","details":{},"event_ms":1797818400000,"event_uid":"d1","host":"WS-07","key_id":"' + edr_key.encode() + b'","run_id":"' + run_id.encode() + b'","schema_version":"1.0","seq":1,"session_ref":"S1","source_id":"edr-collector"}'
        r_dup_json = ingest_packet(conn, run_id=run_id, channel="edr-collector", key_hint=edr_key, raw_bytes=dup_json, signature_bytes=sign_with_key(edr_key, dup_json, keys_dir=keys_dir, passphrase=pw))
        assert r_dup_json["verdict"] == "malformed"

        # 4. Wrong channel/run context
        wrong_run_raw = _make_envelope(
            run_id="run-other", source_id="edr-collector", key_id=edr_key,
            event_uid="w1", seq=1, event_ms=utc_hm(10, 0), actor="U102",
            session_ref="S1", host="WS-07", asset="WS-07", action="normal_read", details={},
        )
        r_wrong = ingest_packet(conn, run_id=run_id, channel="edr-collector", key_hint=edr_key, raw_bytes=wrong_run_raw, signature_bytes=sign_with_key(edr_key, wrong_run_raw, keys_dir=keys_dir, passphrase=pw))
        assert r_wrong["verdict"] == "wrong_context"

        # 5. Valid packet seq=1 accepted (and note invalid packets above did NOT consume seq=1!)
        valid_raw = _make_envelope(
            run_id=run_id, source_id="edr-collector", key_id=edr_key,
            event_uid="valid-1", seq=1, event_ms=utc_hm(10, 5), actor="U102",
            session_ref="S1", host="WS-07", asset="WS-07", action="normal_read", details={"path": "/a"},
        )
        valid_sig = sign_with_key(edr_key, valid_raw, keys_dir=keys_dir, passphrase=pw)
        r_ok = ingest_packet(conn, run_id=run_id, channel="edr-collector", key_hint=edr_key, raw_bytes=valid_raw, signature_bytes=valid_sig)
        assert r_ok["verdict"] == "accepted"

        # 6. Conflicting reuse of seq=1 with different signed content
        conflict_raw = _make_envelope(
            run_id=run_id, source_id="edr-collector", key_id=edr_key,
            event_uid="conflict-1", seq=1, event_ms=utc_hm(10, 6), actor="U102",
            session_ref="S1", host="WS-07", asset="WS-07", action="role_change", details={"granted_role": "admin"},
        )
        r_conf = ingest_packet(conn, run_id=run_id, channel="edr-collector", key_hint=edr_key, raw_bytes=conflict_raw, signature_bytes=sign_with_key(edr_key, conflict_raw, keys_dir=keys_dir, passphrase=pw))
        assert r_conf["verdict"] == "conflict"

    # 7. Replay after server/app restart still detected as duplicate
    _ = create_app(db_path=db_path, keys_dir=keys_dir, passphrase=pw)
    with write_tx(db_path) as conn:
        r_rep = ingest_packet(conn, run_id=run_id, channel="edr-collector", key_hint=edr_key, raw_bytes=valid_raw, signature_bytes=valid_sig)
        assert r_rep["verdict"] == "duplicate"


def test_sqlite_triggers_block_quarantined_support_and_mutation(env_paths: tuple[Path, Path]) -> None:
    db_path, keys_dir = env_paths
    pw = "test-key-passphrase"

    with write_tx(db_path) as conn:
        run = create_run(conn, scenario="tampered_endpoint", step_mode=True, keys_dir=keys_dir, passphrase=pw)
        run_id = run["id"]

        # Ingest tampered packet directly
        edr_key = key_id_for_source("edr-collector")
        res = ingest_packet(
            conn,
            run_id=run_id,
            channel="edr-collector",
            key_hint=edr_key,
            raw_bytes=b'{"bad":"tamper"}',
            signature_bytes=b"0" * 3309,
        )
        assert res["verdict"] == "bad_signature"
        bad_pid = res["packet_id"]

        # Attempt to create an incident and link quarantined packet as 'support' -> must ABORT!
        conn.execute(
            "INSERT INTO incidents(id, run_id, case_key, status, evidence_state, risk, factors_json, version, created_at, updated_at) VALUES ('inc-t', ?, 'case:test', 'open', 'partial', 10, '{}', 1, 1, 1)",
            (run_id,),
        )
        raised = False
        try:
            conn.execute(
                "INSERT INTO evidence(run_id, incident_id, packet_id, relation) VALUES (?, 'inc-t', ?, 'support')",
                (run_id, bad_pid),
            )
        except sqlite3.IntegrityError:
            raised = True
        assert raised, "Trigger support_only must reject quarantined packet as support"

        # Attempt to UPDATE or DELETE packets -> must ABORT!
        upd_raised = False
        try:
            conn.execute("UPDATE packets SET verdict = 'accepted' WHERE id = ?", (bad_pid,))
        except sqlite3.IntegrityError:
            upd_raised = True
        assert upd_raised, "Trigger immutable_packets_UPDATE must reject updates"
