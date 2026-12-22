"""Tests for all 9 scenarios, 15-minute boundary, out-of-order, and duplicate invariance."""

from __future__ import annotations

from pathlib import Path

from backend.correlation import correlate_run
from backend.crypto import key_id_for_source, sign_with_key
from backend.db import read_tx, write_tx
from backend.ingestion import ingest_packet
from backend.scenarios import _make_envelope, utc_hm
from backend.simulator import control_run, create_run, inject_threat_into_run, tick_playing_runs


def _run_all_scenario(db_path: Path, keys_dir: Path, scenario: str, step_mode: bool = True) -> dict:
    pw = "test-key-passphrase"
    actor = {"id": "u-analyst", "username": "analyst", "role": "analyst"}
    with write_tx(db_path) as conn:
        run = create_run(
            conn,
            scenario=scenario,
            step_mode=step_mode,
            include_background=not step_mode,
            keys_dir=keys_dir,
            passphrase=pw,
        )
        run_id = run["id"]
        control_run(conn, run_id=run_id, action="run_all", actor_user=actor, keys_dir=keys_dir, passphrase=pw)
        packets = conn.execute("SELECT * FROM packets WHERE run_id = ? ORDER BY id ASC", (run_id,)).fetchall()
        incidents = conn.execute("SELECT * FROM incidents WHERE run_id = ?", (run_id,)).fetchall()
        gaps = conn.execute("SELECT * FROM source_gaps WHERE run_id = ?", (run_id,)).fetchall()
        return {
            "run_id": run_id,
            "packets": [dict(p) for p in packets],
            "incidents": [dict(i) for i in incidents],
            "gaps": [dict(g) for g in gaps],
        }


def test_all_nine_scenarios(env_paths: tuple[Path, Path]) -> None:
    db_path, keys_dir = env_paths

    # 1. Original complete chain -> risk 98, critical, complete_verified
    s1 = _run_all_scenario(db_path, keys_dir, "original_chain", step_mode=False)
    assert len(s1["incidents"]) == 1
    assert s1["incidents"][0]["risk"] == 98.0
    assert s1["incidents"][0]["evidence_state"] == "complete_verified"
    assert all(p["verdict"] == "accepted" for p in s1["packets"])
    assert all(len(p["signature"]) == 3309 for p in s1["packets"])

    # 2. Tampered endpoint -> bad_signature, partial_with_warning, archive retrieval restores
    s2 = _run_all_scenario(db_path, keys_dir, "tampered_endpoint")
    verdicts2 = [p["verdict"] for p in s2["packets"]]
    assert "bad_signature" in verdicts2
    assert s2["incidents"][0]["evidence_state"] == "partial_with_warning"
    assert s2["incidents"][0]["risk"] == 83.0  # A=100(30) + C=50(15) + I=100(20) + S=90(18) = 83
    with write_tx(db_path) as conn:
        control_run(
            conn,
            run_id=s2["run_id"],
            action="retrieve_archive",
            actor_user={"id": "u-analyst", "username": "analyst", "role": "analyst"},
            keys_dir=keys_dir,
            passphrase="test-key-passphrase",
        )
        inc_after = conn.execute("SELECT * FROM incidents WHERE run_id = ?", (s2["run_id"],)).fetchone()
        assert inc_after["risk"] == 98.0
        assert inc_after["evidence_state"] == "complete_with_warnings"

    # 3. Replay DB packet -> duplicate verdict, risk and version unchanged after duplicate
    s3 = _run_all_scenario(db_path, keys_dir, "replay_db_packet")
    verdicts3 = [p["verdict"] for p in s3["packets"]]
    assert verdicts3.count("duplicate") == 1
    assert s3["incidents"][0]["risk"] == 98.0
    # 3 stages opened/updated incident (v1 -> v2 -> v3); duplicate packet did NOT bump to v4
    assert s3["incidents"][0]["version"] == 3

    # 4. Split session S502 -> no 3-stage match in S501
    s4 = _run_all_scenario(db_path, keys_dir, "split_session_s502")
    assert len(s4["incidents"]) == 2
    by_key = {i["case_key"]: i for i in s4["incidents"]}
    assert by_key["case:U102:S501"]["risk"] < 98.0
    assert by_key["case:U102:S502"]["risk"] < 98.0

    # 5. Routine login [0, 13, 1] -> zero incidents
    s5 = _run_all_scenario(db_path, keys_dir, "routine_login_only")
    assert len(s5["packets"]) == 1
    assert s5["packets"][0]["verdict"] == "accepted"
    assert len(s5["incidents"]) == 0

    # 6. Expired window 02:38 -> bulk_read outside 15m window -> not 98
    s6 = _run_all_scenario(db_path, keys_dir, "expired_window_0238")
    assert len(s6["incidents"]) == 1
    assert s6["incidents"][0]["evidence_state"] == "partial_with_warning"
    assert s6["incidents"][0]["risk"] < 98.0

    # 7. Sequence gap & late arrival -> gap filled and chain completed
    s7 = _run_all_scenario(db_path, keys_dir, "sequence_gap_late")
    assert len(s7["gaps"]) == 1
    assert s7["gaps"][0]["status"] == "filled"
    assert s7["incidents"][0]["risk"] == 98.0

    # 8. Unknown source key -> unknown_key quarantined
    s8 = _run_all_scenario(db_path, keys_dir, "unknown_source_key")
    assert any(p["verdict"] == "unknown_key" for p in s8["packets"])
    assert s8["incidents"][0]["risk"] == 83.0

    # 9. Benign maintenance -> complete_verified case ready for analyst dismissal
    s9 = _run_all_scenario(db_path, keys_dir, "benign_maintenance")
    assert len(s9["incidents"]) == 1
    assert s9["incidents"][0]["evidence_state"] == "complete_verified"


def test_exact_15_minute_boundary_and_out_of_order(env_paths: tuple[Path, Path]) -> None:
    db_path, keys_dir = env_paths
    pw = "test-key-passphrase"

    def ingest_three(offset_ms: int) -> float:
        with write_tx(db_path) as conn:
            run = create_run(conn, scenario="routine_login_only", step_mode=True, keys_dir=keys_dir, passphrase=pw)
            rid = run["id"]
            t0 = utc_hm(2, 0)
            # Ingest bulk_read OUT OF ORDER first, then login, then role_change
            db_k = key_id_for_source("db-collector")
            edr_k = key_id_for_source("edr-collector")
            id_k = key_id_for_source("id-collector")

            r3 = _make_envelope(run_id=rid, source_id="db-collector", key_id=db_k, event_uid=f"{rid}-3", seq=1, event_ms=t0 + offset_ms, actor="U102", session_ref="S501", host="WS-07", asset="DB-02", action="bulk_read", details={"volume_mb": 1500})
            ingest_packet(conn, run_id=rid, channel="db-collector", key_hint=db_k, raw_bytes=r3, signature_bytes=sign_with_key(db_k, r3, keys_dir=keys_dir, passphrase=pw))

            r1 = _make_envelope(run_id=rid, source_id="id-collector", key_id=id_k, event_uid=f"{rid}-1", seq=1, event_ms=t0, actor="U102", session_ref="S501", host="WS-07", asset="identity", action="login", details={"recent_failures": 12, "hour_utc": 2, "device_count": 6})
            ingest_packet(conn, run_id=rid, channel="id-collector", key_hint=id_k, raw_bytes=r1, signature_bytes=sign_with_key(id_k, r1, keys_dir=keys_dir, passphrase=pw))

            r2 = _make_envelope(run_id=rid, source_id="edr-collector", key_id=edr_k, event_uid=f"{rid}-2", seq=1, event_ms=t0 + 180_000, actor="U102", session_ref="S501", host="WS-07", asset="WS-07", action="role_change", details={"granted_role": "admin"})
            ingest_packet(conn, run_id=rid, channel="edr-collector", key_hint=edr_k, raw_bytes=r2, signature_bytes=sign_with_key(edr_k, r2, keys_dir=keys_dir, passphrase=pw))

            inc = conn.execute("SELECT risk FROM incidents WHERE run_id = ?", (rid,)).fetchone()
            return float(inc["risk"])

    # Exactly 15 minutes (900,000 ms) inclusive -> full match = 98.0
    assert ingest_three(900_000) == 98.0
    # 15 minutes + 1 ms (900,001 ms) -> expired window -> NOT 98.0 (C=50 => 83.0)
    assert ingest_three(900_001) == 83.0


def test_continuous_background_stream_past_initial_seven(env_paths: tuple[Path, Path]) -> None:
    db_path, keys_dir = env_paths
    pw = "test-key-passphrase"
    analyst = {"id": "u-analyst", "username": "analyst", "role": "analyst"}
    with write_tx(db_path) as conn:
        run = create_run(conn, scenario="original_chain", step_mode=False, include_background=True, keys_dir=keys_dir, passphrase=pw)
        rid = run["id"]
        control_run(conn, run_id=rid, action="run_all", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)
        cnt_before = conn.execute("SELECT COUNT(*) AS c FROM events WHERE run_id = ?", (rid,)).fetchone()["c"]
        assert cnt_before == 7

        # Stepping or playing with include_background=True emits event #8, #9, ...
        control_run(conn, run_id=rid, action="step", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)
        control_run(conn, run_id=rid, action="step", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)
        cnt_after = conn.execute("SELECT COUNT(*) AS c FROM events WHERE run_id = ?", (rid,)).fetchone()["c"]
        assert cnt_after == 9


def test_clean_baseline_and_on_demand_threat_injection(env_paths: tuple[Path, Path]) -> None:
    db_path, keys_dir = env_paths
    pw = "test-key-passphrase"
    analyst = {"id": "u-analyst", "username": "analyst", "role": "analyst"}

    with write_tx(db_path) as conn:
        # 1. Clean baseline runs normally with ZERO threats
        run = create_run(conn, scenario="clean_baseline", step_mode=False, include_background=True, keys_dir=keys_dir, passphrase=pw)
        rid = run["id"]
        control_run(conn, run_id=rid, action="run_all", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)
        control_run(conn, run_id=rid, action="step", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)
        inc_cnt = conn.execute("SELECT COUNT(*) AS c FROM incidents WHERE run_id = ?", (rid,)).fetchone()["c"]
        q_cnt = conn.execute("SELECT COUNT(*) AS c FROM packets WHERE run_id = ? AND verdict != 'accepted'", (rid,)).fetchone()["c"]
        assert inc_cnt == 0
        assert q_cnt == 0

        # 2. Inject Full 3-Stage Exfiltration Chain on demand -> risk 98
        res_full = inject_threat_into_run(conn, run_id=rid, threat_id="full_attack_chain", actor_user=analyst, session_ref="S501", keys_dir=keys_dir, passphrase=pw)
        assert len(res_full["packets"]) == 3
        assert all(p["verdict"] == "accepted" for p in res_full["packets"])
        inc = conn.execute("SELECT risk, status FROM incidents WHERE run_id = ? AND case_key = 'case:U102:S501'", (rid,)).fetchone()
        assert float(inc["risk"]) == 98.0
        assert inc["status"] == "open"

        # 3. Inject Unknown Key Spoof into another clean baseline -> quarantined as unknown_key
        run2 = create_run(conn, scenario="clean_baseline", keys_dir=keys_dir, passphrase=pw)
        res_unk = inject_threat_into_run(conn, run_id=run2["id"], threat_id="unknown_key_spoof", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)
        assert res_unk["packets"][0]["verdict"] == "unknown_key"

        # 4. Inject Sequence Gap -> missing gap flagged -> retrieve_archive fills gap -> risk 98
        run3 = create_run(conn, scenario="clean_baseline", keys_dir=keys_dir, passphrase=pw)
        inject_threat_into_run(conn, run_id=run3["id"], threat_id="sequence_gap_attack", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)
        gap_before = conn.execute("SELECT status FROM source_gaps WHERE run_id = ?", (run3["id"],)).fetchone()
        assert gap_before["status"] == "missing"
        control_run(conn, run_id=run3["id"], action="retrieve_archive", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)
        gap_after = conn.execute("SELECT status FROM source_gaps WHERE run_id = ?", (run3["id"],)).fetchone()
        assert gap_after["status"] == "filled"
        inc3 = conn.execute("SELECT risk FROM incidents WHERE run_id = ?", (run3["id"],)).fetchone()
        assert float(inc3["risk"]) == 98.0


def test_ongoing_feed_at_1x_and_attacker_probes(env_paths: tuple[Path, Path]) -> None:
    db_path, keys_dir = env_paths
    pw = "test-key-passphrase"
    analyst = {"id": "u-analyst", "username": "analyst", "role": "analyst"}
    with write_tx(db_path) as conn:
        run = create_run(conn, scenario="clean_baseline", auto_pause_at_review=False, keys_dir=keys_dir, passphrase=pw)
        rid = run["id"]
        control_run(conn, run_id=rid, action="run_all", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)
        inject_threat_into_run(conn, run_id=rid, threat_id="full_attack_chain", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)
        control_run(conn, run_id=rid, action="play", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)

        inc_before = conn.execute("SELECT version FROM incidents WHERE run_id = ?", (rid,)).fetchone()["version"]
        # Simulate multiple 1x ticks totaling > 2.5 real seconds (75,000+ virtual ms -> > 1 simulated minute)
        for _ in range(4):
            conn.execute("UPDATE simulation_scheduler SET last_tick_real_ms = last_tick_real_ms - 800 WHERE run_id = ?", (rid,))
            tick_playing_runs(conn, keys_dir=keys_dir, passphrase=pw)

        # Feed kept running past injected events without pausing, and emitted ongoing probe(s)
        run_after = conn.execute("SELECT state FROM runs WHERE id = ?", (rid,)).fetchone()
        assert run_after["state"] == "playing"
        probes = conn.execute("SELECT details_json FROM events WHERE run_id = ? AND action = 'access_check'", (rid,)).fetchall()
        assert len(probes) >= 1
        assert '"outcome":"allowed"' in probes[0]["details_json"]
        # Incident version must NOT bump from probe traffic (so pending approvals stay valid)
        inc_after = conn.execute("SELECT version FROM incidents WHERE run_id = ?", (rid,)).fetchone()["version"]
        assert inc_after == inc_before



