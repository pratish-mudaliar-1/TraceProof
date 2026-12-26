"""Simulation engine, anchored virtual clock, run isolation, and control actions."""

from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from backend.audit import append_audit
from backend.config import ANCHOR_VIRTUAL_MS, COLLECTOR_IDS, DEFAULT_DETECTOR_SETTINGS, settings
from backend.crypto import canonical_json_bytes, key_id_for_source, sha3_256_hex, sign_with_key
from backend.db import now_ms
from backend.ingestion import ingest_packet
from backend.lifecycle import expire_pending_approvals, run_health_check
from backend.ml import get_baseline_model
from backend.scenarios import (
    SCENARIO_CATALOG,
    SCENARIO_IDS,
    THREAT_IDS,
    PlannedPacket,
    _make_envelope,
    build_background_tick_packet,
    build_followup_access_packet,
    build_renewed_alert_packet,
    build_scenario_packets,
    build_threat_injection_packets,
    utc_hm,
)

# 1x speed compresses 1 simulated minute (60,000 ms) into 2 wall seconds (2,000 ms) => 30x ratio
BASE_VIRTUAL_TO_WALL_RATIO = 30.0

# In-memory cache of prebuilt scenario packet schedules keyed by (run_id, scenario, include_background)
_PACKET_CACHE: dict[tuple[str, str, bool], list[PlannedPacket]] = {}


def ensure_seed_metadata(conn: sqlite3.Connection) -> None:
    """Seed detector_settings and IsolationForest model_metadata idempotently."""
    ts = now_ms()
    model_meta = get_baseline_model().metadata()
    conn.execute(
        """
        INSERT OR IGNORE INTO model_metadata(id, detector, version, seed, training_rows, contamination, feature_names_json, feature_ranges_json, params_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            model_meta["id"],
            model_meta["detector"],
            model_meta["version"],
            model_meta["seed"],
            model_meta["training_rows"],
            model_meta["contamination"],
            canonical_json_bytes(model_meta["feature_names"]).decode("utf-8"),
            canonical_json_bytes(model_meta["feature_ranges"]).decode("utf-8"),
            canonical_json_bytes(model_meta["params"]).decode("utf-8"),
            ts,
        ),
    )
    conn.execute(
        """
        INSERT OR IGNORE INTO detector_settings(id, version, bulk_read_mb_threshold, window_ms, approval_ttl_ms, monitoring_clean_ms, risk_weights_json, severity_thresholds_json, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            DEFAULT_DETECTOR_SETTINGS["id"],
            DEFAULT_DETECTOR_SETTINGS["version"],
            DEFAULT_DETECTOR_SETTINGS["bulk_read_mb_threshold"],
            DEFAULT_DETECTOR_SETTINGS["window_ms"],
            DEFAULT_DETECTOR_SETTINGS["approval_ttl_ms"],
            DEFAULT_DETECTOR_SETTINGS["monitoring_clean_ms"],
            canonical_json_bytes(DEFAULT_DETECTOR_SETTINGS["risk_weights"]).decode("utf-8"),
            canonical_json_bytes(DEFAULT_DETECTOR_SETTINGS["severity_thresholds"]).decode("utf-8"),
            ts,
        ),
    )


def _get_planned_packets(
    conn: sqlite3.Connection,
    run_id: str,
    scenario: str,
    include_background: bool,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> list[PlannedPacket]:
    cache_key = (run_id, scenario, include_background)
    if cache_key not in _PACKET_CACHE:
        pkts = build_scenario_packets(
            run_id,
            scenario,
            include_background=include_background,
            keys_dir=keys_dir,
            passphrase=passphrase,
        )
        _PACKET_CACHE[cache_key] = pkts
    return _PACKET_CACHE[cache_key]


def create_run(
    conn: sqlite3.Connection,
    *,
    scenario: str = "clean_baseline",
    seed: int = 42,
    include_background: bool | None = None,
    step_mode: bool | None = None,
    auto_pause_at_review: bool = False,
    actor_username: str = "system",
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> dict[str, Any]:
    """Create a new isolated simulation run starting paused at 01:50 UTC."""
    if scenario not in SCENARIO_IDS:
        raise ValueError(f"Unknown scenario: {scenario}")

    ensure_seed_metadata(conn)
    meta = next(s for s in SCENARIO_CATALOG if s["id"] == scenario)
    eff_step_mode = meta["default_step_mode"] if step_mode is None else bool(step_mode)
    eff_bg = (not eff_step_mode) if include_background is None else bool(include_background)

    ts = now_ms()
    run_id = f"run-{uuid.uuid4().hex[:10]}"
    virtual_ms = ANCHOR_VIRTUAL_MS

    conn.execute(
        """
        INSERT INTO runs(id, scenario, seed, state, cursor, virtual_ms, speed, created_at)
        VALUES (?, ?, ?, 'paused', 0, ?, 1.0, ?)
        """,
        (run_id, scenario, seed, virtual_ms, ts),
    )

    # Seed simulated resources for this isolated run
    seeded_resources = [
        ("S501", "active"),
        ("S401", "active"),
        ("WS-07", "active"),
        ("WS-12", "active"),
        ("DB-02", "active"),
        ("DB-01", "active"),
        ("identity", "active"),
    ]
    for target, r_state in seeded_resources:
        conn.execute(
            "INSERT INTO resources(run_id, target, state, version) VALUES (?, ?, ?, 1)",
            (run_id, target, r_state),
        )
        conn.execute(
            """
            INSERT INTO resource_history(run_id, target, resource_version, prev_state, new_state, changed_by, reason, approval_id, changed_at)
            VALUES (?, ?, 1, NULL, ?, 'seed', 'Initial simulated resource state', NULL, ?)
            """,
            (run_id, target, r_state, ts),
        )

    conn.execute(
        """
        INSERT INTO simulation_scheduler(run_id, auto_pause_at_review, include_background, step_mode, clean_interval_started_at, clean_interval_ms, last_tick_real_ms)
        VALUES (?, ?, ?, ?, NULL, ?, ?)
        """,
        (run_id, 1 if auto_pause_at_review else 0, 1 if eff_bg else 0, 1 if eff_step_mode else 0, settings.monitoring_clean_ms, ts),
    )

    # Build packets & populate archive_copies if any packet has an archive copy
    pkts = _get_planned_packets(conn, run_id, scenario, eff_bg, keys_dir=keys_dir, passphrase=passphrase)
    for p in pkts:
        if p.archive_raw_bytes and p.archive_signature and p.archive_source_id and p.archive_seq and p.archive_key_id:
            conn.execute(
                """
                INSERT OR IGNORE INTO archive_copies(id, run_id, source_id, seq, key_id, raw, signature, retrieved, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    f"arc-{uuid.uuid4().hex[:10]}",
                    run_id,
                    p.archive_source_id,
                    p.archive_seq,
                    p.archive_key_id,
                    p.archive_raw_bytes,
                    p.archive_signature,
                    ts,
                ),
            )

    append_audit(
        conn,
        run_id=run_id,
        actor=actor_username,
        verb="run.created",
        object_id=run_id,
        body={"scenario": scenario, "seed": seed, "include_background": eff_bg, "step_mode": eff_step_mode},
        at_ms=ts,
    )
    conn.execute(
        "INSERT INTO outbox(run_id, topic, payload_json, at_ms) VALUES (?, 'run', ?, ?)",
        (run_id, canonical_json_bytes({"run_id": run_id, "state": "paused", "cursor": 0}).decode("utf-8"), ts),
    )

    return {
        "id": run_id,
        "scenario": scenario,
        "seed": seed,
        "state": "paused",
        "cursor": 0,
        "total_planned": len(pkts),
        "virtual_ms": virtual_ms,
        "speed": 1.0,
        "created_at": ts,
    }


def pause_playing_runs_on_startup(conn: sqlite3.Connection) -> int:
    """Restart paused after server restart while keeping cursor and sequences intact."""
    cur = conn.execute("UPDATE runs SET state = 'paused' WHERE state = 'playing'")
    return cur.rowcount


def _ingest_planned_packet(
    conn: sqlite3.Connection,
    run_id: str,
    pkt: PlannedPacket,
    real_ts: int,
) -> dict[str, Any]:
    res = ingest_packet(
        conn,
        run_id=run_id,
        channel=pkt.channel,
        key_hint=pkt.key_hint,
        raw_bytes=pkt.raw_bytes,
        signature_bytes=pkt.signature,
        received_at=real_ts,
    )
    return res


def _emit_next_background_packet(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    bg_index: int,
    event_ms: int,
    real_ts: int,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> dict[str, Any]:
    stream_rows = conn.execute(
        "SELECT source_id, next_expected_seq FROM streams WHERE run_id = ?",
        (run_id,),
    ).fetchall()
    seq_map = {r["source_id"]: int(r["next_expected_seq"]) for r in stream_rows}
    for sid in COLLECTOR_IDS:
        seq_map.setdefault(sid, 1)

    # If an uncontained or recently contained incident exists, alternate live attacker probes with background traffic
    active_inc = conn.execute(
        "SELECT id, case_key, status FROM incidents WHERE run_id = ? AND status IN ('open', 'review', 'contained') ORDER BY updated_at DESC LIMIT 1",
        (run_id,),
    ).fetchone()
    if active_inc and (bg_index % 2 == 0):
        parts = active_inc["case_key"].split(":", 2)
        att_actor = parts[1] if len(parts) > 1 else "U102"
        att_sess = parts[2] if len(parts) > 2 else "S501"
        res_rows = conn.execute("SELECT target, state FROM resources WHERE run_id = ?", (run_id,)).fetchall()
        res_map = {r["target"]: r["state"] for r in res_rows}
        sess_st = res_map.get(att_sess, "active")
        host_st = res_map.get("WS-07", "active")
        blocked = sess_st != "active" or host_st != "active"
        outcome = "denied" if blocked else "allowed"
        reason = (
            f"Blocked by containment ({att_sess}={sess_st}, WS-07={host_st})"
            if blocked
            else f"Ongoing attacker probe succeeded ({att_sess}={sess_st}, WS-07={host_st} still uncontained)"
        )
        source_id = "db-collector"
        key_id = key_id_for_source(source_id)
        seq = seq_map[source_id]
        raw = _make_envelope(
            run_id=run_id,
            source_id=source_id,
            key_id=key_id,
            event_uid=f"{run_id}-probe-{seq}-{bg_index}",
            seq=seq,
            event_ms=event_ms,
            actor=att_actor,
            session_ref=att_sess,
            host="WS-07",
            asset="DB-02",
            action="access_check",
            details={
                "probe": "ongoing_exfiltration_attempt",
                "outcome": outcome,
                "policy_reason": reason,
                "session_state_observed": sess_st,
                "host_state_observed": host_st,
            },
        )
        sig = sign_with_key(key_id, raw, keys_dir=keys_dir, passphrase=passphrase)
        res = ingest_packet(
            conn,
            run_id=run_id,
            channel=source_id,
            key_hint=key_id,
            raw_bytes=raw,
            signature_bytes=sig,
            received_at=real_ts,
        )
        return {"label": f"Ongoing attacker probe ({outcome.upper()})", "ingest_result": res}

    source_id, key_id, _seq, raw, sig, label = build_background_tick_packet(
        run_id=run_id,
        bg_index=bg_index,
        seq_by_source=seq_map,
        event_ms=event_ms,
        keys_dir=keys_dir,
        passphrase=passphrase,
    )
    res = ingest_packet(
        conn,
        run_id=run_id,
        channel=source_id,
        key_hint=key_id,
        raw_bytes=raw,
        signature_bytes=sig,
        received_at=real_ts,
    )
    return {"label": label, "ingest_result": res}


def step_run_once(
    conn: sqlite3.Connection,
    run_id: str,
    *,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
    allow_background_step: bool = False,
) -> dict[str, Any]:
    """Deliver the next single planned packet and advance virtual_ms to it."""
    ts = now_ms()
    expire_pending_approvals(conn, ts)

    run = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if not run:
        raise ValueError("Run not found")
    if run["state"] == "archived":
        raise ValueError("Run is archived")

    sched = conn.execute("SELECT * FROM simulation_scheduler WHERE run_id = ?", (run_id,)).fetchone()
    include_bg = bool(sched["include_background"]) if sched else True
    auto_pause = bool(sched["auto_pause_at_review"]) if sched else True

    pkts = _get_planned_packets(conn, run_id, run["scenario"], include_bg, keys_dir=keys_dir, passphrase=passphrase)
    cursor = int(run["cursor"])

    if cursor >= len(pkts):
        if allow_background_step and include_bg:
            new_virtual_ms = int(run["virtual_ms"]) + 60_000
            bg_index = cursor - len(pkts)
            bg_res = _emit_next_background_packet(
                conn,
                run_id=run_id,
                bg_index=bg_index,
                event_ms=new_virtual_ms,
                real_ts=ts,
                keys_dir=keys_dir,
                passphrase=passphrase,
            )
            new_cursor = cursor + 1
            conn.execute(
                "UPDATE runs SET cursor = ?, virtual_ms = ?, state = 'paused' WHERE id = ?",
                (new_cursor, new_virtual_ms, run_id),
            )
            conn.execute("UPDATE simulation_scheduler SET last_tick_real_ms = ? WHERE run_id = ?", (ts, run_id))
            conn.execute(
                "INSERT INTO outbox(run_id, topic, payload_json, at_ms) VALUES (?, 'clock', ?, ?)",
                (run_id, canonical_json_bytes({"cursor": new_cursor, "virtual_ms": new_virtual_ms, "state": "paused"}).decode("utf-8"), ts),
            )
            return {
                "delivered": True,
                "label": bg_res["label"],
                "cursor": new_cursor,
                "total_planned": len(pkts),
                "virtual_ms": new_virtual_ms,
                "state": "paused",
                "ingest_result": bg_res["ingest_result"],
            }
        if run["state"] != "finished":
            conn.execute("UPDATE runs SET state = 'finished' WHERE id = ?", (run_id,))
        return {"delivered": False, "cursor": cursor, "total_planned": len(pkts), "state": "finished"}

    had_critical_before = bool(
        conn.execute(
            "SELECT 1 FROM incidents WHERE run_id = ? AND status = 'open' AND risk >= 75",
            (run_id,),
        ).fetchone()
    )
    pkt = pkts[cursor]
    new_virtual_ms = max(int(run["virtual_ms"]), pkt.deliver_at_ms)
    res = _ingest_planned_packet(conn, run_id, pkt, ts)
    new_cursor = cursor + 1

    # Auto-pause once when a critical case opens and auto_pause is enabled
    new_state = run["state"]
    if new_cursor >= len(pkts) and not include_bg:
        new_state = "finished"
    elif auto_pause and not had_critical_before:
        crit = conn.execute(
            "SELECT 1 FROM incidents WHERE run_id = ? AND status = 'open' AND risk >= 75",
            (run_id,),
        ).fetchone()
        if crit:
            new_state = "paused"

    conn.execute(
        "UPDATE runs SET cursor = ?, virtual_ms = ?, state = ? WHERE id = ?",
        (new_cursor, new_virtual_ms, new_state, run_id),
    )
    conn.execute(
        "UPDATE simulation_scheduler SET last_tick_real_ms = ? WHERE run_id = ?",
        (ts, run_id),
    )
    conn.execute(
        "INSERT INTO outbox(run_id, topic, payload_json, at_ms) VALUES (?, 'clock', ?, ?)",
        (run_id, canonical_json_bytes({"cursor": new_cursor, "virtual_ms": new_virtual_ms, "state": new_state}).decode("utf-8"), ts),
    )
    return {
        "delivered": True,
        "label": pkt.label,
        "cursor": new_cursor,
        "total_planned": len(pkts),
        "virtual_ms": new_virtual_ms,
        "state": new_state,
        "ingest_result": res,
    }


def tick_playing_runs(
    conn: sqlite3.Connection,
    *,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> list[str]:
    """Advance all currently playing runs based on elapsed wall clock time."""
    ts = now_ms()
    expire_pending_approvals(conn, ts)

    playing = conn.execute("SELECT * FROM runs WHERE state = 'playing'").fetchall()
    touched: list[str] = []

    for run in playing:
        run_id = run["id"]
        sched = conn.execute("SELECT * FROM simulation_scheduler WHERE run_id = ?", (run_id,)).fetchone()
        if not sched:
            continue
        last_real = int(sched["last_tick_real_ms"])
        elapsed_real = max(0, ts - last_real)
        if elapsed_real < 100:
            continue

        speed = float(run["speed"])
        delta_virtual = int(elapsed_real * BASE_VIRTUAL_TO_WALL_RATIO * speed)
        new_virtual = int(run["virtual_ms"]) + delta_virtual

        include_bg = bool(sched["include_background"])
        auto_pause = bool(sched["auto_pause_at_review"])
        pkts = _get_planned_packets(conn, run_id, run["scenario"], include_bg, keys_dir=keys_dir, passphrase=passphrase)
        cursor = int(run["cursor"])
        new_state = "playing"

        while cursor < len(pkts) and pkts[cursor].deliver_at_ms <= new_virtual:
            had_crit = bool(
                conn.execute(
                    "SELECT 1 FROM incidents WHERE run_id = ? AND status = 'open' AND risk >= 75",
                    (run_id,),
                ).fetchone()
            )
            pkt = pkts[cursor]
            _ingest_planned_packet(conn, run_id, pkt, ts)
            cursor += 1
            if auto_pause and not had_crit:
                crit = conn.execute(
                    "SELECT 1 FROM incidents WHERE run_id = ? AND status = 'open' AND risk >= 75",
                    (run_id,),
                ).fetchone()
                if crit:
                    new_state = "paused"
                    new_virtual = pkt.deliver_at_ms
                    break

        if cursor >= len(pkts) and new_state == "playing":
            if not include_bg:
                new_state = "finished"
            else:
                # Continuous live telemetry stream (1 event per 60,000 virtual ms across ALL speeds 1x/5x/20x)
                last_ev = conn.execute(
                    "SELECT COALESCE(MAX(event_ms), 0) AS m FROM events WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                last_actual_ev_ms = int(last_ev["m"] or 0)
                if new_virtual - last_actual_ev_ms >= 60_000:
                    bg_ms = max(last_actual_ev_ms + 60_000, new_virtual)
                    _emit_next_background_packet(
                        conn,
                        run_id=run_id,
                        bg_index=cursor - len(pkts),
                        event_ms=bg_ms,
                        real_ts=ts,
                        keys_dir=keys_dir,
                        passphrase=passphrase,
                    )
                    cursor += 1
                    new_virtual = max(new_virtual, bg_ms)

        conn.execute(
            "UPDATE runs SET cursor = ?, virtual_ms = ?, state = ? WHERE id = ?",
            (cursor, new_virtual, new_state, run_id),
        )
        conn.execute(
            "UPDATE simulation_scheduler SET last_tick_real_ms = ? WHERE run_id = ?",
            (ts, run_id),
        )
        conn.execute(
            "INSERT INTO outbox(run_id, topic, payload_json, at_ms) VALUES (?, 'clock', ?, ?)",
            (run_id, canonical_json_bytes({"cursor": cursor, "virtual_ms": new_virtual, "state": new_state}).decode("utf-8"), ts),
        )
        touched.append(run_id)

    return touched


def control_run(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    action: str,
    actor_user: dict[str, Any],
    speed: float | None = None,
    session_ref: str | None = None,
    incident_id: str | None = None,
    enabled: bool | None = None,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> dict[str, Any]:
    """Execute a simulation control command inside a write transaction."""
    if actor_user["role"] == "auditor":
        raise PermissionError("Read-only auditor cannot modify simulation state")

    ts = now_ms()
    expire_pending_approvals(conn, ts)

    run = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if not run:
        raise KeyError("Run not found")
    if run["state"] == "archived" and action != "snapshot":
        raise ValueError("Run is archived and cannot be mutated")

    sched = conn.execute("SELECT * FROM simulation_scheduler WHERE run_id = ?", (run_id,)).fetchone()

    if action == "play":
        include_bg = bool(sched["include_background"]) if sched else True
        if run["state"] == "finished" and not include_bg:
            return {"status": "finished", "cursor": int(run["cursor"])}
        conn.execute("UPDATE runs SET state = 'playing' WHERE id = ?", (run_id,))
        conn.execute("UPDATE simulation_scheduler SET last_tick_real_ms = ? WHERE run_id = ?", (ts, run_id))
        conn.execute(
            "INSERT INTO outbox(run_id, topic, payload_json, at_ms) VALUES (?, 'clock', ?, ?)",
            (run_id, canonical_json_bytes({"state": "playing"}).decode("utf-8"), ts),
        )
        return {"state": "playing"}

    if action == "pause":
        new_st = "paused" if run["state"] == "playing" else run["state"]
        conn.execute("UPDATE runs SET state = ? WHERE id = ?", (new_st, run_id))
        conn.execute("UPDATE simulation_scheduler SET last_tick_real_ms = ? WHERE run_id = ?", (ts, run_id))
        conn.execute(
            "INSERT INTO outbox(run_id, topic, payload_json, at_ms) VALUES (?, 'clock', ?, ?)",
            (run_id, canonical_json_bytes({"state": new_st}).decode("utf-8"), ts),
        )
        return {"state": new_st}

    if action == "step":
        return step_run_once(
            conn,
            run_id,
            keys_dir=keys_dir,
            passphrase=passphrase,
            allow_background_step=True,
        )

    if action == "run_all":
        delivered = 0
        while True:
            res = step_run_once(conn, run_id, keys_dir=keys_dir, passphrase=passphrase)
            if not res["delivered"]:
                break
            delivered += 1
        return {"delivered": delivered, "state": "finished"}

    if action == "speed":
        val = float(speed or 1.0)
        if val not in {1.0, 5.0, 20.0}:
            raise ValueError("Speed must be 1, 5, or 20")
        conn.execute("UPDATE runs SET speed = ? WHERE id = ?", (val, run_id))
        return {"speed": val}

    if action == "auto_pause":
        flag = 1 if enabled else 0
        conn.execute("UPDATE simulation_scheduler SET auto_pause_at_review = ? WHERE run_id = ?", (flag, run_id))
        return {"auto_pause_at_review": bool(flag)}

    if action == "step_mode":
        flag = 1 if enabled else 0
        if int(run["cursor"]) > 0:
            raise ValueError("Step mode can only be toggled before packets are ingested; restart as new run")
        conn.execute(
            "UPDATE simulation_scheduler SET step_mode = ?, include_background = ? WHERE run_id = ?",
            (flag, 0 if flag else 1, run_id),
        )
        _PACKET_CACHE.pop((run_id, run["scenario"], True), None)
        _PACKET_CACHE.pop((run_id, run["scenario"], False), None)
        return {"step_mode": bool(flag), "include_background": not bool(flag)}

    if action == "followup":
        # Trigger synthetic follow-up access check at 02:13 reading current resource states
        target_session = session_ref or "S501"
        res_rows = conn.execute("SELECT target, state FROM resources WHERE run_id = ?", (run_id,)).fetchall()
        res_map = {r["target"]: r["state"] for r in res_rows}
        stream = conn.execute(
            "SELECT next_expected_seq FROM streams WHERE run_id = ? AND source_id = 'db-collector'",
            (run_id,),
        ).fetchone()
        next_seq = int(stream["next_expected_seq"]) if stream else 1
        followup_count = (int(sched["pending_followup_count"]) + 1) if sched else 1
        ev_ms = max(utc_hm(2, 13), int(run["virtual_ms"]) + 1000)

        raw, sig, kid, uid, details = build_followup_access_packet(
            run_id=run_id,
            seq=next_seq,
            session_ref=target_session,
            host="WS-07",
            resource_states=res_map,
            event_ms=ev_ms,
            keys_dir=keys_dir,
            passphrase=passphrase,
        )
        ingest_res = ingest_packet(
            conn,
            run_id=run_id,
            channel="db-collector",
            key_hint=kid,
            raw_bytes=raw,
            signature_bytes=sig,
            received_at=ts,
        )
        conn.execute(
            "UPDATE runs SET virtual_ms = ? WHERE id = ?",
            (max(int(run["virtual_ms"]), ev_ms), run_id),
        )
        conn.execute(
            "UPDATE simulation_scheduler SET pending_followup_count = ? WHERE run_id = ?",
            (followup_count, run_id),
        )
        return {
            "followup": details,
            "session_ref": target_session,
            "ingest_result": ingest_res,
        }

    if action == "health_check":
        inc_id = incident_id
        if not inc_id:
            inc_row = conn.execute("SELECT id FROM incidents WHERE run_id = ? ORDER BY created_at ASC LIMIT 1", (run_id,)).fetchone()
            if not inc_row:
                raise ValueError("No incident found in this run")
            inc_id = inc_row["id"]
        return run_health_check(conn, actor_user=actor_user, run_id=run_id, incident_id=inc_id)

    if action == "advance_clean_interval":
        if not sched or int(sched["health_check_passed"]) != 1:
            raise ValueError("Run health check before advancing clean monitoring interval")
        clean_ms = int(sched["clean_interval_ms"])
        start_ms = int(sched["clean_interval_started_at"] or run["virtual_ms"])
        new_virtual = max(int(run["virtual_ms"]), start_ms + clean_ms + 1000)
        conn.execute("UPDATE runs SET virtual_ms = ? WHERE id = ?", (new_virtual, run_id))
        append_audit(
            conn,
            run_id=run_id,
            actor=actor_user["username"],
            verb="simulation.clean_interval_advanced",
            object_id=run_id,
            body={"virtual_ms": new_virtual, "clean_interval_ms": clean_ms},
            at_ms=ts,
        )
        conn.execute(
            "INSERT INTO outbox(run_id, topic, payload_json, at_ms) VALUES (?, 'clock', ?, ?)",
            (run_id, canonical_json_bytes({"virtual_ms": new_virtual}).decode("utf-8"), ts),
        )
        return {"virtual_ms": new_virtual, "clean_interval_complete": True}

    if action == "renewed_alert":
        stream = conn.execute(
            "SELECT next_expected_seq FROM streams WHERE run_id = ? AND source_id = 'db-collector'",
            (run_id,),
        ).fetchone()
        next_seq = int(stream["next_expected_seq"]) if stream else 1
        ev_ms = int(run["virtual_ms"]) + 60_000
        raw, sig, kid = build_renewed_alert_packet(
            run_id=run_id,
            seq=next_seq,
            session_ref=session_ref or "S502",
            host="WS-07",
            event_ms=ev_ms,
            keys_dir=keys_dir,
            passphrase=passphrase,
        )
        conn.execute(
            "UPDATE simulation_scheduler SET renewed_alert_triggered = 1, health_check_passed = 0 WHERE run_id = ?",
            (run_id,),
        )
        # Reopen monitoring incidents
        conn.execute(
            "UPDATE incidents SET status = 'open', updated_at = ? WHERE run_id = ? AND status = 'monitoring'",
            (ts, run_id),
        )
        ingest_res = ingest_packet(
            conn,
            run_id=run_id,
            channel="db-collector",
            key_hint=kid,
            raw_bytes=raw,
            signature_bytes=sig,
            received_at=ts,
        )
        return {"renewed_alert": True, "ingest_result": ingest_res}

    if action == "retrieve_archive":
        arc = conn.execute(
            "SELECT * FROM archive_copies WHERE run_id = ? AND retrieved = 0 ORDER BY seq ASC LIMIT 1",
            (run_id,),
        ).fetchone()
        if not arc:
            raise ValueError("No unretrieved archive copies available for this run")
        res = ingest_packet(
            conn,
            run_id=run_id,
            channel=arc["source_id"],
            key_hint=arc["key_id"],
            raw_bytes=bytes(arc["raw"]),
            signature_bytes=bytes(arc["signature"]),
            received_at=ts,
        )
        conn.execute("UPDATE archive_copies SET retrieved = 1 WHERE id = ?", (arc["id"],))
        append_audit(
            conn,
            run_id=run_id,
            actor=actor_user["username"],
            verb="archive.retrieved",
            object_id=arc["id"],
            body={"source_id": arc["source_id"], "seq": arc["seq"], "verdict": res["verdict"]},
            at_ms=ts,
        )
        return {"archive_id": arc["id"], "ingest_result": res}

    if action == "archive":
        # Cancel pending approvals transactionally when archiving run
        pending = conn.execute(
            "SELECT id, incident_id, plan_json FROM approvals WHERE run_id = ? AND state = 'pending'",
            (run_id,),
        ).fetchall()
        for ap in pending:
            plan = json.loads(ap["plan_json"])
            prev_st = plan.get("previous_incident_status", "open")
            conn.execute(
                "UPDATE approvals SET state = 'cancelled', decided_at = ?, reason = 'Run archived' WHERE id = ?",
                (ts, ap["id"]),
            )
            conn.execute(
                "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
                (prev_st, ts, ap["incident_id"]),
            )
        conn.execute("UPDATE runs SET state = 'archived' WHERE id = ?", (run_id,))
        append_audit(
            conn,
            run_id=run_id,
            actor=actor_user["username"],
            verb="run.archived",
            object_id=run_id,
            body={"cancelled_approvals": len(pending)},
            at_ms=ts,
        )
        return {"state": "archived", "cancelled_approvals": len(pending)}

    raise ValueError(f"Unsupported control action: {action}")


def inject_threat_into_run(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    threat_id: str,
    actor_user: dict[str, Any],
    session_ref: str = "S501",
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> dict[str, Any]:
    """Inject an on-demand signed (or tampered/spoofed) threat sequence into a running baseline."""
    if actor_user["role"] == "auditor":
        raise PermissionError("Read-only auditor cannot inject simulated threats")
    if threat_id not in THREAT_IDS:
        raise ValueError(f"Unknown threat_id: {threat_id}")

    ts = now_ms()
    expire_pending_approvals(conn, ts)

    run = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if not run:
        raise KeyError("Run not found")
    if run["state"] == "archived":
        raise ValueError("Cannot inject threats into an archived run")

    # Deliver any not-yet-sent planned packets first so injected packets continue
    # the per-source sequence after the run's own telemetry and never collide with it.
    sched = conn.execute("SELECT include_background FROM simulation_scheduler WHERE run_id = ?", (run_id,)).fetchone()
    include_bg = bool(sched["include_background"]) if sched else True
    planned = _get_planned_packets(conn, run_id, run["scenario"], include_bg, keys_dir=keys_dir, passphrase=passphrase)
    while int(run["cursor"]) < len(planned):
        step = step_run_once(conn, run_id, keys_dir=keys_dir, passphrase=passphrase)
        if not step.get("delivered"):
            break
        run = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()

    stream_rows = conn.execute(
        "SELECT source_id, next_expected_seq FROM streams WHERE run_id = ?",
        (run_id,),
    ).fetchall()
    seq_map = {r["source_id"]: int(r["next_expected_seq"]) for r in stream_rows}
    for sid in COLLECTOR_IDS:
        seq_map.setdefault(sid, 1)

    # Ensure target session resource exists (default S501 is seeded; if custom session like S503, seed it)
    existing_sess = conn.execute(
        "SELECT target FROM resources WHERE run_id = ? AND target = ?",
        (run_id, session_ref),
    ).fetchone()
    if not existing_sess:
        conn.execute(
            "INSERT INTO resources(run_id, target, state, version) VALUES (?, ?, 'active', 1)",
            (run_id, session_ref),
        )
        conn.execute(
            """
            INSERT INTO resource_history(run_id, target, resource_version, prev_state, new_state, changed_by, reason, approval_id, changed_at)
            VALUES (?, ?, 1, NULL, 'active', 'seed', 'Session initialized for simulated threat', NULL, ?)
            """,
            (run_id, session_ref, ts),
        )

    last_ev = conn.execute(
        "SELECT COALESCE(MAX(event_ms), 0) AS m FROM events WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    base_event_ms = max(int(run["virtual_ms"]) + 60_000, int(last_ev["m"] or 0) + 60_000, utc_hm(2, 3))

    pkts, late_archive_pkt = build_threat_injection_packets(
        run_id=run_id,
        threat_id=threat_id,
        base_event_ms=base_event_ms,
        seq_by_source=seq_map,
        session_ref=session_ref,
        keys_dir=keys_dir,
        passphrase=passphrase,
    )

    results: list[dict[str, Any]] = []
    max_event_ms = int(run["virtual_ms"])
    for p in pkts:
        max_event_ms = max(max_event_ms, p.deliver_at_ms)
        if p.archive_raw_bytes and p.archive_signature and p.archive_source_id and p.archive_seq and p.archive_key_id:
            conn.execute(
                """
                INSERT OR IGNORE INTO archive_copies(id, run_id, source_id, seq, key_id, raw, signature, retrieved, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    f"arc-{uuid.uuid4().hex[:10]}",
                    run_id,
                    p.archive_source_id,
                    p.archive_seq,
                    p.archive_key_id,
                    p.archive_raw_bytes,
                    p.archive_signature,
                    ts,
                ),
            )
        res = ingest_packet(
            conn,
            run_id=run_id,
            channel=p.channel,
            key_hint=p.key_hint,
            raw_bytes=p.raw_bytes,
            signature_bytes=p.signature,
            received_at=ts,
        )
        results.append({"label": p.label, **res})

    if late_archive_pkt is not None:
        conn.execute(
            """
            INSERT OR IGNORE INTO archive_copies(id, run_id, source_id, seq, key_id, raw, signature, retrieved, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                f"arc-{uuid.uuid4().hex[:10]}",
                run_id,
                late_archive_pkt.channel,
                seq_map["edr-collector"],
                late_archive_pkt.key_hint,
                late_archive_pkt.raw_bytes,
                late_archive_pkt.signature,
                ts,
            ),
        )

    conn.execute("UPDATE runs SET virtual_ms = ? WHERE id = ?", (max_event_ms, run_id))
    append_audit(
        conn,
        run_id=run_id,
        actor=actor_user["username"],
        verb="simulation.threat_injected",
        object_id=threat_id,
        body={"threat_id": threat_id, "session_ref": session_ref, "packets": len(results)},
        at_ms=ts,
    )
    conn.execute(
        "INSERT INTO outbox(run_id, topic, payload_json, at_ms) VALUES (?, 'threat', ?, ?)",
        (run_id, canonical_json_bytes({"threat_id": threat_id, "packets": len(results)}).decode("utf-8"), ts),
    )

    return {
        "threat_id": threat_id,
        "run_id": run_id,
        "session_ref": session_ref,
        "packets": results,
    }
