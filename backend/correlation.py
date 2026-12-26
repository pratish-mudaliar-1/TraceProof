"""NetworkX episode correlation, transparent risk scoring, and incident materialization."""

from __future__ import annotations

import itertools
import json
import sqlite3
import uuid
from typing import Any

import networkx as nx

from backend.audit import append_audit
from backend.config import ASSET_SENSITIVITY, RISK_WEIGHTS, SEVERITY_THRESHOLDS
from backend.crypto import canonical_json_bytes
from backend.db import now_ms


def severity_label(risk: float) -> str:
    if risk < SEVERITY_THRESHOLDS["low_max"]:
        return "low"
    if risk < SEVERITY_THRESHOLDS["medium_max"]:
        return "medium"
    if risk < SEVERITY_THRESHOLDS["high_max"]:
        return "high"
    return "critical"


def _event_stage(findings: list[dict[str, Any]]) -> str | None:
    for f in findings:
        det = f["detector"]
        reason = f["reason"]
        if det == "ml_isolation_forest" and reason.get("is_outlier"):
            return "anomalous_login"
        if det == "rule_web_bruteforce" and reason.get("matched"):
            return "anomalous_login"
        if det in {"rule_admin_grant", "rule_cloud_admin_grant"} and reason.get("matched"):
            return "admin_grant"
        if det == "rule_lateral_movement" and reason.get("matched"):
            return "lateral_move"
        if det in {"rule_bulk_read", "rule_cloud_bulk_read"} and reason.get("matched"):
            return "bulk_read"
    return None


def _match_ordered_stages(
    stage_names: tuple[str, ...],
    stage_lists: dict[str, list[dict[str, Any]]],
    window_ms: int,
) -> list[tuple[str, dict[str, Any]]]:
    """Find the first ordered chain of stage events that fits inside window_ms."""
    if not stage_names or any(not stage_lists[name] for name in stage_names):
        return []
    chosen: list[dict[str, Any]] = []

    def _search(level: int, prev_ev: dict[str, Any] | None) -> bool:
        if level == len(stage_names):
            return int(chosen[-1]["event_ms"]) - int(chosen[0]["event_ms"]) <= window_ms
        for ev in stage_lists[stage_names[level]]:
            if prev_ev is not None:
                if (int(ev["event_ms"]), int(ev["id"])) <= (int(prev_ev["event_ms"]), int(prev_ev["id"])):
                    continue
                if int(ev["event_ms"]) - int(chosen[0]["event_ms"]) > window_ms:
                    continue
            chosen.append(ev)
            if _search(level + 1, ev):
                return True
            chosen.pop()
        return False

    if _search(0, None):
        return [(stage_names[i], chosen[i]) for i in range(len(stage_names))]
    return []


def _max_asset_sensitivity(events: list[dict[str, Any]]) -> int:
    max_s = 0
    for ev in events:
        max_s = max(max_s, ASSET_SENSITIVITY.get(ev["asset"], 0), ASSET_SENSITIVITY.get(ev["host"], 0))
    return max_s


def build_episode_graph_and_score(
    events: list[dict[str, Any]],
    findings_by_event: dict[int, list[dict[str, Any]]],
    *,
    window_ms: int = 900_000,
    open_gaps: list[dict[str, Any]] | None = None,
    quarantined_packets: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Correlate accepted events for one (actor, session_ref) episode using NetworkX."""
    ordered = sorted(events, key=lambda e: (int(e["event_ms"]), int(e["seq"]), int(e["id"])))

    stage1_events: list[dict[str, Any]] = []
    stage2_events: list[dict[str, Any]] = []
    stage3_events: list[dict[str, Any]] = []
    lateral_events: list[dict[str, Any]] = []

    for ev in ordered:
        st = _event_stage(findings_by_event.get(int(ev["id"]), []))
        if st == "anomalous_login":
            stage1_events.append(ev)
        elif st == "admin_grant":
            stage2_events.append(ev)
        elif st == "bulk_read":
            stage3_events.append(ev)
        elif st == "lateral_move":
            lateral_events.append(ev)

    # Find best ordered subsequence within window_ms (inclusive)
    best_chain: list[tuple[str, dict[str, Any]]] = []
    # Check 3-stage match first: stage1 -> stage2 -> stage3
    for e1 in stage1_events:
        for e2 in stage2_events:
            if (int(e2["event_ms"]), int(e2["id"])) <= (int(e1["event_ms"]), int(e1["id"])):
                if int(e2["event_ms"]) < int(e1["event_ms"]):
                    continue
                if int(e2["event_ms"]) == int(e1["event_ms"]) and int(e2["id"]) <= int(e1["id"]):
                    continue
            for e3 in stage3_events:
                if int(e3["event_ms"]) < int(e2["event_ms"]):
                    continue
                if int(e3["event_ms"]) == int(e2["event_ms"]) and int(e3["id"]) <= int(e2["id"]):
                    continue
                if int(e3["event_ms"]) - int(e1["event_ms"]) <= window_ms:
                    best_chain = [
                        ("anomalous_login", e1),
                        ("admin_grant", e2),
                        ("bulk_read", e3),
                    ]
                    break
            if best_chain:
                break
        if best_chain:
            break

    # Check 2-stage ordered match in window if no 3-stage match
    expired_window_detected = False
    if not best_chain:
        two_candidates: list[list[tuple[str, dict[str, Any]]]] = []
        for s_a_name, list_a, s_b_name, list_b in [
            ("anomalous_login", stage1_events, "admin_grant", stage2_events),
            ("anomalous_login", stage1_events, "bulk_read", stage3_events),
            ("admin_grant", stage2_events, "bulk_read", stage3_events),
        ]:
            for ea in list_a:
                for eb in list_b:
                    if int(eb["event_ms"]) < int(ea["event_ms"]):
                        continue
                    if int(eb["event_ms"]) == int(ea["event_ms"]) and int(eb["id"]) <= int(ea["id"]):
                        continue
                    if int(eb["event_ms"]) - int(ea["event_ms"]) <= window_ms:
                        two_candidates.append([(s_a_name, ea), (s_b_name, eb)])
                    else:
                        expired_window_detected = True
        if two_candidates:
            best_chain = two_candidates[0]
        elif stage1_events:
            best_chain = [("anomalous_login", stage1_events[0])]
        elif stage2_events:
            best_chain = [("admin_grant", stage2_events[0])]
        elif stage3_events:
            best_chain = [("bulk_read", stage3_events[0])]

    # Expected stages: lateral_move is a chain stage only when a lateral event is present
    expected_stages: list[str] = ["anomalous_login", "admin_grant"]
    if lateral_events:
        expected_stages.append("lateral_move")
    expected_stages.append("bulk_read")

    if lateral_events:
        # Recompute the chain with lateral_move inserted between admin_grant and bulk_read
        stage_lists = {
            "anomalous_login": stage1_events,
            "admin_grant": stage2_events,
            "lateral_move": lateral_events,
            "bulk_read": stage3_events,
        }
        best_chain = []
        expired_window_detected = False
        for size in range(len(expected_stages), 0, -1):
            for combo in itertools.combinations(expected_stages, size):
                matched_chain = _match_ordered_stages(combo, stage_lists, window_ms)
                if matched_chain:
                    best_chain = matched_chain
                    break
            if best_chain:
                break
        for i, name_a in enumerate(expected_stages):
            for name_b in expected_stages[i + 1 :]:
                for ea in stage_lists[name_a]:
                    for eb in stage_lists[name_b]:
                        if (int(eb["event_ms"]), int(eb["id"])) <= (int(ea["event_ms"]), int(ea["id"])):
                            continue
                        if int(eb["event_ms"]) - int(ea["event_ms"]) > window_ms:
                            expired_window_detected = True

    matched_stages = {name for name, _ in best_chain}
    missing_stages = [st for st in expected_stages if st not in matched_stages]

    # Transparent policy scoring: R = 0.30*A + 0.30*C + 0.20*I + 0.20*S
    has_anomalous_login = bool(stage1_events)
    has_admin_grant = bool(stage2_events)
    has_bulk_read = bool(stage3_events)
    has_lateral_move = bool(lateral_events)

    a_val = 100.0 if has_anomalous_login else 0.0
    if len(matched_stages) == len(expected_stages):
        c_val = 100.0
    elif len(matched_stages) >= 2:
        c_val = 50.0
    else:
        c_val = 0.0

    if has_bulk_read:
        i_val = 100.0
    elif has_admin_grant:
        i_val = 60.0
    elif has_lateral_move:
        i_val = 60.0
    else:
        i_val = 0.0

    # Sensitivity from suspicious/relevant events in episode
    relevant_events = [ev for _, ev in best_chain] + stage1_events + stage2_events + stage3_events + lateral_events
    s_val = float(_max_asset_sensitivity(relevant_events or ordered))

    risk = round(
        RISK_WEIGHTS["A"] * a_val
        + RISK_WEIGHTS["C"] * c_val
        + RISK_WEIGHTS["I"] * i_val
        + RISK_WEIGHTS["S"] * s_val,
        2,
    )
    sev = severity_label(risk)

    # Build NetworkX directed graph
    g = nx.DiGraph()
    actor = ordered[0]["actor"]
    session_ref = ordered[0]["session_ref"]
    g.add_node(f"actor:{actor}", kind="actor", label=actor, verified=True)
    g.add_node(f"session:{session_ref}", kind="session", label=session_ref, verified=True)
    g.add_edge(
        f"actor:{actor}",
        f"session:{session_ref}",
        kind="owns_session",
        label="session context",
        verified=True,
    )

    chain_event_ids = {int(ev["id"]): st for st, ev in best_chain}
    # Keep graph readable when continuous access_check probes stream: show only the latest access_check node
    latest_probe_id: int | None = None
    for ev in reversed(ordered):
        if ev["action"] == "access_check":
            latest_probe_id = int(ev["id"])
            break

    for ev in ordered:
        eid = int(ev["id"])
        if ev["action"] == "access_check" and eid != latest_probe_id:
            continue
        st = _event_stage(findings_by_event.get(eid, []))
        if ev["host"]:
            g.add_node(f"host:{ev['host']}", kind="host", label=ev["host"], verified=True)
        if ev["asset"]:
            g.add_node(f"asset:{ev['asset']}", kind="asset", label=ev["asset"], verified=True)
        ev_node = f"event:{eid}"
        g.add_node(
            ev_node,
            kind="event",
            event_id=eid,
            packet_id=int(ev["packet_id"]),
            source_id=ev["source_id"],
            seq=int(ev["seq"]),
            action=ev["action"],
            stage=st,
            in_chain=eid in chain_event_ids,
            event_ms=int(ev["event_ms"]),
            label=f"{ev['action']} ({ev['asset']})",
            verified=True,
        )
        g.add_edge(
            f"session:{session_ref}",
            ev_node,
            kind="session_event",
            label=f"seq #{ev['seq']}",
            verified=True,
        )
        if ev["asset"]:
            g.add_edge(
                ev_node,
                f"asset:{ev['asset']}",
                kind="targets",
                label=ev["action"],
                verified=True,
            )

    # Link verified stages in event-time order
    for idx in range(len(best_chain) - 1):
        st_a, ev_a = best_chain[idx]
        st_b, ev_b = best_chain[idx + 1]
        elapsed_ms = int(ev_b["event_ms"]) - int(ev_a["event_ms"])
        g.add_edge(
            f"event:{ev_a['id']}",
            f"event:{ev_b['id']}",
            kind="stage_link",
            verified=True,
            elapsed_ms=elapsed_ms,
            label=f"+{elapsed_ms // 60000}m {(elapsed_ms % 60000) // 1000}s ({st_a} -> {st_b})",
            explanation=(
                f"Same actor ({actor}) and session ({session_ref}); "
                f"elapsed {elapsed_ms / 1000:.1f}s <= {window_ms / 1000:.0f}s window."
            ),
        )

    # Represent missing stages as explicit dashed gap nodes (never confirmed events)
    for m_stage in missing_stages:
        gap_node = f"gap:{m_stage}"
        g.add_node(
            gap_node,
            kind="gap",
            stage=m_stage,
            label=f"MISSING: {m_stage}",
            verified=False,
        )
        if best_chain:
            anchor = best_chain[-1][1]
            g.add_edge(
                f"event:{anchor['id']}",
                gap_node,
                kind="gap_link",
                verified=False,
                label="unverified / missing stage",
                explanation=f"Expected stage '{m_stage}' is missing or quarantined.",
            )

    has_warnings = bool(quarantined_packets)
    has_gaps = bool(open_gaps) or bool(missing_stages)
    if len(matched_stages) == len(expected_stages) and not has_warnings and not open_gaps:
        evidence_state = "complete_verified"
    elif len(matched_stages) == len(expected_stages):
        evidence_state = "complete_with_warnings"
    elif has_warnings or open_gaps or expired_window_detected:
        evidence_state = "partial_with_warning"
    else:
        evidence_state = "partial"

    span_ms = (
        int(best_chain[-1][1]["event_ms"]) - int(best_chain[0][1]["event_ms"])
        if len(best_chain) >= 2
        else 0
    )

    factors = {
        "formula": "R = 0.30*A + 0.30*C + 0.20*I + 0.20*S",
        "disclaimer": "Illustrative policy points in [0, 100], not calibrated attack probabilities.",
        "inputs": {
            "A": {"value": a_val, "weight": RISK_WEIGHTS["A"], "contribution": round(RISK_WEIGHTS["A"] * a_val, 2), "reason": "Anomalous login detected by IsolationForest" if has_anomalous_login else "No anomalous login"},
            "C": {"value": c_val, "weight": RISK_WEIGHTS["C"], "contribution": round(RISK_WEIGHTS["C"] * c_val, 2), "reason": f"{len(matched_stages)}/{len(expected_stages)} ordered stages matched within {window_ms // 60000}m window"},
            "I": {"value": i_val, "weight": RISK_WEIGHTS["I"], "contribution": round(RISK_WEIGHTS["I"] * i_val, 2), "reason": "Verified bulk_read >= 1,000 MB" if has_bulk_read else ("Verified admin grant" if has_admin_grant else ("Verified lateral movement" if has_lateral_move else "No privileged grant, lateral movement, or bulk read"))},
            "S": {"value": s_val, "weight": RISK_WEIGHTS["S"], "contribution": round(RISK_WEIGHTS["S"] * s_val, 2), "reason": f"Max seeded asset sensitivity = {int(s_val)}"},
        },
        "risk": risk,
        "severity": sev,
        "matched_stages": [st for st, _ in best_chain],
        "missing_stages": missing_stages,
        "chain_event_ids": [int(ev["id"]) for _, ev in best_chain],
        "chain_packet_ids": [int(ev["packet_id"]) for _, ev in best_chain],
        "span_ms": span_ms,
        "window_ms": window_ms,
        "expired_window_detected": expired_window_detected,
        "evidence_state": evidence_state,
        "quarantined_warning_count": len(quarantined_packets or []),
        "open_gap_count": len(open_gaps or []),
    }

    graph_data = {
        "nodes": [{"id": n, **attrs} for n, attrs in g.nodes(data=True)],
        "edges": [{"source": u, "target": v, **attrs} for u, v, attrs in g.edges(data=True)],
    }

    return {
        "should_open_case": len(matched_stages) >= 1,
        "is_full_match": len(matched_stages) == len(expected_stages),
        "risk": risk,
        "severity": sev,
        "evidence_state": evidence_state,
        "factors": factors,
        "graph": graph_data,
        "supporting_packet_ids": [int(ev["packet_id"]) for _, ev in best_chain]
        + [int(ev["packet_id"]) for ev in stage1_events + stage2_events + stage3_events],
    }


def correlate_run(conn: sqlite3.Connection, run_id: str, *, at_ms: int | None = None) -> list[dict[str, Any]]:
    """Re-evaluate all accepted events in a run and upsert/update incidents deterministically."""
    ts = at_ms if at_ms is not None else now_ms()
    settings_row = conn.execute("SELECT window_ms FROM detector_settings WHERE id = 'default'").fetchone()
    window_ms = int(settings_row["window_ms"]) if settings_row else 900_000

    event_rows = conn.execute(
        """
        SELECT id, run_id, packet_id, source_id, key_id, event_uid, seq, event_ms,
               actor, session_ref, host, action, asset, details_json, sha3
        FROM events
        WHERE run_id = ?
        ORDER BY event_ms ASC, seq ASC, id ASC
        """,
        (run_id,),
    ).fetchall()
    events = [dict(r) for r in event_rows]

    finding_rows = conn.execute(
        "SELECT id, event_id, detector, version, score, reason_json FROM findings WHERE run_id = ?",
        (run_id,),
    ).fetchall()
    findings_by_event: dict[int, list[dict[str, Any]]] = {}
    for fr in finding_rows:
        findings_by_event.setdefault(int(fr["event_id"]), []).append(
            {
                "id": int(fr["id"]),
                "detector": fr["detector"],
                "version": fr["version"],
                "score": fr["score"],
                "reason": json.loads(fr["reason_json"]),
            }
        )

    quarantined_rows = conn.execute(
        "SELECT id, channel, key_hint, verdict, reason, received_at FROM packets WHERE run_id = ? AND verdict != 'accepted' ORDER BY id ASC",
        (run_id,),
    ).fetchall()
    quarantined = [dict(r) for r in quarantined_rows]

    gap_rows = conn.execute(
        "SELECT id, source_id, seq_start, seq_end, status FROM source_gaps WHERE run_id = ? AND status = 'missing'",
        (run_id,),
    ).fetchall()
    open_gaps = [dict(r) for r in gap_rows]

    episodes: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for ev in events:
        episodes.setdefault((ev["actor"], ev["session_ref"]), []).append(ev)

    updated_incidents: list[dict[str, Any]] = []

    for (actor, session_ref), ep_events in episodes.items():
        res = build_episode_graph_and_score(
            ep_events,
            findings_by_event,
            window_ms=window_ms,
            open_gaps=open_gaps,
            quarantined_packets=quarantined,
        )
        if not res["should_open_case"]:
            continue

        case_key = f"case:{actor}:{session_ref}"
        existing = conn.execute(
            "SELECT * FROM incidents WHERE run_id = ? AND case_key = ?",
            (run_id, case_key),
        ).fetchone()

        factors_json = canonical_json_bytes(res["factors"]).decode("utf-8")
        support_pids = sorted(set(res["supporting_packet_ids"]))

        if not existing:
            inc_id = f"inc-{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO incidents(id, run_id, case_key, status, evidence_state, risk, factors_json, version, created_at, updated_at)
                VALUES (?, ?, ?, 'open', ?, ?, ?, 1, ?, ?)
                """,
                (inc_id, run_id, case_key, res["evidence_state"], res["risk"], factors_json, ts, ts),
            )
            conn.execute(
                """
                INSERT INTO material_revisions(run_id, incident_id, version, evidence_state, risk, factors_json, summary, created_at)
                VALUES (?, ?, 1, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    inc_id,
                    res["evidence_state"],
                    res["risk"],
                    factors_json,
                    f"Case opened for {actor} ({session_ref}) with risk={res['risk']}",
                    ts,
                ),
            )
            append_audit(
                conn,
                run_id=run_id,
                actor="correlator",
                verb="incident.opened",
                object_id=inc_id,
                body={"case_key": case_key, "risk": res["risk"], "severity": res["severity"], "evidence_state": res["evidence_state"]},
                at_ms=ts,
            )
            if res["severity"] in {"high", "critical"}:
                alert_id = f"alt-{uuid.uuid4().hex[:10]}"
                conn.execute(
                    """
                    INSERT INTO alerts(id, run_id, incident_id, severity, category, title, message, acknowledged, created_at)
                    VALUES (?, ?, ?, ?, 'incident', ?, ?, 0, ?)
                    """,
                    (
                        alert_id,
                        run_id,
                        inc_id,
                        res["severity"],
                        f"Human decision required: {actor} ({session_ref})",
                        f"Severity {res['severity'].upper()} (risk={res['risk']}). Matched stages: {', '.join(res['factors']['matched_stages'])}.",
                        ts,
                    ),
                )
            inc_version = 1
            inc_status = "open"
        else:
            inc_id = existing["id"]
            inc_version = int(existing["version"])
            inc_status = existing["status"]
            # Check if material factors or evidence_state changed
            changed = (
                float(existing["risk"]) != float(res["risk"])
                or existing["evidence_state"] != res["evidence_state"]
                or existing["factors_json"] != factors_json
            )
            if changed:
                inc_version += 1
                # If monitoring case gets new bulk_read or renewed alert, reopen it
                new_status = inc_status
                if inc_status == "monitoring" and res["is_full_match"]:
                    new_status = "open"
                conn.execute(
                    """
                    UPDATE incidents
                    SET status = ?, evidence_state = ?, risk = ?, factors_json = ?, version = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (new_status, res["evidence_state"], res["risk"], factors_json, inc_version, ts, inc_id),
                )
                conn.execute(
                    """
                    INSERT INTO material_revisions(run_id, incident_id, version, evidence_state, risk, factors_json, summary, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        inc_id,
                        inc_version,
                        res["evidence_state"],
                        res["risk"],
                        factors_json,
                        f"Material update v{inc_version}: evidence={res['evidence_state']}, risk={res['risk']}",
                        ts,
                    ),
                )
                # Mark any pending approval stale if material evidence changed during review
                if inc_status == "review":
                    pending_app = conn.execute(
                        "SELECT id FROM approvals WHERE incident_id = ? AND state = 'pending'",
                        (inc_id,),
                    ).fetchone()
                    if pending_app:
                        conn.execute(
                            "UPDATE approvals SET state = 'stale', reason = 'Material evidence changed before decision' WHERE id = ?",
                            (pending_app["id"],),
                        )
                        conn.execute(
                            "UPDATE incidents SET status = 'open', updated_at = ? WHERE id = ?",
                            (ts, inc_id),
                        )
                        new_status = "open"
                append_audit(
                    conn,
                    run_id=run_id,
                    actor="correlator",
                    verb="incident.updated",
                    object_id=inc_id,
                    body={"version": inc_version, "risk": res["risk"], "evidence_state": res["evidence_state"]},
                    at_ms=ts,
                )
                if res["severity"] == "critical":
                    alert_id = f"alt-{uuid.uuid4().hex[:10]}"
                    conn.execute(
                        """
                        INSERT INTO alerts(id, run_id, incident_id, severity, category, title, message, acknowledged, created_at)
                        VALUES (?, ?, ?, 'critical', 'incident', ?, ?, 0, ?)
                        """,
                        (
                            alert_id,
                            run_id,
                            inc_id,
                            f"Critical chain match: {actor} ({session_ref})",
                            f"Full or escalated chain risk={res['risk']}. Human decision required.",
                            ts,
                        ),
                    )
                inc_status = new_status

        # Link verified supporting packets (trigger enforces accepted packet + event exists)
        for pid in support_pids:
            conn.execute(
                "INSERT OR IGNORE INTO evidence(run_id, incident_id, packet_id, relation) VALUES (?, ?, ?, 'support')",
                (run_id, inc_id, pid),
            )
        # Link quarantined packets strictly as 'warning' (never 'support')
        for qp in quarantined:
            conn.execute(
                "INSERT OR IGNORE INTO evidence(run_id, incident_id, packet_id, relation) VALUES (?, ?, ?, 'warning')",
                (run_id, inc_id, int(qp["id"])),
            )

        updated_incidents.append(
            {
                "id": inc_id,
                "case_key": case_key,
                "status": inc_status,
                "version": inc_version,
                "risk": res["risk"],
                "severity": res["severity"],
                "evidence_state": res["evidence_state"],
                "factors": res["factors"],
            }
        )

    return updated_incidents
