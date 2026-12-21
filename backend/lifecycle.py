"""Human intervention lifecycle: REQUEST, REVIEW, APPLY, VERIFY, RECOVER, and dismissal."""

from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

from backend.audit import append_audit
from backend.auth import verify_fresh_user_password
from backend.config import (
    ALLOWED_CONTAINMENT_ACTIONS,
    ALLOWED_RECOVERY_ACTIONS,
    settings,
)
from backend.crypto import canonical_json_bytes, sha3_256_hex
from backend.db import now_ms


class LifecycleError(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _emit_outbox(conn: sqlite3.Connection, run_id: str, topic: str, payload: dict[str, Any], ts: int) -> None:
    conn.execute(
        "INSERT INTO outbox(run_id, topic, payload_json, at_ms) VALUES (?, ?, ?, ?)",
        (run_id, topic, canonical_json_bytes(payload).decode("utf-8"), ts),
    )


def expire_pending_approvals(conn: sqlite3.Connection, current_ms: int | None = None) -> list[str]:
    """Expire any pending approval whose real server deadline has passed."""
    ts = current_ms if current_ms is not None else now_ms()
    rows = conn.execute(
        "SELECT id, run_id, incident_id, plan_json FROM approvals WHERE state = 'pending' AND expires_at <= ?",
        (ts,),
    ).fetchall()
    expired_ids: list[str] = []
    for row in rows:
        plan = json.loads(row["plan_json"])
        prev_status = plan.get("previous_incident_status", "open")
        if prev_status not in {"open", "monitoring", "contained"}:
            prev_status = "open"
        conn.execute(
            "UPDATE approvals SET state = 'expired', decided_at = ?, reason = 'Approval deadline elapsed (120s real server time)' WHERE id = ? AND state = 'pending'",
            (ts, row["id"]),
        )
        conn.execute(
            "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ? AND status = 'review'",
            (prev_status, ts, row["incident_id"]),
        )
        alert_id = f"alt-{uuid.uuid4().hex[:10]}"
        conn.execute(
            """
            INSERT INTO alerts(id, run_id, incident_id, severity, category, title, message, acknowledged, created_at)
            VALUES (?, ?, ?, 'warning', 'approval', ?, ?, 0, ?)
            """,
            (
                alert_id,
                row["run_id"],
                row["incident_id"],
                "Approval request expired — no action taken",
                f"Request {row['id']} expired after deadline without human confirmation. Returned case to '{prev_status}'.",
                ts,
            ),
        )
        append_audit(
            conn,
            run_id=row["run_id"],
            actor="system",
            verb="approval.expired",
            object_id=row["id"],
            body={"incident_id": row["incident_id"], "returned_status": prev_status},
            at_ms=ts,
        )
        _emit_outbox(
            conn,
            row["run_id"],
            "approval",
            {"approval_id": row["id"], "state": "expired", "incident_id": row["incident_id"]},
            ts,
        )
        expired_ids.append(row["id"])
    return expired_ids


def create_proposal(
    conn: sqlite3.Connection,
    *,
    actor_user: dict[str, Any],
    incident_id: str,
    actions: list[dict[str, str]],
    justification: str,
    kind: str = "containment",
    ttl_ms: int | None = None,
) -> dict[str, Any]:
    """REQUEST phase: validate allowlist, snapshot versions, and build SHA3-256 canonical plan."""
    if actor_user["role"] != "analyst":
        raise LifecycleError(403, "Only an analyst may submit response proposals")

    ts = now_ms()
    expire_pending_approvals(conn, ts)

    reason_clean = (justification or "").strip()
    if len(reason_clean) < 5:
        raise LifecycleError(400, "Justification must be at least 5 characters")

    inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not inc:
        raise LifecycleError(404, "Incident not found")

    run = conn.execute("SELECT id, state, virtual_ms FROM runs WHERE id = ?", (inc["run_id"],)).fetchone()
    if not run or run["state"] == "archived":
        raise LifecycleError(409, "Cannot propose changes for an archived run")

    pending = conn.execute(
        "SELECT id FROM approvals WHERE incident_id = ? AND state = 'pending'",
        (incident_id,),
    ).fetchone()
    if pending:
        raise LifecycleError(409, f"Incident already has a pending approval ({pending['id']})")

    prev_status = inc["status"]
    if kind == "containment":
        if prev_status not in {"open"}:
            raise LifecycleError(409, f"Containment proposal requires incident status 'open', got '{prev_status}'")
        allowlist = ALLOWED_CONTAINMENT_ACTIONS
        if not actions:
            raise LifecycleError(400, "At least one containment action must be selected")
    elif kind == "recovery":
        if prev_status not in {"monitoring"}:
            raise LifecycleError(409, f"Recovery proposal requires incident status 'monitoring', got '{prev_status}'")
        sched = conn.execute("SELECT * FROM simulation_scheduler WHERE run_id = ?", (inc["run_id"],)).fetchone()
        if not sched or int(sched["health_check_passed"]) != 1:
            raise LifecycleError(409, "Recovery proposal requires a passing endpoint health check first")
        clean_start = sched["clean_interval_started_at"]
        clean_ms = int(sched["clean_interval_ms"])
        if clean_start is None or (int(run["virtual_ms"]) - int(clean_start)) < clean_ms:
            raise LifecycleError(409, "Recovery proposal requires completing the clean virtual monitoring interval")
        allowlist = ALLOWED_RECOVERY_ACTIONS
        if not actions:
            raise LifecycleError(400, "At least one recovery action must be selected")
    elif kind == "dismissal":
        if prev_status not in {"open", "monitoring"}:
            raise LifecycleError(409, f"Dismissal proposal requires incident status 'open' or 'monitoring', got '{prev_status}'")
        allowlist = {}
        if actions:
            raise LifecycleError(400, "Dismissal proposals cannot modify resources")
    else:
        raise LifecycleError(400, f"Unsupported proposal kind: {kind}")

    # Resolve target resources and capture current versions
    steps: list[dict[str, Any]] = []
    seen_targets: set[tuple[str, str]] = set()
    for act in actions:
        action_id = act.get("action_id", "")
        target = act.get("target", "")
        if action_id not in allowlist:
            raise LifecycleError(400, f"Action '{action_id}' is not in the '{kind}' allowlist")
        if not target:
            raise LifecycleError(400, f"Target is required for action '{action_id}'")
        if (action_id, target) in seen_targets:
            raise LifecycleError(400, f"Duplicate action/target pair: {action_id}:{target}")
        seen_targets.add((action_id, target))

        meta = allowlist[action_id]
        res_row = conn.execute(
            "SELECT target, state, version FROM resources WHERE run_id = ? AND target = ?",
            (inc["run_id"], target),
        ).fetchone()
        if action_id == "provision_session":
            if target == "S501":
                raise LifecycleError(409, "Revoked session S501 stays permanently invalid; provision a new session ID (e.g. S502)")
            if res_row:
                raise LifecycleError(409, f"Session target '{target}' already exists; choose a fresh unused session ID")
            prev_res_state = "unprovisioned"
            res_version = 0
        else:
            if not res_row:
                raise LifecycleError(404, f"Target resource '{target}' not found in run")
            prev_res_state = res_row["state"]
            res_version = int(res_row["version"])

        steps.append(
            {
                "action_id": action_id,
                "label": meta["label"],
                "target": target,
                "target_version": res_version,
                "previous_state": prev_res_state,
                "expected_state": meta["expected_state"],
                "disruption": meta["disruption"],
                "rollback_limit": meta["rollback_limit"],
            }
        )

    # Evidence snapshot digest (over supporting packets)
    ev_rows = conn.execute(
        """
        SELECT p.id, p.verdict, e.sha3
        FROM evidence ev
        JOIN packets p ON p.id = ev.packet_id
        LEFT JOIN events e ON e.packet_id = p.id
        WHERE ev.incident_id = ?
        ORDER BY p.id ASC
        """,
        (incident_id,),
    ).fetchall()
    ev_digest = sha3_256_hex(
        canonical_json_bytes(
            [{"packet_id": int(r["id"]), "verdict": r["verdict"], "sha3": r["sha3"]} for r in ev_rows]
        )
    )

    # Transition incident to 'review' and bump version first, then snapshot post-transition version!
    new_inc_version = int(inc["version"]) + 1
    upd = conn.execute(
        "UPDATE incidents SET status = 'review', version = ?, updated_at = ? WHERE id = ? AND version = ?",
        (new_inc_version, ts, incident_id, int(inc["version"])),
    )
    if upd.rowcount != 1:
        raise LifecycleError(409, "Concurrent incident modification detected while transitioning to review")

    req_id = f"apr-{uuid.uuid4().hex[:12]}"
    eff_ttl = ttl_ms if ttl_ms is not None else settings.approval_ttl_ms
    expires_at = ts + eff_ttl

    plan = {
        "request_id": req_id,
        "kind": kind,
        "run_id": inc["run_id"],
        "incident_id": incident_id,
        "incident_version": new_inc_version,
        "previous_incident_status": prev_status,
        "action_ids": [s["action_id"] for s in steps],
        "steps": steps,
        "requester_id": actor_user["id"],
        "requester_username": actor_user["username"],
        "rationale": reason_clean,
        "evidence_snapshot_digest": ev_digest,
        "requested_at": ts,
        "expires_at": expires_at,
    }
    plan_json = canonical_json_bytes(plan).decode("utf-8")
    digest = sha3_256_hex(plan_json.encode("utf-8"))

    conn.execute(
        """
        INSERT INTO approvals(id, run_id, incident_id, case_version, proposer, reviewer, plan_json, digest, state, requested_at, expires_at, decided_at, reason)
        VALUES (?, ?, ?, ?, ?, NULL, ?, ?, 'pending', ?, ?, NULL, NULL)
        """,
        (req_id, inc["run_id"], incident_id, new_inc_version, actor_user["id"], plan_json, digest, ts, expires_at),
    )

    append_audit(
        conn,
        run_id=inc["run_id"],
        actor=actor_user["username"],
        verb="approval.requested",
        object_id=req_id,
        body={
            "incident_id": incident_id,
            "kind": kind,
            "case_version": new_inc_version,
            "digest": digest,
            "expires_at": expires_at,
        },
        at_ms=ts,
    )
    _emit_outbox(
        conn,
        inc["run_id"],
        "approval",
        {"approval_id": req_id, "state": "pending", "incident_id": incident_id, "kind": kind},
        ts,
    )

    return {
        "id": req_id,
        "run_id": inc["run_id"],
        "incident_id": incident_id,
        "case_version": new_inc_version,
        "state": "pending",
        "digest": digest,
        "plan": plan,
        "requested_at": ts,
        "expires_at": expires_at,
    }


def decide_approval(
    conn: sqlite3.Connection,
    *,
    reviewer_user: dict[str, Any],
    approval_id: str,
    decision: str,
    reason: str,
    password: str,
    expected_digest: str | None = None,
) -> dict[str, Any]:
    """REVIEW & APPLY phases inside a serialized BEGIN IMMEDIATE transaction."""
    if reviewer_user["role"] != "reviewer":
        raise LifecycleError(403, "Only a reviewer may authorize or reject proposals")

    ts = now_ms()
    expire_pending_approvals(conn, ts)

    reason_clean = (reason or "").strip()
    if len(reason_clean) < 3:
        raise LifecycleError(400, "A decision reason is required")

    if decision not in {"approve", "reject", "request_evidence"}:
        raise LifecycleError(400, f"Invalid decision: {decision}")

    if not verify_fresh_user_password(conn, reviewer_user["id"], password):
        append_audit(
            conn,
            run_id=None,
            actor=reviewer_user["username"],
            verb="approval.auth_failed",
            object_id=approval_id,
            body={"decision": decision},
            at_ms=ts,
        )
        raise LifecycleError(403, "Fresh reviewer password confirmation failed")

    app = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
    if not app:
        raise LifecycleError(404, "Approval request not found")

    if app["proposer"] == reviewer_user["id"]:
        raise LifecycleError(403, "Self-approval is prohibited: reviewer must differ from requester")

    if expected_digest and expected_digest != app["digest"]:
        raise LifecycleError(409, "Confirmation digest does not match current request digest")

    state = app["state"]
    if state == "expired":
        raise LifecycleError(410, "Approval request has expired")
    if state != "pending":
        raise LifecycleError(409, f"Approval request is already '{state}' and cannot be decided again")

    if ts >= int(app["expires_at"]):
        # Expire right now and return 410
        expire_pending_approvals(conn, ts)
        raise LifecycleError(410, "Approval request expired at decision boundary")

    run = conn.execute("SELECT id, state FROM runs WHERE id = ?", (app["run_id"],)).fetchone()
    if not run or run["state"] == "archived":
        raise LifecycleError(409, "Run is archived; pending approval cannot execute")

    inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (app["incident_id"],)).fetchone()
    if not inc:
        raise LifecycleError(404, "Incident missing")

    plan = json.loads(app["plan_json"])
    computed_digest = sha3_256_hex(app["plan_json"].encode("utf-8"))
    if computed_digest != app["digest"]:
        raise LifecycleError(409, "Plan integrity digest mismatch")

    prev_inc_status = plan.get("previous_incident_status", "open")

    # Verify incident version and resource versions have not drifted
    stale_reason: str | None = None
    if int(inc["version"]) != int(app["case_version"]):
        stale_reason = f"Incident version changed ({app['case_version']} -> {inc['version']})"
    else:
        for step in plan.get("steps", []):
            res_row = conn.execute(
                "SELECT state, version FROM resources WHERE run_id = ? AND target = ?",
                (app["run_id"], step["target"]),
            ).fetchone()
            actual_ver = int(res_row["version"]) if res_row else 0
            if actual_ver != int(step["target_version"]):
                stale_reason = f"Resource '{step['target']}' version changed ({step['target_version']} -> {actual_ver})"
                break

    if stale_reason:
        conn.execute(
            "UPDATE approvals SET state = 'stale', decided_at = ?, reason = ? WHERE id = ? AND state = 'pending'",
            (ts, stale_reason, approval_id),
        )
        conn.execute(
            "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
            (prev_inc_status, ts, inc["id"]),
        )
        append_audit(
            conn,
            run_id=app["run_id"],
            actor=reviewer_user["username"],
            verb="approval.stale",
            object_id=approval_id,
            body={"reason": stale_reason},
            at_ms=ts,
        )
        _emit_outbox(conn, app["run_id"], "approval", {"approval_id": approval_id, "state": "stale"}, ts)
        raise LifecycleError(409, f"Approval marked stale: {stale_reason}. Fresh proposal required.")

    if decision == "request_evidence":
        upd = conn.execute(
            "UPDATE approvals SET state = 'cancelled', reviewer = ?, decided_at = ?, reason = ? WHERE id = ? AND state = 'pending'",
            (reviewer_user["id"], ts, reason_clean, approval_id),
        )
        if upd.rowcount != 1:
            raise LifecycleError(409, "Concurrent decision already recorded")
        conn.execute(
            "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
            (prev_inc_status, ts, inc["id"]),
        )
        note_id = f"note-{uuid.uuid4().hex[:10]}"
        conn.execute(
            "INSERT INTO incident_notes(id, run_id, incident_id, author_id, kind, body, created_at) VALUES (?, ?, ?, ?, 'evidence_request', ?, ?)",
            (note_id, app["run_id"], inc["id"], reviewer_user["id"], reason_clean, ts),
        )
        append_audit(
            conn,
            run_id=app["run_id"],
            actor=reviewer_user["username"],
            verb="approval.evidence_requested",
            object_id=approval_id,
            body={"incident_id": inc["id"], "reason": reason_clean},
            at_ms=ts,
        )
        _emit_outbox(conn, app["run_id"], "approval", {"approval_id": approval_id, "state": "cancelled"}, ts)
        return {"id": approval_id, "state": "cancelled", "incident_status": prev_inc_status, "effects": []}

    if decision == "reject":
        upd = conn.execute(
            "UPDATE approvals SET state = 'rejected', reviewer = ?, decided_at = ?, reason = ? WHERE id = ? AND state = 'pending'",
            (reviewer_user["id"], ts, reason_clean, approval_id),
        )
        if upd.rowcount != 1:
            raise LifecycleError(409, "Concurrent decision already recorded")
        conn.execute(
            "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
            (prev_inc_status, ts, inc["id"]),
        )
        append_audit(
            conn,
            run_id=app["run_id"],
            actor=reviewer_user["username"],
            verb="approval.rejected",
            object_id=approval_id,
            body={"incident_id": inc["id"], "reason": reason_clean},
            at_ms=ts,
        )
        _emit_outbox(conn, app["run_id"], "approval", {"approval_id": approval_id, "state": "rejected"}, ts)
        return {"id": approval_id, "state": "rejected", "incident_status": prev_inc_status, "effects": []}

    # decision == "approve"
    upd = conn.execute(
        "UPDATE approvals SET state = 'approved', reviewer = ?, decided_at = ?, reason = ? WHERE id = ? AND state = 'pending'",
        (reviewer_user["id"], ts, reason_clean, approval_id),
    )
    if upd.rowcount != 1:
        raise LifecycleError(409, "Concurrent decision already recorded")

    applied_effects: list[dict[str, Any]] = []
    kind = plan.get("kind", "containment")
    steps = plan.get("steps", [])

    for idx, step in enumerate(steps):
        action_id = step["action_id"]
        target = step["target"]
        expected_ver = int(step["target_version"])
        new_state = step["expected_state"]

        if action_id not in ALLOWED_CONTAINMENT_ACTIONS and action_id not in ALLOWED_RECOVERY_ACTIONS:
            raise LifecycleError(400, f"Forbidden action in plan: {action_id}")

        if action_id == "provision_session":
            before_obj = {"target": target, "state": "unprovisioned", "version": 0}
            conn.execute(
                "INSERT INTO resources(run_id, target, state, version) VALUES (?, ?, ?, 1)",
                (app["run_id"], target, new_state),
            )
            after_obj = {"target": target, "state": new_state, "version": 1}
            new_ver = 1
            prev_res_state = "unprovisioned"
        else:
            res_row = conn.execute(
                "SELECT state, version FROM resources WHERE run_id = ? AND target = ?",
                (app["run_id"], target),
            ).fetchone()
            if not res_row or int(res_row["version"]) != expected_ver:
                raise LifecycleError(409, f"Resource version conflict on {target}")
            prev_res_state = res_row["state"]
            new_ver = expected_ver + 1
            r_upd = conn.execute(
                "UPDATE resources SET state = ?, version = ? WHERE run_id = ? AND target = ? AND version = ?",
                (new_state, new_ver, app["run_id"], target, expected_ver),
            )
            if r_upd.rowcount != 1:
                raise LifecycleError(409, f"Concurrent update on resource {target}")
            before_obj = {"target": target, "state": prev_res_state, "version": expected_ver}
            after_obj = {"target": target, "state": new_state, "version": new_ver}

        before_json = canonical_json_bytes(before_obj).decode("utf-8")
        after_json = canonical_json_bytes(after_obj).decode("utf-8")
        conn.execute(
            "INSERT INTO effects(approval_id, ordinal, target, before_json, after_json, applied_at) VALUES (?, ?, ?, ?, ?, ?)",
            (approval_id, idx, target, before_json, after_json, ts),
        )
        conn.execute(
            """
            INSERT INTO resource_history(run_id, target, resource_version, prev_state, new_state, changed_by, reason, approval_id, changed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (app["run_id"], target, new_ver, prev_res_state, new_state, reviewer_user["username"], reason_clean, approval_id, ts),
        )
        applied_effects.append({"ordinal": idx, "target": target, "before": before_obj, "after": after_obj})

    if kind == "containment":
        next_inc_status = "contained"
    elif kind == "recovery":
        next_inc_status = "monitoring"
    elif kind == "dismissal":
        next_inc_status = "dismissed"
        note_id = f"note-{uuid.uuid4().hex[:10]}"
        conn.execute(
            "INSERT INTO incident_notes(id, run_id, incident_id, author_id, kind, body, created_at) VALUES (?, ?, ?, ?, 'dismissal', ?, ?)",
            (note_id, app["run_id"], inc["id"], reviewer_user["id"], f"Dismissed as authorized: {reason_clean}", ts),
        )
    else:
        next_inc_status = "contained"

    conn.execute(
        "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
        (next_inc_status, ts, inc["id"]),
    )

    append_audit(
        conn,
        run_id=app["run_id"],
        actor=reviewer_user["username"],
        verb="approval.approved",
        object_id=approval_id,
        body={
            "incident_id": inc["id"],
            "kind": kind,
            "digest": app["digest"],
            "reason": reason_clean,
            "effects": applied_effects,
            "new_incident_status": next_inc_status,
        },
        at_ms=ts,
    )
    _emit_outbox(
        conn,
        app["run_id"],
        "approval",
        {
            "approval_id": approval_id,
            "state": "approved",
            "incident_id": inc["id"],
            "incident_status": next_inc_status,
            "effects": applied_effects,
        },
        ts,
    )
    return {
        "id": approval_id,
        "state": "approved",
        "incident_status": next_inc_status,
        "effects": applied_effects,
    }


def cancel_approval(conn: sqlite3.Connection, *, actor_user: dict[str, Any], approval_id: str, reason: str) -> dict[str, Any]:
    if actor_user["role"] not in {"analyst", "reviewer"}:
        raise LifecycleError(403, "Auditor cannot cancel approvals")
    ts = now_ms()
    expire_pending_approvals(conn, ts)
    app = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
    if not app:
        raise LifecycleError(404, "Approval not found")
    if app["state"] != "pending":
        raise LifecycleError(409, f"Only pending approvals can be cancelled (state={app['state']})")
    plan = json.loads(app["plan_json"])
    prev_status = plan.get("previous_incident_status", "open")
    conn.execute(
        "UPDATE approvals SET state = 'cancelled', decided_at = ?, reason = ? WHERE id = ? AND state = 'pending'",
        (ts, (reason or "Cancelled by operator").strip(), approval_id),
    )
    conn.execute(
        "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
        (prev_status, ts, app["incident_id"]),
    )
    append_audit(
        conn,
        run_id=app["run_id"],
        actor=actor_user["username"],
        verb="approval.cancelled",
        object_id=approval_id,
        body={"reason": reason},
        at_ms=ts,
    )
    _emit_outbox(conn, app["run_id"], "approval", {"approval_id": approval_id, "state": "cancelled"}, ts)
    return {"id": approval_id, "state": "cancelled", "incident_status": prev_status}


def run_health_check(conn: sqlite3.Connection, *, actor_user: dict[str, Any], run_id: str, incident_id: str) -> dict[str, Any]:
    """RECOVER step 1: Run simulated health check from contained state and transition to monitoring."""
    if actor_user["role"] not in {"analyst", "reviewer"}:
        raise LifecycleError(403, "Read-only auditor cannot execute health checks")
    ts = now_ms()
    inc = conn.execute("SELECT * FROM incidents WHERE id = ? AND run_id = ?", (incident_id, run_id)).fetchone()
    if not inc:
        raise LifecycleError(404, "Incident not found")
    if inc["status"] not in {"contained", "monitoring"}:
        raise LifecycleError(409, f"Health check requires 'contained' or 'monitoring' status, got '{inc['status']}'")

    run = conn.execute("SELECT virtual_ms FROM runs WHERE id = ?", (run_id,)).fetchone()
    sched = conn.execute("SELECT * FROM simulation_scheduler WHERE run_id = ?", (run_id,)).fetchone()

    # Check if WS-07 is isolated or S501 is revoked and no open renewed alert exists
    s501 = conn.execute("SELECT state FROM resources WHERE run_id = ? AND target = 'S501'", (run_id,)).fetchone()
    ws07 = conn.execute("SELECT state FROM resources WHERE run_id = ? AND target = 'WS-07'", (run_id,)).fetchone()
    checks = [
        {"check": "session_s501_revoked", "passed": bool(s501 and s501["state"] == "revoked"), "observed": s501["state"] if s501 else "missing"},
        {"check": "endpoint_ws07_isolated", "passed": bool(ws07 and ws07["state"] == "isolated"), "observed": ws07["state"] if ws07 else "missing"},
        {"check": "no_uncontained_renewed_alert", "passed": not (sched and int(sched["renewed_alert_triggered"]) == 1)},
    ]
    all_passed = all(c["passed"] for c in checks)

    if all_passed:
        conn.execute(
            "UPDATE simulation_scheduler SET health_check_passed = 1, health_check_at = ?, clean_interval_started_at = COALESCE(clean_interval_started_at, ?) WHERE run_id = ?",
            (ts, int(run["virtual_ms"]), run_id),
        )
        if inc["status"] == "contained":
            conn.execute(
                "UPDATE incidents SET status = 'monitoring', updated_at = ? WHERE id = ?",
                (ts, incident_id),
            )
    else:
        conn.execute(
            "UPDATE simulation_scheduler SET health_check_passed = 0, health_check_at = ? WHERE run_id = ?",
            (ts, run_id),
        )

    append_audit(
        conn,
        run_id=run_id,
        actor=actor_user["username"],
        verb="recovery.health_check",
        object_id=incident_id,
        body={"passed": all_passed, "checks": checks},
        at_ms=ts,
    )
    _emit_outbox(conn, run_id, "recovery", {"incident_id": incident_id, "health_check_passed": all_passed}, ts)
    return {"passed": all_passed, "checks": checks, "incident_status": "monitoring" if all_passed else inc["status"]}


def resolve_incident(
    conn: sqlite3.Connection,
    *,
    actor_user: dict[str, Any],
    incident_id: str,
    resolution_notes: str,
) -> dict[str, Any]:
    """RECOVER final closure: require monitoring state, passed checks, recovery applied, and notes."""
    if actor_user["role"] not in {"analyst", "reviewer"}:
        raise LifecycleError(403, "Read-only auditor cannot resolve incidents")
    ts = now_ms()
    notes_clean = (resolution_notes or "").strip()
    if len(notes_clean) < 5:
        raise LifecycleError(400, "Analyst resolution notes must be at least 5 characters")

    inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not inc:
        raise LifecycleError(404, "Incident not found")
    if inc["status"] != "monitoring":
        raise LifecycleError(409, f"Incident must be in 'monitoring' state to resolve (got '{inc['status']}')")

    sched = conn.execute("SELECT * FROM simulation_scheduler WHERE run_id = ?", (inc["run_id"],)).fetchone()
    if not sched or int(sched["health_check_passed"]) != 1:
        raise LifecycleError(409, "Cannot resolve: simulated health check has not passed")

    # Ensure a recovery approval was completed (or WS-07 is active again and S501 remains revoked)
    ws07 = conn.execute("SELECT state FROM resources WHERE run_id = ? AND target = 'WS-07'", (inc["run_id"],)).fetchone()
    s501 = conn.execute("SELECT state FROM resources WHERE run_id = ? AND target = 'S501'", (inc["run_id"],)).fetchone()
    if not s501 or s501["state"] != "revoked":
        raise LifecycleError(409, "Cannot resolve: compromised session S501 is not revoked")
    if not ws07 or ws07["state"] != "active":
        raise LifecycleError(409, "Cannot resolve: complete recovery approval to release WS-07 isolation first")

    conn.execute(
        "UPDATE incidents SET status = 'resolved', updated_at = ? WHERE id = ?",
        (ts, incident_id),
    )
    note_id = f"note-{uuid.uuid4().hex[:10]}"
    conn.execute(
        "INSERT INTO incident_notes(id, run_id, incident_id, author_id, kind, body, created_at) VALUES (?, ?, ?, ?, 'resolution', ?, ?)",
        (note_id, inc["run_id"], incident_id, actor_user["id"], notes_clean, ts),
    )
    append_audit(
        conn,
        run_id=inc["run_id"],
        actor=actor_user["username"],
        verb="incident.resolved",
        object_id=incident_id,
        body={"notes": notes_clean},
        at_ms=ts,
    )
    _emit_outbox(conn, inc["run_id"], "incident", {"incident_id": incident_id, "status": "resolved"}, ts)
    return {"id": incident_id, "status": "resolved", "note_id": note_id}
