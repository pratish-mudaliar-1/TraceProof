"""Tests for human intervention lifecycle, RBAC, concurrency, recovery, audit & report verification."""

from __future__ import annotations

import io
import json
import threading
import time
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from fastapi.testclient import TestClient

from backend.audit import create_audit_checkpoint, verify_audit_chain
from backend.crypto import key_id_for_source
from backend.db import open_connection, read_tx, write_tx
from backend.lifecycle import LifecycleError, create_proposal, decide_approval, expire_pending_approvals
from backend.reports import build_report_zip_bytes, generate_incident_report, verify_report_bundle
from backend.simulator import control_run, create_run
from tests.conftest import TEST_PASSWORDS, login_as


def _setup_critical_incident(client: TestClient) -> tuple[str, str]:
    login_as(client, "analyst")
    r_run = client.post("/api/v1/runs", json={"scenario": "original_chain", "step_mode": True})
    assert r_run.status_code == 201
    run_id = r_run.json()["id"]
    r_all = client.post(f"/api/v1/runs/{run_id}/control", json={"action": "run_all"})
    assert r_all.status_code == 200
    snap = client.get(f"/api/v1/runs/{run_id}/snapshot").json()
    assert snap["metrics"]["quarantined"] == 0
    assert len(snap["incidents"]) == 1
    inc_id = snap["incidents"][0]["id"]
    assert snap["incidents"][0]["risk"] == 98.0
    # Zero effects before review
    res_map = {r["target"]: r["state"] for r in snap["resources"]}
    assert res_map["S501"] == "active"
    assert res_map["WS-07"] == "active"
    return run_id, inc_id


def test_rbac_self_approval_rejection_and_recovery_flow(client: TestClient) -> None:
    run_id, inc_id = _setup_critical_incident(client)

    # Analyst submits containment proposal
    p_resp = client.post(
        f"/api/v1/incidents/{inc_id}/proposals",
        headers={"Idempotency-Key": "prop-1"},
        json={
            "kind": "containment",
            "actions": [
                {"action_id": "revoke_session", "target": "S501"},
                {"action_id": "isolate_host", "target": "WS-07"},
            ],
            "justification": "Isolate WS-07 and revoke S501 after full 3-stage match.",
        },
    )
    assert p_resp.status_code == 201
    apr_id = p_resp.json()["id"]
    digest = p_resp.json()["digest"]

    # Idempotency retry returns exact same response without error
    p_retry = client.post(
        f"/api/v1/incidents/{inc_id}/proposals",
        headers={"Idempotency-Key": "prop-1"},
        json={
            "kind": "containment",
            "actions": [
                {"action_id": "revoke_session", "target": "S501"},
                {"action_id": "isolate_host", "target": "WS-07"},
            ],
            "justification": "Isolate WS-07 and revoke S501 after full 3-stage match.",
        },
    )
    assert p_retry.status_code == 201
    assert p_retry.json()["id"] == apr_id

    # Self-approval denied (403)
    self_dec = client.post(
        f"/api/v1/approvals/{apr_id}/decision",
        json={
            "decision": "approve",
            "reason": "Self approve attempt",
            "password": TEST_PASSWORDS["analyst"],
            "expected_digest": digest,
        },
    )
    assert self_dec.status_code == 403

    # Auditor denied (403)
    login_as(client, "auditor")
    aud_dec = client.post(
        f"/api/v1/approvals/{apr_id}/decision",
        json={
            "decision": "approve",
            "reason": "Auditor attempt",
            "password": TEST_PASSWORDS["auditor"],
            "expected_digest": digest,
        },
    )
    assert aud_dec.status_code == 403

    # Reviewer with wrong password denied (403)
    login_as(client, "reviewer")
    bad_pw = client.post(
        f"/api/v1/approvals/{apr_id}/decision",
        json={
            "decision": "approve",
            "reason": "Valid reason",
            "password": "WrongPassword!",
            "expected_digest": digest,
        },
    )
    assert bad_pw.status_code == 403

    # Reviewer REJECTS -> zero resource changes, follow-up ALLOWED
    rej = client.post(
        f"/api/v1/approvals/{apr_id}/decision",
        json={
            "decision": "reject",
            "reason": "Need additional check before containment",
            "password": TEST_PASSWORDS["reviewer"],
            "expected_digest": digest,
        },
    )
    assert rej.status_code == 200
    assert rej.json()["state"] == "rejected"

    login_as(client, "analyst")
    fu_allowed = client.post(f"/api/v1/runs/{run_id}/control", json={"action": "followup", "session_ref": "S501"})
    assert fu_allowed.status_code == 200
    assert fu_allowed.json()["followup"]["outcome"] == "allowed"

    # Resubmit proposal, Reviewer APPROVES -> S501 revoked, WS-07 isolated, follow-up DENIED
    p2 = client.post(
        f"/api/v1/incidents/{inc_id}/proposals",
        json={
            "kind": "containment",
            "actions": [
                {"action_id": "revoke_session", "target": "S501"},
                {"action_id": "isolate_host", "target": "WS-07"},
            ],
            "justification": "Resubmitted containment request after check.",
        },
    )
    assert p2.status_code == 201
    apr2_id = p2.json()["id"]
    digest2 = p2.json()["digest"]

    login_as(client, "reviewer")
    app_ok = client.post(
        f"/api/v1/approvals/{apr2_id}/decision",
        headers={"Idempotency-Key": "dec-app-2"},
        json={
            "decision": "approve",
            "reason": "Confirmed full 3-stage evidence and impact.",
            "password": TEST_PASSWORDS["reviewer"],
            "expected_digest": digest2,
        },
    )
    assert app_ok.status_code == 200
    assert app_ok.json()["incident_status"] == "contained"

    login_as(client, "analyst")
    fu_denied = client.post(f"/api/v1/runs/{run_id}/control", json={"action": "followup", "session_ref": "S501"})
    assert fu_denied.status_code == 200
    assert fu_denied.json()["followup"]["outcome"] == "denied"

    # Original events remain visible after containment
    detail = client.get(f"/api/v1/incidents/{inc_id}").json()
    assert len(detail["timeline"]) >= 3

    # RECOVER: health check -> monitoring -> clean interval -> separate recovery approval -> S502 allowed, S501 stays denied
    hc = client.post(f"/api/v1/runs/{run_id}/control", json={"action": "health_check", "incident_id": inc_id})
    assert hc.status_code == 200
    assert hc.json()["passed"] is True

    # Closure blocked before recovery approval
    premature_close = client.post(f"/api/v1/incidents/{inc_id}/resolve", json={"resolution_notes": "Trying early close"})
    assert premature_close.status_code == 409

    adv = client.post(f"/api/v1/runs/{run_id}/control", json={"action": "advance_clean_interval"})
    assert adv.status_code == 200

    rec_prop = client.post(
        f"/api/v1/incidents/{inc_id}/proposals",
        json={
            "kind": "recovery",
            "actions": [
                {"action_id": "release_host", "target": "WS-07"},
                {"action_id": "provision_session", "target": "S502"},
            ],
            "justification": "Clean interval elapsed; restore WS-07 and issue S502.",
        },
    )
    assert rec_prop.status_code == 201
    rec_id = rec_prop.json()["id"]

    login_as(client, "reviewer")
    rec_app = client.post(
        f"/api/v1/approvals/{rec_id}/decision",
        json={
            "decision": "approve",
            "reason": "Health check and clean monitoring verified.",
            "password": TEST_PASSWORDS["reviewer"],
            "expected_digest": rec_prop.json()["digest"],
        },
    )
    assert rec_app.status_code == 200

    login_as(client, "analyst")
    # Old S501 stays permanently revoked & denied; new S502 allowed!
    fu_old = client.post(f"/api/v1/runs/{run_id}/control", json={"action": "followup", "session_ref": "S501"})
    assert fu_old.json()["followup"]["outcome"] == "denied"
    fu_new = client.post(f"/api/v1/runs/{run_id}/control", json={"action": "followup", "session_ref": "S502"})
    assert fu_new.json()["followup"]["outcome"] == "allowed"

    # Final resolution
    res_close = client.post(
        f"/api/v1/incidents/{inc_id}/resolve",
        json={"resolution_notes": "Verified containment, recovery, and evidence retention."},
    )
    assert res_close.status_code == 200
    assert res_close.json()["status"] == "resolved"


def test_expiry_stale_and_concurrent_decisions(env_paths: tuple[Path, Path]) -> None:
    db_path, keys_dir = env_paths
    pw = "test-key-passphrase"
    analyst = {"id": "u-analyst", "username": "analyst", "role": "analyst"}
    reviewer = {"id": "u-reviewer", "username": "reviewer", "role": "reviewer"}

    with write_tx(db_path) as conn:
        run = create_run(conn, scenario="original_chain", step_mode=True, keys_dir=keys_dir, passphrase=pw)
        rid = run["id"]
        control_run(conn, run_id=rid, action="run_all", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)
        inc_id = conn.execute("SELECT id FROM incidents WHERE run_id = ?", (rid,)).fetchone()["id"]

        # 1. Expiry test
        apr_exp = create_proposal(
            conn,
            actor_user=analyst,
            incident_id=inc_id,
            actions=[{"action_id": "revoke_session", "target": "S501"}],
            justification="Short TTL expiry test",
            ttl_ms=50,
        )
        time.sleep(0.08)
        expired = expire_pending_approvals(conn)
        assert apr_exp["id"] in expired
        raised_410 = False
        try:
            decide_approval(
                conn,
                reviewer_user=reviewer,
                approval_id=apr_exp["id"],
                decision="approve",
                reason="Too late",
                password=TEST_PASSWORDS["reviewer"],
            )
        except LifecycleError as exc:
            raised_410 = exc.status_code == 410
        assert raised_410

        # 2. Stale version test (resource modified before approval)
        apr_stale = create_proposal(
            conn,
            actor_user=analyst,
            incident_id=inc_id,
            actions=[{"action_id": "revoke_session", "target": "S501"}],
            justification="Stale version check",
        )
        conn.execute("UPDATE resources SET version = version + 1 WHERE run_id = ? AND target = 'S501'", (rid,))
        raised_409 = False
        try:
            decide_approval(
                conn,
                reviewer_user=reviewer,
                approval_id=apr_stale["id"],
                decision="approve",
                reason="Attempt on stale state",
                password=TEST_PASSWORDS["reviewer"],
            )
        except LifecycleError as exc:
            raised_409 = exc.status_code == 409
        assert raised_409

        # 3. Concurrent approve vs reject race
        apr_race = create_proposal(
            conn,
            actor_user=analyst,
            incident_id=inc_id,
            actions=[{"action_id": "revoke_session", "target": "S501"}],
            justification="Concurrency race test",
        )
        race_id = apr_race["id"]

    results: list[tuple[str, int]] = []

    def worker(dec: str) -> None:
        try:
            with write_tx(db_path) as c:
                r = decide_approval(
                    c,
                    reviewer_user=reviewer,
                    approval_id=race_id,
                    decision=dec,
                    reason=f"Concurrent {dec}",
                    password=TEST_PASSWORDS["reviewer"],
                )
                results.append((r["state"], 200))
        except LifecycleError as exc:
            results.append((exc.detail, exc.status_code))

    t1 = threading.Thread(target=worker, args=("approve",))
    t2 = threading.Thread(target=worker, args=("reject",))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    codes = sorted(code for _, code in results)
    assert codes == [200, 409], f"Expected one 200 and one 409, got {results}"


def test_audit_chain_checkpoints_and_report_verification(env_paths: tuple[Path, Path]) -> None:
    db_path, keys_dir = env_paths
    pw = "test-key-passphrase"
    analyst = {"id": "u-analyst", "username": "analyst", "role": "analyst"}

    with write_tx(db_path) as conn:
        run = create_run(conn, scenario="tampered_endpoint", step_mode=True, keys_dir=keys_dir, passphrase=pw)
        rid = run["id"]
        control_run(conn, run_id=rid, action="run_all", actor_user=analyst, keys_dir=keys_dir, passphrase=pw)
        inc_id = conn.execute("SELECT id FROM incidents WHERE run_id = ?", (rid,)).fetchone()["id"]
        cp = create_audit_checkpoint(conn, keys_dir=keys_dir, passphrase=pw)
        audit_res = verify_audit_chain(conn, previous_known_checkpoint=cp["manifest"])
        assert audit_res["valid"] is True
        assert audit_res["checkpoints_verified"] >= 1

        rep = generate_incident_report(conn, incident_id=inc_id, actor_username="analyst", keys_dir=keys_dir, passphrase=pw)
        zip_bytes = build_report_zip_bytes(conn, rep["report_id"])
        rep_pub_der = bytes(
            conn.execute("SELECT public_der FROM signing_keys WHERE purpose = 'report'").fetchone()["public_der"]
        )
        src_keys = {
            r["id"]: bytes(r["public_der"])
            for r in conn.execute("SELECT id, public_der FROM signing_keys WHERE purpose = 'event'").fetchall()
        }

    # Valid report verifies and surfaces original quarantined event separately
    ok_res = verify_report_bundle(zip_bytes, rep_pub_der, trusted_source_keys=src_keys)
    assert ok_res["valid"] is True
    assert ok_res["verdict"] == "verified"
    assert len(ok_res["original_quarantined_events"]) == 1

    # Wrong signer key fails
    rogue_pub_der = MLDSA65PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    wrong_key_res = verify_report_bundle(zip_bytes, rogue_pub_der, trusted_source_keys=src_keys)
    assert wrong_key_res["valid"] is False
    assert wrong_key_res["verdict"] == "export_modified"

    # Tampered PDF inside ZIP fails
    tampered_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zin, zipfile.ZipFile(tampered_buf, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "report.pdf":
                data = data + b"\n%tampered"
            zout.writestr(item.filename, data)
    tampered_res = verify_report_bundle(tampered_buf.getvalue(), rep_pub_der, trusted_source_keys=src_keys)
    assert tampered_res["valid"] is False
    assert tampered_res["verdict"] == "export_modified"

    # Missing file fails
    missing_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zin, zipfile.ZipFile(missing_buf, "w") as zout:
        for item in zin.infolist():
            if item.filename != "report.pdf":
                zout.writestr(item.filename, zin.read(item.filename))
    missing_res = verify_report_bundle(missing_buf.getvalue(), rep_pub_der, trusted_source_keys=src_keys)
    assert missing_res["valid"] is False
    assert missing_res["verdict"] == "export_modified"


def test_benign_maintenance_dismissal_and_archive_cancels_pending(client: TestClient) -> None:
    login_as(client, "analyst")
    r_run = client.post("/api/v1/runs", json={"scenario": "benign_maintenance", "step_mode": True})
    assert r_run.status_code == 201
    rid = r_run.json()["id"]
    client.post(f"/api/v1/runs/{rid}/control", json={"action": "run_all"})
    snap = client.get(f"/api/v1/runs/{rid}/snapshot").json()
    inc_id = snap["incidents"][0]["id"]

    # Analyst proposes dismissal
    d_prop = client.post(
        f"/api/v1/incidents/{inc_id}/proposals",
        json={
            "kind": "dismissal",
            "actions": [],
            "justification": "Authorized off-hours maintenance under CHG-2026-441.",
        },
    )
    assert d_prop.status_code == 201
    apr_id = d_prop.json()["id"]

    # Reviewer approves dismissal -> incident becomes 'dismissed', zero resources changed
    login_as(client, "reviewer")
    d_app = client.post(
        f"/api/v1/approvals/{apr_id}/decision",
        json={
            "decision": "approve",
            "reason": "Verified change ticket CHG-2026-441; false positive.",
            "password": TEST_PASSWORDS["reviewer"],
            "expected_digest": d_prop.json()["digest"],
        },
    )
    assert d_app.status_code == 200
    assert d_app.json()["incident_status"] == "dismissed"
    assert d_app.json()["effects"] == []

    # Second run: archive cancels pending approvals transactionally
    login_as(client, "analyst")
    r2 = client.post("/api/v1/runs", json={"scenario": "original_chain", "step_mode": True}).json()["id"]
    client.post(f"/api/v1/runs/{r2}/control", json={"action": "run_all"})
    inc2 = client.get(f"/api/v1/runs/{r2}/snapshot").json()["incidents"][0]["id"]
    p2 = client.post(
        f"/api/v1/incidents/{inc2}/proposals",
        json={
            "kind": "containment",
            "actions": [{"action_id": "revoke_session", "target": "S501"}],
            "justification": "Test archive cancellation.",
        },
    ).json()["id"]
    arch = client.post(f"/api/v1/runs/{r2}/control", json={"action": "archive"})
    assert arch.status_code == 200
    assert arch.json()["cancelled_approvals"] == 1
    ap_state = client.get(f"/api/v1/approvals/{p2}").json()["state"]
    assert ap_state == "cancelled"

