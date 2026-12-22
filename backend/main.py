"""TraceProof FastAPI application: single-origin API, WebSocket stream, and static SPA."""

from __future__ import annotations

import asyncio
import base64
import json
import sqlite3
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import (
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import FileResponse, JSONResponse, Response as RawResponse
from fastapi.staticfiles import StaticFiles

from backend.audit import append_audit, create_audit_checkpoint, verify_audit_chain
from backend.auth import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    authenticate_user,
    check_loopback_host,
    check_same_origin,
    get_session_user,
    logout_session,
    seed_default_users,
    verify_csrf,
)
from backend.config import BASE_DIR, settings
from backend.correlation import build_episode_graph_and_score
from backend.crypto import (
    canonical_json_bytes,
    decode_strict_base64,
    encode_base64,
    get_crypto_health,
    provision_source_keys,
    sha3_256_hex,
    verify_with_public_der,
)
from backend.db import now_ms, read_tx, run_migrations, write_tx
from backend.ingestion import ingest_packet
from backend.lifecycle import (
    LifecycleError,
    cancel_approval,
    create_proposal,
    decide_approval,
    expire_pending_approvals,
    resolve_incident,
)
from backend.reports import (
    build_report_zip_bytes,
    generate_incident_report,
    verify_report_bundle,
)
from backend.scenarios import SCENARIO_CATALOG, THREAT_CATALOG, export_static_fixtures
from backend.schemas import (
    ApprovalDecisionRequest,
    CancelApprovalRequest,
    ControlRunRequest,
    CreateProposalRequest,
    CreateRunRequest,
    IncidentNoteRequest,
    IngestPacketRequest,
    InjectThreatRequest,
    LoginRequest,
    ResolveIncidentRequest,
)
from backend.simulator import (
    control_run,
    create_run,
    ensure_seed_metadata,
    inject_threat_into_run,
    pause_playing_runs_on_startup,
    tick_playing_runs,
)


def initialize_system(
    db_path: Path | None = None,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
    explicit_passwords: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Idempotent initialization: migrations, ML-DSA-65 keys, seeded metadata & users."""
    applied = run_migrations(db_path=db_path)
    health = get_crypto_health(force_refresh=True)
    if not health.available:
        return {"migrations_applied": applied, "crypto": health.__dict__, "created_users": {}}

    def _init(conn: sqlite3.Connection) -> dict[str, Any]:
        keys = provision_source_keys(conn, keys_dir=keys_dir, passphrase=passphrase)
        created_users = seed_default_users(conn, explicit_passwords=explicit_passwords)
        ensure_seed_metadata(conn)
        paused = pause_playing_runs_on_startup(conn)
        expire_pending_approvals(conn)
        runs_count = conn.execute("SELECT COUNT(*) AS c FROM runs").fetchone()["c"]
        default_run = None
        if int(runs_count) == 0:
            default_run = create_run(
                conn,
                scenario="clean_baseline",
                actor_username="system",
                keys_dir=keys_dir,
                passphrase=passphrase,
            )
        return {
            "migrations_applied": applied,
            "crypto": health.__dict__,
            "keys_count": len(keys),
            "created_users": created_users,
            "paused_on_startup": paused,
            "default_run": default_run,
        }

    with write_tx(db_path=db_path) as conn:
        return _init(conn)


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_system(
        db_path=getattr(app.state, "db_path", None),
        keys_dir=getattr(app.state, "keys_dir", None),
        passphrase=getattr(app.state, "passphrase", None),
    )
    stop_event = asyncio.Event()

    async def _ticker() -> None:
        while not stop_event.is_set():
            try:
                with write_tx(db_path=getattr(app.state, "db_path", None)) as conn:
                    tick_playing_runs(
                        conn,
                        keys_dir=getattr(app.state, "keys_dir", None),
                        passphrase=getattr(app.state, "passphrase", None),
                    )
            except Exception:
                pass
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=0.25)
            except asyncio.TimeoutError:
                pass

    task = asyncio.create_task(_ticker())
    try:
        yield
    finally:
        stop_event.set()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


def create_app(
    *,
    db_path: Path | None = None,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> FastAPI:
    app = FastAPI(
        title="TraceProof API",
        version="1.0.0",
        description="Local defensive incident investigation simulator with ML-DSA-65 verification.",
        lifespan=lifespan,
    )
    app.state.db_path = db_path
    app.state.keys_dir = keys_dir
    app.state.passphrase = passphrase

    @app.middleware("http")
    async def loopback_and_origin_guard(request: Request, call_next: Any) -> Response:
        host_hdr = request.headers.get("host")
        if host_hdr and not check_loopback_host(host_hdr):
            return JSONResponse(status_code=403, content={"detail": "Loopback access only"})
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request.headers.get("origin")
            if not check_same_origin(origin, host_hdr):
                return JSONResponse(status_code=403, content={"detail": "Cross-origin mutation rejected"})
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    def _db_path() -> Path | None:
        return getattr(app.state, "db_path", None)

    def _keys_dir() -> Path | None:
        return getattr(app.state, "keys_dir", None)

    def _passphrase() -> str | None:
        return getattr(app.state, "passphrase", None)

    def _require_user(request: Request, require_csrf: bool = False) -> dict[str, Any]:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        with read_tx(_db_path()) as conn:
            user = get_session_user(conn, token)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required")
        if require_csrf:
            csrf_hdr = request.headers.get("x-csrf-token")
            if not verify_csrf(user, csrf_hdr):
                raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")
        return user

    def _check_idempotency(
        conn: sqlite3.Connection,
        *,
        key: str | None,
        actor_id: str,
        method: str,
        path: str,
        req_body: Any,
    ) -> JSONResponse | None:
        if not key:
            return None
        req_sha = sha3_256_hex(canonical_json_bytes(req_body))
        row = conn.execute(
            "SELECT request_sha3, status_code, response_json FROM idempotency_keys WHERE key = ? AND actor_id = ? AND method = ? AND path = ?",
            (key, actor_id, method, path),
        ).fetchone()
        if not row:
            return None
        if row["request_sha3"] != req_sha:
            raise HTTPException(status_code=409, detail="Idempotency-Key reused with different request payload")
        return JSONResponse(status_code=int(row["status_code"]), content=json.loads(row["response_json"]))

    def _save_idempotency(
        conn: sqlite3.Connection,
        *,
        key: str | None,
        actor_id: str,
        method: str,
        path: str,
        req_body: Any,
        status_code: int,
        resp_body: Any,
    ) -> None:
        if not key:
            return
        req_sha = sha3_256_hex(canonical_json_bytes(req_body))
        conn.execute(
            """
            INSERT OR IGNORE INTO idempotency_keys(key, actor_id, method, path, request_sha3, status_code, response_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (key, actor_id, method, path, req_sha, status_code, canonical_json_bytes(resp_body).decode("utf-8"), now_ms()),
        )

    @app.get("/api/v1/health")
    def api_health() -> dict[str, Any]:
        health = get_crypto_health()
        with read_tx(_db_path()) as conn:
            mig_count = conn.execute("SELECT COUNT(*) AS c FROM schema_migrations").fetchone()["c"]
            key_count = conn.execute("SELECT COUNT(*) AS c FROM signing_keys").fetchone()["c"]
        return {
            "status": "ok" if health.available else "degraded",
            "simulation_banner": "SIMULATION • LOCAL DATA",
            "crypto": {
                "available": health.available,
                "algorithm": health.algorithm,
                "signature_bytes": health.signature_bytes,
                "reload_verified": health.reload_verified,
                "error": health.error,
            },
            "migrations_applied": int(mig_count),
            "pinned_keys": int(key_count),
        }

    @app.get("/api/v1/me")
    def api_me(request: Request) -> dict[str, Any]:
        user = _require_user(request, require_csrf=False)
        return {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
            "expires_at": user["expires_at"],
        }

    @app.get("/api/v1/auth/status")
    def api_auth_status(request: Request) -> dict[str, Any]:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        with read_tx(_db_path()) as conn:
            user = get_session_user(conn, token)
        if not user:
            return {"authenticated": False, "user": None}
        return {
            "authenticated": True,
            "user": {
                "id": user["id"],
                "username": user["username"],
                "role": user["role"],
                "expires_at": user["expires_at"],
            },
        }

    @app.post("/api/v1/auth/login")
    def api_login(body: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
        client_ip = request.client.host if request.client else "127.0.0.1"
        with write_tx(_db_path()) as conn:
            user_res, err, code = authenticate_user(
                conn, username=body.username, password=body.password, client_ip=client_ip
            )
        if not user_res:
            raise HTTPException(status_code=code, detail=err or "Login failed")

        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=user_res["session_token"],
            httponly=True,
            samesite="lax",
            secure=False,
            path="/",
        )
        response.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=user_res["csrf_token"],
            httponly=False,
            samesite="lax",
            secure=False,
            path="/",
        )
        return {
            "user": {
                "id": user_res["id"],
                "username": user_res["username"],
                "role": user_res["role"],
                "expires_at": user_res["expires_at"],
            },
            "csrf_token": user_res["csrf_token"],
        }

    @app.post("/api/v1/auth/logout")
    def api_logout(request: Request, response: Response) -> dict[str, Any]:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        if token:
            with read_tx(_db_path()) as conn:
                user = get_session_user(conn, token)
            if user:
                csrf_hdr = request.headers.get("x-csrf-token")
                if not verify_csrf(user, csrf_hdr):
                    raise HTTPException(status_code=403, detail="Invalid CSRF token")
            with write_tx(_db_path()) as conn:
                logout_session(conn, token)
        response.delete_cookie(SESSION_COOKIE_NAME, path="/")
        response.delete_cookie(CSRF_COOKIE_NAME, path="/")
        return {"logged_out": True}

    @app.get("/api/v1/scenarios")
    def api_scenarios(request: Request) -> dict[str, Any]:
        _require_user(request)
        return {"scenarios": SCENARIO_CATALOG}

    @app.get("/api/v1/threats")
    def api_threats(request: Request) -> dict[str, Any]:
        _require_user(request)
        return {"threats": THREAT_CATALOG}

    @app.post("/api/v1/runs/{run_id}/threats")
    def api_inject_threat(run_id: str, body: InjectThreatRequest, request: Request) -> dict[str, Any]:
        user = _require_user(request, require_csrf=True)
        try:
            with write_tx(_db_path()) as conn:
                return inject_threat_into_run(
                    conn,
                    run_id=run_id,
                    threat_id=body.threat_id,
                    actor_user=user,
                    session_ref=body.session_ref,
                    keys_dir=_keys_dir(),
                    passphrase=_passphrase(),
                )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/v1/runs")
    def api_list_runs(request: Request, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            rows = conn.execute(
                """
                SELECT r.*, s.auto_pause_at_review, s.include_background, s.step_mode,
                       (SELECT COUNT(*) FROM packets p WHERE p.run_id = r.id) AS packet_count,
                       (SELECT COUNT(*) FROM incidents i WHERE i.run_id = r.id) AS incident_count,
                       (SELECT COUNT(*) FROM approvals a WHERE a.run_id = r.id AND a.state = 'pending') AS pending_approvals
                FROM runs r
                LEFT JOIN simulation_scheduler s ON s.run_id = r.id
                ORDER BY r.created_at DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return {"runs": [dict(r) for r in rows]}

    @app.post("/api/v1/runs", status_code=201)
    def api_create_run(body: CreateRunRequest, request: Request) -> dict[str, Any]:
        user = _require_user(request, require_csrf=True)
        if user["role"] == "auditor":
            raise HTTPException(status_code=403, detail="Read-only auditor cannot create runs")
        try:
            with write_tx(_db_path()) as conn:
                run = create_run(
                    conn,
                    scenario=body.scenario,
                    seed=body.seed,
                    include_background=body.include_background,
                    step_mode=body.step_mode,
                    auto_pause_at_review=body.auto_pause_at_review,
                    actor_username=user["username"],
                    keys_dir=_keys_dir(),
                    passphrase=_passphrase(),
                )
            return run
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    def _build_run_snapshot(conn: sqlite3.Connection, run_id: str) -> dict[str, Any]:
        run = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        if not run:
            raise HTTPException(status_code=404, detail="Run not found")
        sched = conn.execute("SELECT * FROM simulation_scheduler WHERE run_id = ?", (run_id,)).fetchone()
        packets = conn.execute(
            "SELECT id, run_id, channel, key_hint, received_at, verdict, reason, length(raw) AS raw_bytes, length(signature) AS sig_bytes FROM packets WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
        events = conn.execute(
            "SELECT * FROM events WHERE run_id = ? ORDER BY event_ms ASC, seq ASC, id ASC",
            (run_id,),
        ).fetchall()
        findings = conn.execute(
            "SELECT * FROM findings WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
        incidents = conn.execute(
            "SELECT * FROM incidents WHERE run_id = ? ORDER BY risk DESC, created_at ASC",
            (run_id,),
        ).fetchall()
        resources = conn.execute(
            "SELECT * FROM resources WHERE run_id = ? ORDER BY target ASC",
            (run_id,),
        ).fetchall()
        approvals = conn.execute(
            """
            SELECT a.*, u.username AS proposer_name, v.username AS reviewer_name
            FROM approvals a
            JOIN users u ON u.id = a.proposer
            LEFT JOIN users v ON v.id = a.reviewer
            WHERE a.run_id = ?
            ORDER BY a.requested_at DESC
            """,
            (run_id,),
        ).fetchall()
        alerts = conn.execute(
            "SELECT * FROM alerts WHERE run_id = ? ORDER BY created_at DESC LIMIT 100",
            (run_id,),
        ).fetchall()
        gaps = conn.execute(
            "SELECT * FROM source_gaps WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
        streams = conn.execute(
            "SELECT * FROM streams WHERE run_id = ? ORDER BY source_id ASC",
            (run_id,),
        ).fetchall()
        archives = conn.execute(
            "SELECT id, source_id, seq, key_id, retrieved, created_at FROM archive_copies WHERE run_id = ?",
            (run_id,),
        ).fetchall()
        max_outbox = conn.execute(
            "SELECT COALESCE(MAX(id), 0) AS m FROM outbox WHERE run_id = ?",
            (run_id,),
        ).fetchone()["m"]

        counts_row = conn.execute(
            """
            SELECT
                COUNT(*) AS attempts,
                SUM(CASE WHEN verdict = 'accepted' THEN 1 ELSE 0 END) AS accepted,
                SUM(CASE WHEN verdict != 'accepted' THEN 1 ELSE 0 END) AS quarantined,
                SUM(CASE WHEN verdict = 'duplicate' THEN 1 ELSE 0 END) AS duplicates
            FROM packets WHERE run_id = ?
            """,
            (run_id,),
        ).fetchone()
        active_cases = sum(1 for i in incidents if i["status"] not in {"resolved", "dismissed"})
        pending_decisions = sum(1 for a in approvals if a["state"] == "pending")

        model_meta = conn.execute("SELECT * FROM model_metadata ORDER BY created_at DESC LIMIT 1").fetchone()
        det_settings = conn.execute("SELECT * FROM detector_settings WHERE id = 'default'").fetchone()

        return {
            "run": dict(run),
            "scheduler": dict(sched) if sched else None,
            "outbox_cursor": int(max_outbox),
            "metrics": {
                "attempts": int(counts_row["attempts"] or 0),
                "accepted": int(counts_row["accepted"] or 0),
                "quarantined": int(counts_row["quarantined"] or 0),
                "duplicates": int(counts_row["duplicates"] or 0),
                "active_cases": active_cases,
                "pending_decisions": pending_decisions,
            },
            "packets": [dict(p) for p in packets],
            "events": [
                {**dict(e), "details": json.loads(e["details_json"])}
                for e in events
            ],
            "findings": [
                {**dict(f), "reason": json.loads(f["reason_json"])}
                for f in findings
            ],
            "incidents": [
                {**dict(i), "factors": json.loads(i["factors_json"])}
                for i in incidents
            ],
            "resources": [dict(r) for r in resources],
            "approvals": [
                {**dict(a), "plan": json.loads(a["plan_json"])}
                for a in approvals
            ],
            "alerts": [dict(a) for a in alerts],
            "source_gaps": [dict(g) for g in gaps],
            "streams": [dict(s) for s in streams],
            "archive_copies": [dict(ar) for ar in archives],
            "model_metadata": {
                **dict(model_meta),
                "feature_names": json.loads(model_meta["feature_names_json"]),
                "feature_ranges": json.loads(model_meta["feature_ranges_json"]),
                "params": json.loads(model_meta["params_json"]),
            } if model_meta else None,
            "detector_settings": {
                **dict(det_settings),
                "risk_weights": json.loads(det_settings["risk_weights_json"]),
                "severity_thresholds": json.loads(det_settings["severity_thresholds_json"]),
            } if det_settings else None,
        }

    @app.get("/api/v1/runs/{run_id}/snapshot")
    def api_run_snapshot(run_id: str, request: Request) -> dict[str, Any]:
        _require_user(request)
        with write_tx(_db_path()) as conn:
            expire_pending_approvals(conn)
            return _build_run_snapshot(conn, run_id)

    @app.post("/api/v1/runs/{run_id}/control")
    def api_run_control(run_id: str, body: ControlRunRequest, request: Request) -> dict[str, Any]:
        user = _require_user(request, require_csrf=True)
        try:
            with write_tx(_db_path()) as conn:
                res = control_run(
                    conn,
                    run_id=run_id,
                    action=body.action,
                    actor_user=user,
                    speed=body.speed,
                    session_ref=body.session_ref,
                    incident_id=body.incident_id,
                    enabled=body.enabled,
                    keys_dir=_keys_dir(),
                    passphrase=_passphrase(),
                )
            return res
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except LifecycleError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/v1/ingest")
    def api_ingest_packet(body: IngestPacketRequest, request: Request) -> dict[str, Any]:
        user = _require_user(request, require_csrf=True)
        if user["role"] == "auditor":
            raise HTTPException(status_code=403, detail="Read-only auditor cannot ingest packets")
        try:
            raw_bytes = decode_strict_base64(body.raw_b64)
            sig_bytes = decode_strict_base64(body.signature_b64)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid strict base64 encoding: {exc}")

        try:
            with write_tx(_db_path()) as conn:
                run = conn.execute("SELECT id, state FROM runs WHERE id = ?", (body.run_id,)).fetchone()
                if not run:
                    raise HTTPException(status_code=404, detail="Run not found")
                if run["state"] == "archived":
                    raise HTTPException(status_code=409, detail="Cannot ingest into archived run")
                return ingest_packet(
                    conn,
                    run_id=body.run_id,
                    channel=body.channel,
                    key_hint=body.key_hint,
                    raw_bytes=raw_bytes,
                    signature_bytes=sig_bytes,
                )
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc))

    @app.get("/api/v1/runs/{run_id}/packets")
    def api_run_packets(
        run_id: str,
        request: Request,
        verdict: str | None = None,
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            if verdict:
                rows = conn.execute(
                    "SELECT id, run_id, channel, key_hint, received_at, verdict, reason, length(raw) AS raw_bytes, length(signature) AS sig_bytes FROM packets WHERE run_id = ? AND verdict = ? ORDER BY id DESC LIMIT ? OFFSET ?",
                    (run_id, verdict, limit, offset),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, run_id, channel, key_hint, received_at, verdict, reason, length(raw) AS raw_bytes, length(signature) AS sig_bytes FROM packets WHERE run_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
                    (run_id, limit, offset),
                ).fetchall()
        return {"packets": [dict(r) for r in rows]}

    @app.get("/api/v1/packets/{packet_id}")
    def api_packet_detail(packet_id: int, request: Request) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            pkt = conn.execute("SELECT * FROM packets WHERE id = ?", (packet_id,)).fetchone()
            if not pkt:
                raise HTTPException(status_code=404, detail="Packet not found")
            ev = conn.execute("SELECT * FROM events WHERE packet_id = ?", (packet_id,)).fetchone()
            key_row = None
            if pkt["key_hint"]:
                key_row = conn.execute(
                    "SELECT id, source_id, purpose, fingerprint, created_at, retired_at FROM signing_keys WHERE id = ? AND source_id = ?",
                    (pkt["key_hint"], pkt["channel"]),
                ).fetchone()

        raw_bytes = bytes(pkt["raw"])
        sig_bytes = bytes(pkt["signature"])
        raw_preview: str | None = None
        try:
            raw_preview = raw_bytes.decode("utf-8", errors="replace")
        except Exception:
            raw_preview = None

        return {
            "packet": {
                "id": int(pkt["id"]),
                "run_id": pkt["run_id"],
                "channel": pkt["channel"],
                "key_hint": pkt["key_hint"],
                "received_at": int(pkt["received_at"]),
                "verdict": pkt["verdict"],
                "reason": pkt["reason"],
                "raw_sha3": sha3_256_hex(raw_bytes),
                "raw_bytes": len(raw_bytes),
                "signature_bytes": len(sig_bytes),
                "unauthenticated_preview": raw_preview if pkt["verdict"] != "accepted" else None,
                "verified_payload": json.loads(raw_preview) if (pkt["verdict"] == "accepted" and raw_preview) else None,
                "raw_b64": encode_base64(raw_bytes),
                "signature_b64": encode_base64(sig_bytes),
            },
            "event": {**dict(ev), "details": json.loads(ev["details_json"])} if ev else None,
            "pinned_key": dict(key_row) if key_row else None,
        }

    @app.post("/api/v1/packets/{packet_id}/reverify")
    def api_reverify_packet(packet_id: int, request: Request) -> dict[str, Any]:
        """Read-only recomputation of ML-DSA-65 signature and SHA3-256 digest."""
        _require_user(request, require_csrf=True)
        with read_tx(_db_path()) as conn:
            pkt = conn.execute("SELECT * FROM packets WHERE id = ?", (packet_id,)).fetchone()
            if not pkt:
                raise HTTPException(status_code=404, detail="Packet not found")
            key_row = None
            if pkt["key_hint"]:
                key_row = conn.execute(
                    "SELECT id, source_id, purpose, public_der, fingerprint, retired_at FROM signing_keys WHERE id = ? AND source_id = ?",
                    (pkt["key_hint"], pkt["channel"]),
                ).fetchone()

        raw_bytes = bytes(pkt["raw"])
        sig_bytes = bytes(pkt["signature"])
        raw_sha3 = sha3_256_hex(raw_bytes)
        if not key_row:
            return {
                "packet_id": packet_id,
                "stored_verdict": pkt["verdict"],
                "signature_valid": False,
                "reason": "No pinned public key for packet channel/key_hint",
                "raw_sha3": raw_sha3,
                "signature_bytes": len(sig_bytes),
            }
        ok, elapsed_ms, err = verify_with_public_der(bytes(key_row["public_der"]), sig_bytes, raw_bytes)
        return {
            "packet_id": packet_id,
            "stored_verdict": pkt["verdict"],
            "signature_valid": ok,
            "verify_ms": elapsed_ms,
            "reason": err or "ML-DSA-65 signature valid over exact stored bytes",
            "key_fingerprint": key_row["fingerprint"],
            "raw_sha3": raw_sha3,
            "signature_bytes": len(sig_bytes),
        }

    @app.get("/api/v1/runs/{run_id}/events")
    def api_run_events(run_id: str, request: Request, limit: int = Query(200, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            rows = conn.execute(
                "SELECT * FROM events WHERE run_id = ? ORDER BY event_ms ASC, seq ASC, id ASC LIMIT ? OFFSET ?",
                (run_id, limit, offset),
            ).fetchall()
        return {"events": [{**dict(r), "details": json.loads(r["details_json"])} for r in rows]}

    @app.get("/api/v1/runs/{run_id}/findings")
    def api_run_findings(run_id: str, request: Request) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            rows = conn.execute("SELECT * FROM findings WHERE run_id = ? ORDER BY id ASC", (run_id,)).fetchall()
        return {"findings": [{**dict(r), "reason": json.loads(r["reason_json"])} for r in rows]}

    @app.get("/api/v1/runs/{run_id}/incidents")
    def api_run_incidents(run_id: str, request: Request) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            rows = conn.execute("SELECT * FROM incidents WHERE run_id = ? ORDER BY risk DESC", (run_id,)).fetchall()
        return {"incidents": [{**dict(r), "factors": json.loads(r["factors_json"])} for r in rows]}

    @app.get("/api/v1/runs/{run_id}/resources")
    def api_run_resources(run_id: str, request: Request) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            res = conn.execute("SELECT * FROM resources WHERE run_id = ? ORDER BY target ASC", (run_id,)).fetchall()
            hist = conn.execute("SELECT * FROM resource_history WHERE run_id = ? ORDER BY id DESC LIMIT 100", (run_id,)).fetchall()
        return {"resources": [dict(r) for r in res], "history": [dict(h) for h in hist]}

    @app.get("/api/v1/runs/{run_id}/alerts")
    def api_run_alerts(run_id: str, request: Request) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            rows = conn.execute("SELECT * FROM alerts WHERE run_id = ? ORDER BY created_at DESC", (run_id,)).fetchall()
        return {"alerts": [dict(r) for r in rows]}

    @app.get("/api/v1/runs/{run_id}/metrics")
    def api_run_metrics(run_id: str, request: Request) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            snap = _build_run_snapshot(conn, run_id)
        return snap["metrics"]

    @app.get("/api/v1/runs/{run_id}/audit")
    def api_run_audit(run_id: str, request: Request, limit: int = Query(200, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            rows = conn.execute(
                "SELECT * FROM audit WHERE run_id = ? OR run_id IS NULL ORDER BY id DESC LIMIT ? OFFSET ?",
                (run_id, limit, offset),
            ).fetchall()
        return {"audit": [{**dict(r), "body": json.loads(r["body_json"])} for r in rows]}

    @app.get("/api/v1/runs/{run_id}/outbox")
    def api_run_outbox(run_id: str, request: Request, after: int = Query(0, ge=0)) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            rows = conn.execute(
                "SELECT id, run_id, topic, payload_json, at_ms FROM outbox WHERE run_id = ? AND id > ? ORDER BY id ASC LIMIT 200",
                (run_id, after),
            ).fetchall()
        return {"messages": [{**dict(r), "payload": json.loads(r["payload_json"])} for r in rows]}

    @app.get("/api/v1/incidents/{incident_id}")
    def api_incident_detail(incident_id: str, request: Request) -> dict[str, Any]:
        _require_user(request)
        with write_tx(_db_path()) as conn:
            expire_pending_approvals(conn)
            inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not inc:
                raise HTTPException(status_code=404, detail="Incident not found")
            run_id = inc["run_id"]
            factors = json.loads(inc["factors_json"])
            _, actor, session_ref = inc["case_key"].split(":", 2)

            ep_events = conn.execute(
                "SELECT * FROM events WHERE run_id = ? AND actor = ? AND session_ref = ? ORDER BY event_ms ASC, seq ASC, id ASC",
                (run_id, actor, session_ref),
            ).fetchall()
            ev_dicts = [dict(e) for e in ep_events]

            finding_rows = conn.execute("SELECT * FROM findings WHERE run_id = ?", (run_id,)).fetchall()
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

            quarantined = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, channel, key_hint, verdict, reason, received_at FROM packets WHERE run_id = ? AND verdict != 'accepted'",
                    (run_id,),
                ).fetchall()
            ]
            open_gaps = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, source_id, seq_start, seq_end, status FROM source_gaps WHERE run_id = ? AND status = 'missing'",
                    (run_id,),
                ).fetchall()
            ]

            graph_res = build_episode_graph_and_score(
                ev_dicts,
                findings_by_event,
                open_gaps=open_gaps,
                quarantined_packets=quarantined,
            ) if ev_dicts else {"graph": {"nodes": [], "edges": []}}

            evidence_rows = conn.execute(
                """
                SELECT ev.relation, p.id AS packet_id, p.channel, p.key_hint, p.verdict, p.reason AS packet_reason, p.received_at,
                       length(p.signature) AS sig_bytes,
                       e.id AS event_id, e.seq, e.event_ms, e.actor, e.session_ref, e.host, e.asset, e.action, e.sha3
                FROM evidence ev
                JOIN packets p ON p.id = ev.packet_id
                LEFT JOIN events e ON e.packet_id = p.id
                WHERE ev.incident_id = ?
                ORDER BY COALESCE(e.event_ms, p.received_at) ASC, p.id ASC
                """,
                (incident_id,),
            ).fetchall()

            versions = conn.execute(
                "SELECT * FROM material_revisions WHERE incident_id = ? ORDER BY version DESC",
                (incident_id,),
            ).fetchall()
            notes = conn.execute(
                """
                SELECT n.*, u.username AS author_name, u.role AS author_role
                FROM incident_notes n JOIN users u ON u.id = n.author_id
                WHERE n.incident_id = ?
                ORDER BY n.created_at DESC
                """,
                (incident_id,),
            ).fetchall()
            approvals = conn.execute(
                """
                SELECT a.*, u.username AS proposer_name, v.username AS reviewer_name
                FROM approvals a
                JOIN users u ON u.id = a.proposer
                LEFT JOIN users v ON v.id = a.reviewer
                WHERE a.incident_id = ?
                ORDER BY a.requested_at DESC
                """,
                (incident_id,),
            ).fetchall()
            app_list = []
            for ap in approvals:
                effs = conn.execute(
                    "SELECT * FROM effects WHERE approval_id = ? ORDER BY ordinal ASC",
                    (ap["id"],),
                ).fetchall()
                app_list.append(
                    {
                        **dict(ap),
                        "plan": json.loads(ap["plan_json"]),
                        "effects": [
                            {**dict(ef), "before": json.loads(ef["before_json"]), "after": json.loads(ef["after_json"])}
                            for ef in effs
                        ],
                    }
                )
            reports = conn.execute(
                "SELECT id, incident_id, version, key_id, created_at FROM reports WHERE incident_id = ? ORDER BY created_at DESC",
                (incident_id,),
            ).fetchall()

        return {
            "incident": {**dict(inc), "factors": factors},
            "graph": graph_res["graph"],
            "timeline": [{**e, "details": json.loads(e["details_json"]), "findings": findings_by_event.get(int(e["id"]), [])} for e in ev_dicts],
            "evidence": [dict(r) for r in evidence_rows],
            "versions": [{**dict(v), "factors": json.loads(v["factors_json"])} for v in versions],
            "notes": [dict(n) for n in notes],
            "approvals": app_list,
            "reports": [dict(r) for r in reports],
        }

    @app.post("/api/v1/incidents/{incident_id}/notes")
    def api_add_note(incident_id: str, body: IncidentNoteRequest, request: Request) -> dict[str, Any]:
        user = _require_user(request, require_csrf=True)
        if user["role"] == "auditor":
            raise HTTPException(status_code=403, detail="Read-only auditor cannot add notes")
        with write_tx(_db_path()) as conn:
            inc = conn.execute("SELECT id, run_id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not inc:
                raise HTTPException(status_code=404, detail="Incident not found")
            ts = now_ms()
            nid = f"note-{uuid.uuid4().hex[:10]}"
            conn.execute(
                "INSERT INTO incident_notes(id, run_id, incident_id, author_id, kind, body, created_at) VALUES (?, ?, ?, ?, 'note', ?, ?)",
                (nid, inc["run_id"], incident_id, user["id"], body.body.strip(), ts),
            )
            append_audit(conn, run_id=inc["run_id"], actor=user["username"], verb="incident.note_added", object_id=incident_id, body={"note_id": nid}, at_ms=ts)
            return {"id": nid, "incident_id": incident_id, "created_at": ts}

    @app.post("/api/v1/incidents/{incident_id}/proposals", status_code=201)
    def api_create_proposal(
        incident_id: str,
        body: CreateProposalRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> Response:
        user = _require_user(request, require_csrf=True)
        req_dict = body.model_dump()
        try:
            with write_tx(_db_path()) as conn:
                cached = _check_idempotency(
                    conn,
                    key=idempotency_key,
                    actor_id=user["id"],
                    method="POST",
                    path=request.url.path,
                    req_body=req_dict,
                )
                if cached is not None:
                    return cached
                res = create_proposal(
                    conn,
                    actor_user=user,
                    incident_id=incident_id,
                    actions=[a.model_dump() for a in body.actions],
                    justification=body.justification,
                    kind=body.kind,
                )
                _save_idempotency(
                    conn,
                    key=idempotency_key,
                    actor_id=user["id"],
                    method="POST",
                    path=request.url.path,
                    req_body=req_dict,
                    status_code=201,
                    resp_body=res,
                )
                return JSONResponse(status_code=201, content=res)
        except LifecycleError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail)

    @app.post("/api/v1/incidents/{incident_id}/resolve")
    def api_resolve_incident(
        incident_id: str,
        body: ResolveIncidentRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> Response:
        user = _require_user(request, require_csrf=True)
        req_dict = body.model_dump()
        try:
            with write_tx(_db_path()) as conn:
                cached = _check_idempotency(
                    conn, key=idempotency_key, actor_id=user["id"], method="POST", path=request.url.path, req_body=req_dict
                )
                if cached is not None:
                    return cached
                res = resolve_incident(
                    conn,
                    actor_user=user,
                    incident_id=incident_id,
                    resolution_notes=body.resolution_notes,
                )
                _save_idempotency(
                    conn, key=idempotency_key, actor_id=user["id"], method="POST", path=request.url.path, req_body=req_dict, status_code=200, resp_body=res
                )
                return JSONResponse(status_code=200, content=res)
        except LifecycleError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail)

    @app.get("/api/v1/approvals")
    def api_list_approvals(request: Request, run_id: str | None = None, state: str | None = None) -> dict[str, Any]:
        _require_user(request)
        with write_tx(_db_path()) as conn:
            expire_pending_approvals(conn)
            q = """
                SELECT a.*, u.username AS proposer_name, v.username AS reviewer_name
                FROM approvals a
                JOIN users u ON u.id = a.proposer
                LEFT JOIN users v ON v.id = a.reviewer
                WHERE 1=1
            """
            params: list[Any] = []
            if run_id:
                q += " AND a.run_id = ?"
                params.append(run_id)
            if state:
                q += " AND a.state = ?"
                params.append(state)
            q += " ORDER BY a.requested_at DESC"
            rows = conn.execute(q, params).fetchall()
            out = []
            for r in rows:
                effs = conn.execute("SELECT * FROM effects WHERE approval_id = ? ORDER BY ordinal ASC", (r["id"],)).fetchall()
                out.append(
                    {
                        **dict(r),
                        "plan": json.loads(r["plan_json"]),
                        "effects": [
                            {**dict(ef), "before": json.loads(ef["before_json"]), "after": json.loads(ef["after_json"])}
                            for ef in effs
                        ],
                    }
                )
        return {"approvals": out}

    @app.get("/api/v1/approvals/{approval_id}")
    def api_get_approval(approval_id: str, request: Request) -> dict[str, Any]:
        _require_user(request)
        with write_tx(_db_path()) as conn:
            expire_pending_approvals(conn)
            r = conn.execute(
                """
                SELECT a.*, u.username AS proposer_name, v.username AS reviewer_name
                FROM approvals a
                JOIN users u ON u.id = a.proposer
                LEFT JOIN users v ON v.id = a.reviewer
                WHERE a.id = ?
                """,
                (approval_id,),
            ).fetchone()
            if not r:
                raise HTTPException(status_code=404, detail="Approval not found")
            effs = conn.execute("SELECT * FROM effects WHERE approval_id = ? ORDER BY ordinal ASC", (approval_id,)).fetchall()
            return {
                **dict(r),
                "plan": json.loads(r["plan_json"]),
                "effects": [
                    {**dict(ef), "before": json.loads(ef["before_json"]), "after": json.loads(ef["after_json"])}
                    for ef in effs
                ],
            }

    @app.post("/api/v1/approvals/{approval_id}/decision")
    def api_decide_approval(
        approval_id: str,
        body: ApprovalDecisionRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> Response:
        user = _require_user(request, require_csrf=True)
        # Never store raw password in idempotency hash
        req_dict = {
            "decision": body.decision,
            "reason": body.reason,
            "expected_digest": body.expected_digest,
        }
        try:
            with write_tx(_db_path()) as conn:
                cached = _check_idempotency(
                    conn, key=idempotency_key, actor_id=user["id"], method="POST", path=request.url.path, req_body=req_dict
                )
                if cached is not None:
                    return cached
                res = decide_approval(
                    conn,
                    reviewer_user=user,
                    approval_id=approval_id,
                    decision=body.decision,
                    reason=body.reason,
                    password=body.password,
                    expected_digest=body.expected_digest,
                )
                _save_idempotency(
                    conn, key=idempotency_key, actor_id=user["id"], method="POST", path=request.url.path, req_body=req_dict, status_code=200, resp_body=res
                )
                return JSONResponse(status_code=200, content=res)
        except LifecycleError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail)
        except Exception as exc:
            # Record separate failure alert on unexpected APPLY failure
            try:
                with write_tx(_db_path()) as err_conn:
                    err_conn.execute(
                        "INSERT INTO alerts(id, run_id, incident_id, severity, category, title, message, acknowledged, created_at) SELECT ?, run_id, incident_id, 'critical', 'approval_failure', 'Approval execution rolled back', ?, 0, ? FROM approvals WHERE id = ?",
                        (f"alt-{uuid.uuid4().hex[:10]}", str(exc), now_ms(), approval_id),
                    )
            except Exception:
                pass
            raise HTTPException(status_code=500, detail=f"Decision transaction failed and rolled back: {exc}")

    @app.post("/api/v1/approvals/{approval_id}/cancel")
    def api_cancel_approval(approval_id: str, body: CancelApprovalRequest, request: Request) -> dict[str, Any]:
        user = _require_user(request, require_csrf=True)
        try:
            with write_tx(_db_path()) as conn:
                return cancel_approval(conn, actor_user=user, approval_id=approval_id, reason=body.reason)
        except LifecycleError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail)

    @app.post("/api/v1/incidents/{incident_id}/reports", status_code=201)
    def api_export_report(incident_id: str, request: Request) -> dict[str, Any]:
        user = _require_user(request, require_csrf=True)
        if user["role"] == "auditor":
            raise HTTPException(status_code=403, detail="Read-only auditor cannot generate new reports")
        try:
            with write_tx(_db_path()) as conn:
                return generate_incident_report(
                    conn,
                    incident_id=incident_id,
                    actor_username=user["username"],
                    keys_dir=_keys_dir(),
                    passphrase=_passphrase(),
                )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.get("/api/v1/reports/{report_id}/download")
    def api_download_report(report_id: str, request: Request) -> RawResponse:
        _require_user(request)
        try:
            with read_tx(_db_path()) as conn:
                zip_bytes = build_report_zip_bytes(conn, report_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        return RawResponse(
            content=zip_bytes,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{report_id}.zip"'},
        )

    @app.get("/api/v1/trust-keys")
    def api_trust_keys(request: Request) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            rows = conn.execute(
                "SELECT id, source_id, purpose, public_der, fingerprint, created_at, retired_at FROM signing_keys ORDER BY source_id ASC"
            ).fetchall()
        return {
            "keys": [
                {
                    "key_id": r["id"],
                    "source_id": r["source_id"],
                    "purpose": r["purpose"],
                    "fingerprint": r["fingerprint"],
                    "public_der_b64": encode_base64(bytes(r["public_der"])),
                    "created_at": int(r["created_at"]),
                    "retired_at": r["retired_at"],
                }
                for r in rows
            ]
        }

    @app.post("/api/v1/reports/verify")
    async def api_verify_report(
        request: Request,
        bundle: UploadFile = File(...),
        trusted_public_key_b64: str | None = Form(default=None),
    ) -> dict[str, Any]:
        _require_user(request, require_csrf=True)
        zip_bytes = await bundle.read(settings.max_upload_bytes + 1)
        if len(zip_bytes) > settings.max_upload_bytes:
            raise HTTPException(status_code=413, detail="Uploaded report bundle exceeds maximum allowed size")

        if not trusted_public_key_b64:
            raise HTTPException(
                status_code=400,
                detail="An independently supplied trusted_public_key_b64 is required; bundled keys are never auto-trusted",
            )
        try:
            trusted_der = base64.b64decode(trusted_public_key_b64.strip().encode("ascii"), validate=True)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid trusted_public_key_b64: {exc}")

        with read_tx(_db_path()) as conn:
            rows = conn.execute("SELECT id, public_der FROM signing_keys WHERE purpose = 'event'").fetchall()
            source_keys = {r["id"]: bytes(r["public_der"]) for r in rows}

        return verify_report_bundle(zip_bytes, trusted_der, trusted_source_keys=source_keys)

    @app.get("/api/v1/audit/verify")
    def api_verify_audit(request: Request) -> dict[str, Any]:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            return verify_audit_chain(conn)

    @app.post("/api/v1/audit/checkpoints", status_code=201)
    def api_create_checkpoint(request: Request) -> dict[str, Any]:
        user = _require_user(request, require_csrf=True)
        if user["role"] == "auditor":
            raise HTTPException(status_code=403, detail="Read-only auditor cannot create checkpoints")
        with write_tx(_db_path()) as conn:
            return create_audit_checkpoint(
                conn,
                keys_dir=_keys_dir(),
                passphrase=_passphrase(),
                actor=user["username"],
            )

    @app.get("/api/v1/audit/checkpoints/{checkpoint_id}/download")
    def api_download_checkpoint(checkpoint_id: str, request: Request) -> RawResponse:
        _require_user(request)
        with read_tx(_db_path()) as conn:
            cp = conn.execute(
                """
                SELECT c.*, k.public_der, k.fingerprint
                FROM checkpoint_records c JOIN signing_keys k ON k.id = c.key_id
                WHERE c.id = ?
                """,
                (checkpoint_id,),
            ).fetchone()
            if not cp:
                raise HTTPException(status_code=404, detail="Checkpoint not found")
        payload = canonical_json_bytes(
            {
                "checkpoint_id": cp["id"],
                "manifest": json.loads(cp["manifest_json"]),
                "signature_b64": encode_base64(bytes(cp["signature"])),
                "public_der_b64": encode_base64(bytes(cp["public_der"])),
                "key_fingerprint": cp["fingerprint"],
            }
        )
        return RawResponse(
            content=payload,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{checkpoint_id}.checkpoint.json"'},
        )

    @app.get("/api/v1/compare")
    def api_compare_runs(request: Request, left_run_id: str, right_run_id: str) -> dict[str, Any]:
        """Side-by-side comparison of two independently executed runs."""
        _require_user(request)
        if left_run_id == right_run_id:
            raise HTTPException(status_code=400, detail="Select two distinct runs for side-by-side comparison")
        with read_tx(_db_path()) as conn:
            left = _build_run_snapshot(conn, left_run_id)
            right = _build_run_snapshot(conn, right_run_id)
        return {"left": left, "right": right}

    @app.websocket("/ws/runs/{run_id}")
    async def ws_run_stream(websocket: WebSocket, run_id: str, after: int = Query(0, ge=0)) -> None:
        origin = websocket.headers.get("origin")
        host_hdr = websocket.headers.get("host")
        if not check_loopback_host(host_hdr) or not check_same_origin(origin, host_hdr):
            await websocket.close(code=4003)
            return

        token = websocket.cookies.get(SESSION_COOKIE_NAME)
        with read_tx(_db_path()) as conn:
            user = get_session_user(conn, token)
            run = conn.execute("SELECT id FROM runs WHERE id = ?", (run_id,)).fetchone()
        if not user or not run:
            await websocket.close(code=4001)
            return

        await websocket.accept()
        cursor = after
        try:
            while True:
                with read_tx(_db_path()) as conn:
                    rows = conn.execute(
                        "SELECT id, topic, payload_json, at_ms FROM outbox WHERE run_id = ? AND id > ? ORDER BY id ASC LIMIT 50",
                        (run_id, cursor),
                    ).fetchall()
                for r in rows:
                    cursor = int(r["id"])
                    await websocket.send_json(
                        {
                            "id": cursor,
                            "run_id": run_id,
                            "topic": r["topic"],
                            "payload": json.loads(r["payload_json"]),
                            "at_ms": int(r["at_ms"]),
                        }
                    )
                await asyncio.sleep(0.35)
        except WebSocketDisconnect:
            return
        except Exception:
            try:
                await websocket.close()
            except Exception:
                pass

    # Serve built Vite React frontend from the single FastAPI origin when available
    dist_dir = BASE_DIR / "frontend" / "dist"
    if dist_dir.exists() and (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str) -> Response:
            if full_path.startswith("api/") or full_path.startswith("ws/"):
                raise HTTPException(status_code=404, detail="Not found")
            candidate = (dist_dir / full_path).resolve()
            if full_path and candidate.is_file() and str(candidate).startswith(str(dist_dir.resolve())):
                return FileResponse(str(candidate))
            return FileResponse(str(dist_dir / "index.html"))

    return app


app = create_app()
