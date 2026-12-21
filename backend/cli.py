"""TraceProof CLI for setup, doctor, demo, new-run, offline report verification, and audit verification."""

from __future__ import annotations

import argparse
import base64
import json
import os
import stat
import sys
from pathlib import Path

from backend.audit import verify_audit_chain
from backend.config import settings
from backend.crypto import encode_base64, get_crypto_health, key_id_for_source
from backend.db import read_tx, write_tx
from backend.main import initialize_system
from backend.ml import get_baseline_model
from backend.reports import verify_report_bundle
from backend.scenarios import SCENARIO_IDS, export_static_fixtures
from backend.simulator import create_run


def _credentials_file() -> Path:
    return settings.runtime_dir / "local_credentials.json"


def _export_trust_store_file() -> Path:
    out_path = settings.runtime_dir / "trusted_report_pubkey.json"
    with read_tx() as conn:
        rows = conn.execute("SELECT id, source_id, purpose, public_der, fingerprint FROM signing_keys").fetchall()
    payload = {
        "note": "Independently provisioned public keys for offline verification (no private keys).",
        "keys": {
            r["id"]: {
                "source_id": r["source_id"],
                "purpose": r["purpose"],
                "fingerprint": r["fingerprint"],
                "public_der_b64": encode_base64(bytes(r["public_der"])),
            }
            for r in rows
        },
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out_path


def cmd_setup(_args: argparse.Namespace) -> int:
    export_static_fixtures()
    res = initialize_system()
    if not res["crypto"]["available"]:
        print(f"ERROR: ML-DSA-65 crypto unavailable: {res['crypto']['error']}", file=sys.stderr)
        return 1

    creds_path = _credentials_file()
    created = res.get("created_users") or {}
    if created:
        creds_path.parent.mkdir(parents=True, exist_ok=True)
        creds_path.write_text(json.dumps(created, indent=2), encoding="utf-8")
        try:
            os.chmod(creds_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        print("=== TraceProof Local Demo Credentials (Generated Once) ===")
        for uname, info in created.items():
            print(f"  {info['role']:10s}  username={uname}  password={info['password']}")
        print(f"Saved privately to: {creds_path}")
    else:
        print("Existing users preserved (no passwords rotated).")
        if creds_path.exists():
            print(f"Stored local demo credentials file: {creds_path}")

    trust_path = _export_trust_store_file()
    print(f"Migrations applied now: {res['migrations_applied'] or ['none (already up to date)']}")
    print(f"ML-DSA-65 smoke test: OK (signature={res['crypto']['signature_bytes']} bytes, reload verified)")
    print(f"Public trust store exported: {trust_path}")
    return 0


def cmd_doctor(_args: argparse.Namespace) -> int:
    print("TraceProof Environment Doctor")
    print(f"  Python: {sys.version.split()[0]}")
    health = get_crypto_health(force_refresh=True)
    print(
        f"  ML-DSA-65: {'OK' if health.available else 'UNAVAILABLE'} "
        f"(sig_bytes={health.signature_bytes}, reload={health.reload_verified})"
    )
    if not health.available:
        print(f"  Crypto Error: {health.error}", file=sys.stderr)
        return 1

    m = get_baseline_model()
    s_bad = m.score_login(12, 2, 6)
    s_good = m.score_login(0, 13, 1)
    print(
        f"  IsolationForest: OK (outlier [12,2,6]={s_bad.decision_score}, inlier [0,13,1]={s_good.decision_score})"
    )
    if not (s_bad.is_outlier and not s_good.is_outlier):
        print("  ERROR: IsolationForest baseline check failed", file=sys.stderr)
        return 1

    if settings.db_path.exists():
        with read_tx() as conn:
            audit_res = verify_audit_chain(conn)
            keys_cnt = conn.execute("SELECT COUNT(*) AS c FROM signing_keys").fetchone()["c"]
            runs_cnt = conn.execute("SELECT COUNT(*) AS c FROM runs").fetchone()["c"]
        print(f"  SQLite DB: {settings.db_path} (runs={runs_cnt}, keys={keys_cnt})")
        print(f"  Audit chain: {'VALID' if audit_res['valid'] else 'INVALID'} ({audit_res['total_entries']} entries)")
        if not audit_res["valid"]:
            print(f"  Audit errors: {audit_res['errors']}", file=sys.stderr)
            return 1
    else:
        print(f"  SQLite DB: not initialized yet ({settings.db_path}) — run 'setup'")
    return 0


def cmd_new_run(args: argparse.Namespace) -> int:
    initialize_system()
    if args.scenario not in SCENARIO_IDS:
        print(f"ERROR: Unknown scenario '{args.scenario}'. Valid: {sorted(SCENARIO_IDS)}", file=sys.stderr)
        return 1
    with write_tx() as conn:
        run = create_run(
            conn,
            scenario=args.scenario,
            seed=args.seed,
            step_mode=args.step_mode,
            actor_username="cli",
        )
    print(json.dumps(run, indent=2))
    return 0


def _load_trusted_keys(trust_path: Path) -> tuple[bytes, dict[str, bytes]]:
    raw = trust_path.read_bytes()
    # Support raw DER bytes or JSON trust store
    if trust_path.suffix.lower() == ".der":
        return raw, {}
    data = json.loads(raw.decode("utf-8"))
    if "keys" in data and isinstance(data["keys"], dict):
        keys_dict = data["keys"]
        rep_id = key_id_for_source("report-signer")
        rep_entry = keys_dict.get(rep_id)
        if not rep_entry:
            for k in keys_dict.values():
                if k.get("purpose") == "report":
                    rep_entry = k
                    break
        if not rep_entry:
            raise ValueError("No report signing key found in trust store JSON")
        rep_der = base64.b64decode(rep_entry["public_der_b64"])
        src_keys = {
            kid: base64.b64decode(kinfo["public_der_b64"])
            for kid, kinfo in keys_dict.items()
            if kinfo.get("purpose") == "event"
        }
        return rep_der, src_keys
    if "public_der_b64" in data:
        return base64.b64decode(data["public_der_b64"]), {}
    raise ValueError("Unrecognized trust file format")


def cmd_verify_report(args: argparse.Namespace) -> int:
    report_path = Path(args.report)
    trust_path = Path(args.trust)
    if not report_path.exists():
        print(f"ERROR: Report file not found: {report_path}", file=sys.stderr)
        return 1
    if not trust_path.exists():
        print(f"ERROR: Trust file not found: {trust_path}", file=sys.stderr)
        return 1

    try:
        rep_der, src_keys = _load_trusted_keys(trust_path)
    except Exception as exc:
        print(f"ERROR loading trusted public key: {exc}", file=sys.stderr)
        return 1

    res = verify_report_bundle(report_path.read_bytes(), rep_der, trusted_source_keys=src_keys)
    print(json.dumps(res, indent=2))
    return 0 if res["valid"] else 2


def cmd_verify_audit(args: argparse.Namespace) -> int:
    db_p = Path(args.db) if args.db else settings.db_path
    if not db_p.exists():
        print(f"ERROR: DB not found: {db_p}", file=sys.stderr)
        return 1
    prev_cp = None
    if args.checkpoint:
        cp_data = json.loads(Path(args.checkpoint).read_text(encoding="utf-8"))
        prev_cp = cp_data.get("manifest", cp_data)
    with read_tx(db_p) as conn:
        res = verify_audit_chain(conn, previous_known_checkpoint=prev_cp)
    print(json.dumps(res, indent=2))
    return 0 if res["valid"] else 2


def cmd_print_demo_info(_args: argparse.Namespace) -> int:
    creds_path = _credentials_file()
    print("\n============================================================")
    print("  TraceProof Local Defensive Incident Simulator")
    print("  SIMULATION • LOCAL DATA  |  http://127.0.0.1:8000")
    print("============================================================")
    if creds_path.exists():
        creds = json.loads(creds_path.read_text(encoding="utf-8"))
        print("  Sign-in accounts (use normal window for analyst, private window for reviewer):")
        for uname, info in creds.items():
            print(f"    - {info['role']:10s} username: {uname:10s} password: {info['password']}")
    else:
        print("  Run setup first to generate local demo credentials.")
    print("============================================================\n")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="traceproof-cli", description="TraceProof management CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("setup", help="Migrate DB, provision ML-DSA-65 keys, and seed default accounts")
    sub.add_parser("doctor", help="Run environment, ML-DSA-65, IsolationForest, and audit checks")
    sub.add_parser("demo-info", help="Print local URL and sign-in instructions")

    p_run = sub.add_parser("new-run", help="Create a new isolated simulation run without deleting history")
    p_run.add_argument("--scenario", default="original_chain", help="Scenario ID")
    p_run.add_argument("--seed", type=int, default=42)
    p_run.add_argument("--step-mode", action="store_true", help="Disable background stream for exact counts")

    p_ver = sub.add_parser("verify-report", help="Offline verification of exported report ZIP against trust key")
    p_ver.add_argument("--report", required=True, help="Path to exported report .zip")
    p_ver.add_argument("--trust", required=True, help="Path to independent trusted public key (.json or .der)")

    p_aud = sub.add_parser("verify-audit", help="Verify append-only SHA3-256 audit chain and checkpoints")
    p_aud.add_argument("--db", default=None, help="Optional SQLite DB path")
    p_aud.add_argument("--checkpoint", default=None, help="Optional previous known checkpoint JSON")

    args = parser.parse_args()
    handlers = {
        "setup": cmd_setup,
        "doctor": cmd_doctor,
        "demo-info": cmd_print_demo_info,
        "new-run": cmd_new_run,
        "verify-report": cmd_verify_report,
        "verify-audit": cmd_verify_audit,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
