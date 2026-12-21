"""Append-only SHA3-256 audit log chain and ML-DSA-65 signed checkpoints."""

from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from backend.crypto import (
    canonical_json_bytes,
    encode_base64,
    key_id_for_source,
    sha3_256_hex,
    sign_with_key,
    verify_with_public_der,
)
from backend.db import now_ms

GENESIS_LABEL = "TRACEPROOF_AUDIT_GENESIS_V1"
GENESIS_HASH = sha3_256_hex(GENESIS_LABEL.encode("utf-8"))


def compute_audit_entry_hash(
    *,
    run_id: str | None,
    actor: str,
    verb: str,
    object_id: str,
    at_ms: int,
    body_json: str,
    prev_hash: str,
) -> str:
    payload = canonical_json_bytes(
        {
            "run_id": run_id,
            "actor": actor,
            "verb": verb,
            "object_id": object_id,
            "at_ms": at_ms,
            "body_json": body_json,
            "prev_hash": prev_hash,
        }
    )
    return sha3_256_hex(payload)


def append_audit(
    conn: sqlite3.Connection,
    *,
    run_id: str | None,
    actor: str,
    verb: str,
    object_id: str,
    body: dict[str, Any],
    at_ms: int | None = None,
) -> dict[str, Any]:
    """Append a single tamper-evident record inside an active write transaction."""
    ts = at_ms if at_ms is not None else now_ms()
    body_json = canonical_json_bytes(body).decode("utf-8")
    row = conn.execute("SELECT entry_hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = row["entry_hash"] if row else GENESIS_HASH
    entry_hash = compute_audit_entry_hash(
        run_id=run_id,
        actor=actor,
        verb=verb,
        object_id=object_id,
        at_ms=ts,
        body_json=body_json,
        prev_hash=prev_hash,
    )
    cur = conn.execute(
        """
        INSERT INTO audit(run_id, actor, verb, object_id, at_ms, body_json, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (run_id, actor, verb, object_id, ts, body_json, prev_hash, entry_hash),
    )
    return {
        "id": cur.lastrowid,
        "run_id": run_id,
        "actor": actor,
        "verb": verb,
        "object_id": object_id,
        "at_ms": ts,
        "body": body,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }


def create_audit_checkpoint(
    conn: sqlite3.Connection,
    *,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
    actor: str = "system",
) -> dict[str, Any]:
    """Sign the current audit head using the dedicated checkpoint ML-DSA-65 key."""
    rows = conn.execute("SELECT id, entry_hash FROM audit ORDER BY id ASC").fetchall()
    if not rows:
        from_id = 0
        to_id = 0
        head_hash = GENESIS_HASH
    else:
        last_cp = conn.execute(
            "SELECT to_audit_id FROM checkpoint_records ORDER BY created_at DESC, rowid DESC LIMIT 1"
        ).fetchone()
        from_id = (int(last_cp["to_audit_id"]) + 1) if last_cp else int(rows[0]["id"])
        if from_id > int(rows[-1]["id"]):
            from_id = int(rows[0]["id"])
        to_id = int(rows[-1]["id"])
        head_hash = rows[-1]["entry_hash"]

    key_id = key_id_for_source("checkpoint-signer")
    key_row = conn.execute(
        "SELECT id, purpose, fingerprint, public_der FROM signing_keys WHERE id = ? AND purpose = 'checkpoint'",
        (key_id,),
    ).fetchone()
    if not key_row:
        raise RuntimeError("Checkpoint signing key is not provisioned")

    ts = now_ms()
    cp_id = f"cp-{uuid.uuid4().hex[:12]}"
    manifest = {
        "checkpoint_id": cp_id,
        "genesis_hash": GENESIS_HASH,
        "from_audit_id": from_id,
        "to_audit_id": to_id,
        "entry_count": len(rows),
        "head_hash": head_hash,
        "key_id": key_id,
        "key_fingerprint": key_row["fingerprint"],
        "created_at": ts,
    }
    manifest_bytes = canonical_json_bytes(manifest)
    sig = sign_with_key(key_id, manifest_bytes, keys_dir=keys_dir, passphrase=passphrase)

    conn.execute(
        """
        INSERT INTO checkpoint_records(id, from_audit_id, to_audit_id, head_hash, key_id, signature, manifest_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (cp_id, from_id, to_id, head_hash, key_id, sig, manifest_bytes.decode("utf-8"), ts),
    )

    return {
        "checkpoint_id": cp_id,
        "manifest": manifest,
        "signature_b64": encode_base64(sig),
        "signature_bytes": len(sig),
        "public_der_b64": encode_base64(bytes(key_row["public_der"])),
    }


def verify_audit_chain(
    conn: sqlite3.Connection,
    previous_known_checkpoint: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify full SHA3-256 audit chain order and all signed checkpoints."""
    rows = conn.execute(
        "SELECT id, run_id, actor, verb, object_id, at_ms, body_json, prev_hash, entry_hash FROM audit ORDER BY id ASC"
    ).fetchall()

    errors: list[str] = []
    expected_prev = GENESIS_HASH
    id_to_hash: dict[int, str] = {}

    for row in rows:
        if row["prev_hash"] != expected_prev:
            errors.append(
                f"Audit id={row['id']} prev_hash mismatch: expected {expected_prev[:12]}..., got {row['prev_hash'][:12]}..."
            )
        recomputed = compute_audit_entry_hash(
            run_id=row["run_id"],
            actor=row["actor"],
            verb=row["verb"],
            object_id=row["object_id"],
            at_ms=int(row["at_ms"]),
            body_json=row["body_json"],
            prev_hash=row["prev_hash"],
        )
        if recomputed != row["entry_hash"]:
            errors.append(
                f"Audit id={row['id']} entry_hash mismatch: recomputed {recomputed[:12]}... != stored {row['entry_hash'][:12]}..."
            )
        id_to_hash[int(row["id"])] = row["entry_hash"]
        expected_prev = row["entry_hash"]

    checkpoints = conn.execute(
        """
        SELECT c.id, c.from_audit_id, c.to_audit_id, c.head_hash, c.key_id, c.signature, c.manifest_json, c.created_at,
               k.public_der, k.purpose, k.fingerprint
        FROM checkpoint_records c
        JOIN signing_keys k ON k.id = c.key_id
        ORDER BY c.created_at ASC, c.rowid ASC
        """
    ).fetchall()

    cp_results: list[dict[str, Any]] = []
    for cp in checkpoints:
        cp_ok = True
        cp_err: str | None = None
        if cp["purpose"] != "checkpoint":
            cp_ok = False
            cp_err = f"Key {cp['key_id']} purpose is {cp['purpose']}, expected checkpoint"
        else:
            valid, _, err = verify_with_public_der(
                bytes(cp["public_der"]),
                bytes(cp["signature"]),
                cp["manifest_json"].encode("utf-8"),
            )
            if not valid:
                cp_ok = False
                cp_err = err or "Checkpoint signature invalid"
            else:
                to_id = int(cp["to_audit_id"])
                if to_id > 0:
                    actual_hash = id_to_hash.get(to_id)
                    if actual_hash != cp["head_hash"]:
                        cp_ok = False
                        cp_err = f"Checkpoint head_hash mismatch at audit id {to_id} (possible truncation/rewrite)"
        if not cp_ok and cp_err:
            errors.append(f"Checkpoint {cp['id']}: {cp_err}")
        cp_results.append(
            {
                "id": cp["id"],
                "from_audit_id": cp["from_audit_id"],
                "to_audit_id": cp["to_audit_id"],
                "head_hash": cp["head_hash"],
                "key_id": cp["key_id"],
                "key_fingerprint": cp["fingerprint"],
                "valid": cp_ok,
                "error": cp_err,
                "created_at": cp["created_at"],
            }
        )

    if previous_known_checkpoint is not None:
        known_to = int(previous_known_checkpoint.get("to_audit_id", 0))
        known_head = previous_known_checkpoint.get("head_hash")
        if known_to > 0 and id_to_hash.get(known_to) != known_head:
            errors.append(
                f"Previously known checkpoint mismatch at audit id {known_to}: expected {known_head}, found {id_to_hash.get(known_to)}"
            )

    return {
        "valid": len(errors) == 0,
        "genesis_label": GENESIS_LABEL,
        "genesis_hash": GENESIS_HASH,
        "total_entries": len(rows),
        "head_hash": expected_prev,
        "checkpoints_verified": len(cp_results),
        "checkpoints": cp_results,
        "errors": errors,
        "trust_limitation": (
            "Local SQLite triggers and SHA3-256 chains detect application-level edits, "
            "but cannot alone prevent a privileged host administrator from truncating or rewriting the database file; "
            "external signed checkpoints mitigate silent history rewriting."
        ),
    }
