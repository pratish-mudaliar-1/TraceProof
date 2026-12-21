"""Signed PDF + canonical manifest + evidence bundle export and independent verifier."""

from __future__ import annotations

import io
import json
import sqlite3
import stat
import uuid
import zipfile
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.audit import append_audit
from backend.config import settings
from backend.crypto import (
    canonical_json_bytes,
    encode_base64,
    key_id_for_source,
    sha3_256_hex,
    sign_with_key,
    verify_with_public_der,
)
from backend.db import now_ms

ALLOWED_BUNDLE_TOP_FILES = {"report.pdf", "manifest.json", "manifest.sig"}
MAX_BUNDLE_FILES = 128
MAX_UNCOMPRESSED_BYTES = 20 * 1024 * 1024


def _build_pdf_bytes(report_data: dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=LETTER,
        leftMargin=44,
        rightMargin=44,
        topMargin=54,
        bottomMargin=44,
        title=f"TraceProof Incident Report {report_data['incident']['id']}",
    )
    styles = getSampleStyleSheet()
    story: list[Any] = []

    def draw_header_footer(canvas_obj: Any, doc_obj: Any) -> None:
        canvas_obj.saveState()
        canvas_obj.setFillColor(colors.HexColor("#ED1B76"))
        canvas_obj.setFont("Helvetica-Bold", 8)
        canvas_obj.drawString(44, LETTER[1] - 28, "SIMULATION • LOCAL DATA  |  TRACEPROOF INCIDENT INVESTIGATION REPORT")
        canvas_obj.setFillColor(colors.HexColor("#555555"))
        canvas_obj.setFont("Helvetica", 8)
        canvas_obj.drawRightString(LETTER[0] - 44, 24, f"Report {report_data['report_id']}  •  Page {doc_obj.page}")
        canvas_obj.restoreState()

    inc = report_data["incident"]
    factors = inc["factors"]

    story.append(Paragraph("<b>TraceProof Incident Investigation Report</b>", styles["Title"]))
    story.append(Paragraph("<b>SIMULATION • LOCAL DATA</b> — Generated from local SQLite simulation evidence", styles["Normal"]))
    story.append(Spacer(1, 10))

    meta_rows = [
        ["Report ID", report_data["report_id"], "Incident ID", inc["id"]],
        ["Run ID", inc["run_id"], "Scenario", report_data["run"]["scenario"]],
        ["Status", inc["status"], "Case Version", str(inc["version"])],
        ["Risk Score", f"{inc['risk']} ({factors.get('severity', '').upper()})", "Evidence State", inc["evidence_state"]],
        ["Report Key ID", report_data["key_id"], "Key Fingerprint", report_data["key_fingerprint"]],
    ]
    t_meta = Table(meta_rows, colWidths=[85, 175, 95, 165])
    t_meta.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EFEFEF")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#EFEFEF")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(t_meta)
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>1. Risk Policy Formula & Rationale</b>", styles["Heading2"]))
    story.append(
        Paragraph(
            f"Formula: {factors.get('formula')} — {factors.get('disclaimer')}",
            styles["Normal"],
        )
    )
    inputs = factors.get("inputs", {})
    risk_rows = [["Factor", "Value", "Weight", "Contribution", "Reason"]]
    for k in ("A", "C", "I", "S"):
        item = inputs.get(k, {})
        risk_rows.append(
            [
                k,
                str(item.get("value", 0)),
                str(item.get("weight", 0)),
                str(item.get("contribution", 0)),
                str(item.get("reason", "")),
            ]
        )
    t_risk = Table(risk_rows, colWidths=[45, 45, 45, 65, 320])
    t_risk.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1A1A20")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(t_risk)
    story.append(Spacer(1, 10))

    missing = factors.get("missing_stages", [])
    if missing:
        story.append(Paragraph(f"<b>Missing / Unverified Stages:</b> {', '.join(missing)}", styles["Normal"]))
    if report_data["quarantined_warnings"]:
        story.append(Paragraph(f"<b>Quarantined Integrity Warnings:</b> {len(report_data['quarantined_warnings'])} packet(s) quarantined (never counted as verified support).", styles["Normal"]))
    story.append(Spacer(1, 10))

    story.append(Paragraph("<b>2. Verified Source Evidence</b>", styles["Heading2"]))
    ev_rows = [["Packet", "Source", "Seq", "Action", "Asset", "ML-DSA-65 Key", "SHA3-256 (prefix)"]]
    for ev in report_data["verified_evidence"]:
        ev_rows.append(
            [
                str(ev["packet_id"]),
                ev["source_id"],
                str(ev["seq"]),
                ev["action"],
                ev["asset"],
                ev["key_id"],
                ev["sha3"][:16],
            ]
        )
    if len(ev_rows) == 1:
        ev_rows.append(["-", "None", "-", "-", "-", "-", "-"])
    t_ev = Table(ev_rows, colWidths=[42, 78, 30, 88, 52, 95, 135])
    t_ev.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1A1A20")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ]
        )
    )
    story.append(t_ev)
    story.append(Spacer(1, 10))

    story.append(Paragraph("<b>3. Human Decisions & Resource Effects</b>", styles["Heading2"]))
    dec_rows = [["Approval ID", "State", "Requester", "Reviewer", "Reason", "Effects"]]
    for ap in report_data["approvals"]:
        eff_str = "; ".join(f"{e['target']}: {e['before']['state']} -> {e['after']['state']}" for e in ap["effects"]) or "None"
        dec_rows.append(
            [
                ap["id"],
                ap["state"],
                ap["proposer"],
                ap["reviewer"] or "-",
                (ap["reason"] or "-")[:60],
                eff_str[:80],
            ]
        )
    if len(dec_rows) == 1:
        dec_rows.append(["-", "None recorded", "-", "-", "-", "-"])
    t_dec = Table(dec_rows, colWidths=[80, 56, 60, 60, 124, 140])
    t_dec.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1A1A20")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ]
        )
    )
    story.append(t_dec)
    story.append(Spacer(1, 10))

    story.append(Paragraph("<b>4. Resolution Notes & Known Limitations</b>", styles["Heading2"]))
    for n in report_data["notes"]:
        story.append(Paragraph(f"[{n['kind']}] {n['author']}: {n['body']}", styles["Normal"]))
    story.append(
        Paragraph(
            "Limitations: All entities and events are simulated local records. ML-DSA-65 guarantees integrity "
            "under provisioned keys only; it does not prove endpoint truthfulness, encrypt payloads, or recover exfiltrated data. "
            "Independent offline verification requires supplying an out-of-band trusted report public key.",
            styles["Normal"],
        )
    )

    doc.build(story, onFirstPage=draw_header_footer, onLaterPages=draw_header_footer)
    return buf.getvalue()


def generate_incident_report(
    conn: sqlite3.Connection,
    *,
    incident_id: str,
    actor_username: str,
    keys_dir: Path | None = None,
    passphrase: str | None = None,
) -> dict[str, Any]:
    """Build PDF + canonical manifest + ML-DSA-65 signature and store in reports table."""
    ts = now_ms()
    inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not inc:
        raise ValueError(f"Incident not found: {incident_id}")

    run = conn.execute("SELECT * FROM runs WHERE id = ?", (inc["run_id"],)).fetchone()
    key_id = key_id_for_source("report-signer")
    key_row = conn.execute(
        "SELECT id, purpose, public_der, fingerprint FROM signing_keys WHERE id = ? AND purpose = 'report'",
        (key_id,),
    ).fetchone()
    if not key_row:
        raise RuntimeError("Report signing key (purpose=report) is not provisioned")

    ev_rows = conn.execute(
        """
        SELECT p.id AS packet_id, p.channel, p.key_hint, p.verdict, p.reason AS packet_reason, p.raw, p.signature, p.received_at,
               e.id AS event_id, e.source_id, e.seq, e.event_ms, e.actor, e.session_ref, e.host, e.asset, e.action, e.sha3,
               ev.relation
        FROM evidence ev
        JOIN packets p ON p.id = ev.packet_id
        LEFT JOIN events e ON e.packet_id = p.id
        WHERE ev.incident_id = ?
        ORDER BY p.id ASC
        """,
        (incident_id,),
    ).fetchall()

    verified_evidence: list[dict[str, Any]] = []
    quarantined_warnings: list[dict[str, Any]] = []
    evidence_files: dict[str, bytes] = {}

    source_keys_rows = conn.execute(
        "SELECT id, source_id, purpose, public_der, fingerprint FROM signing_keys"
    ).fetchall()
    source_keys_map = {
        r["id"]: {
            "key_id": r["id"],
            "source_id": r["source_id"],
            "purpose": r["purpose"],
            "fingerprint": r["fingerprint"],
            "public_der_b64": encode_base64(bytes(r["public_der"])),
        }
        for r in source_keys_rows
    }

    for r in ev_rows:
        if r["relation"] == "support" and r["event_id"] is not None:
            raw_b = bytes(r["raw"])
            sig_b = bytes(r["signature"])
            ev_fname = f"evidence/pkt_{r['packet_id']}.json"
            sig_fname = f"evidence/pkt_{r['packet_id']}.sig"
            evidence_files[ev_fname] = raw_b
            evidence_files[sig_fname] = sig_b
            verified_evidence.append(
                {
                    "packet_id": int(r["packet_id"]),
                    "event_id": int(r["event_id"]),
                    "source_id": r["source_id"],
                    "key_id": r["key_hint"],
                    "seq": int(r["seq"]),
                    "event_ms": int(r["event_ms"]),
                    "action": r["action"],
                    "asset": r["asset"],
                    "sha3": r["sha3"],
                    "raw_file": ev_fname,
                    "sig_file": sig_fname,
                    "raw_sha3": sha3_256_hex(raw_b),
                    "sig_sha3": sha3_256_hex(sig_b),
                }
            )
        else:
            quarantined_warnings.append(
                {
                    "packet_id": int(r["packet_id"]),
                    "channel": r["channel"],
                    "key_hint": r["key_hint"],
                    "verdict": r["verdict"],
                    "reason": r["packet_reason"],
                    "received_at": int(r["received_at"]),
                    "quarantine_category": "original quarantined event",
                }
            )

    approvals_rows = conn.execute(
        """
        SELECT a.*, u.username AS proposer_name, v.username AS reviewer_name
        FROM approvals a
        JOIN users u ON u.id = a.proposer
        LEFT JOIN users v ON v.id = a.reviewer
        WHERE a.incident_id = ?
        ORDER BY a.requested_at ASC
        """,
        (incident_id,),
    ).fetchall()

    approvals_list: list[dict[str, Any]] = []
    for ap in approvals_rows:
        eff_rows = conn.execute(
            "SELECT ordinal, target, before_json, after_json, applied_at FROM effects WHERE approval_id = ? ORDER BY ordinal ASC",
            (ap["id"],),
        ).fetchall()
        approvals_list.append(
            {
                "id": ap["id"],
                "state": ap["state"],
                "proposer": ap["proposer_name"],
                "reviewer": ap["reviewer_name"],
                "reason": ap["reason"],
                "digest": ap["digest"],
                "requested_at": int(ap["requested_at"]),
                "decided_at": int(ap["decided_at"]) if ap["decided_at"] else None,
                "effects": [
                    {
                        "ordinal": int(er["ordinal"]),
                        "target": er["target"],
                        "before": json.loads(er["before_json"]),
                        "after": json.loads(er["after_json"]),
                        "applied_at": int(er["applied_at"]),
                    }
                    for er in eff_rows
                ],
            }
        )

    resources_rows = conn.execute(
        "SELECT target, state, version FROM resources WHERE run_id = ? ORDER BY target ASC",
        (inc["run_id"],),
    ).fetchall()
    notes_rows = conn.execute(
        """
        SELECT n.id, n.kind, n.body, n.created_at, u.username AS author
        FROM incident_notes n JOIN users u ON u.id = n.author_id
        WHERE n.incident_id = ?
        ORDER BY n.created_at ASC
        """,
        (incident_id,),
    ).fetchall()
    alerts_rows = conn.execute(
        "SELECT id, severity, category, title, message, created_at FROM alerts WHERE run_id = ? ORDER BY created_at ASC",
        (inc["run_id"],),
    ).fetchall()

    report_id = f"rep-{uuid.uuid4().hex[:12]}"
    report_data = {
        "report_id": report_id,
        "simulation_marker": "SIMULATION • LOCAL DATA",
        "key_id": key_id,
        "key_fingerprint": key_row["fingerprint"],
        "run": {"id": run["id"], "scenario": run["scenario"], "state": run["state"], "virtual_ms": int(run["virtual_ms"])},
        "incident": {
            "id": inc["id"],
            "run_id": inc["run_id"],
            "case_key": inc["case_key"],
            "status": inc["status"],
            "evidence_state": inc["evidence_state"],
            "risk": float(inc["risk"]),
            "version": int(inc["version"]),
            "factors": json.loads(inc["factors_json"]),
            "created_at": int(inc["created_at"]),
            "updated_at": int(inc["updated_at"]),
        },
        "verified_evidence": verified_evidence,
        "quarantined_warnings": quarantined_warnings,
        "approvals": approvals_list,
        "resources": [dict(r) for r in resources_rows],
        "notes": [dict(n) for n in notes_rows],
        "alerts": [dict(a) for a in alerts_rows],
    }

    pdf_bytes = _build_pdf_bytes(report_data)

    file_digests: dict[str, str] = {"report.pdf": sha3_256_hex(pdf_bytes)}
    for fname, content in evidence_files.items():
        file_digests[fname] = sha3_256_hex(content)

    manifest = {
        "schema_version": "1.0",
        "simulation_marker": "SIMULATION • LOCAL DATA",
        "report_id": report_id,
        "incident_id": inc["id"],
        "incident_version": int(inc["version"]),
        "run_id": inc["run_id"],
        "scenario": run["scenario"],
        "created_at": ts,
        "generated_by": actor_username,
        "signer_key_id": key_id,
        "signer_fingerprint": key_row["fingerprint"],
        "risk": float(inc["risk"]),
        "factors": report_data["incident"]["factors"],
        "evidence_state": inc["evidence_state"],
        "original_alerts": report_data["alerts"],
        "quarantined_warnings": quarantined_warnings,
        "approvals": approvals_list,
        "resources": report_data["resources"],
        "notes": report_data["notes"],
        "verified_evidence": verified_evidence,
        "source_public_keys": {
            ev["key_id"]: source_keys_map[ev["key_id"]]
            for ev in verified_evidence
            if ev["key_id"] in source_keys_map
        },
        "files": file_digests,
        "limitations": [
            "Simulation only; all entities and records reside in local SQLite.",
            "ML-DSA-65 guarantees integrity under trusted keys, not source truthfulness.",
            "Never auto-trust keys bundled inside a report archive.",
        ],
    }

    manifest_bytes = canonical_json_bytes(manifest)
    manifest_sig = sign_with_key(key_id, manifest_bytes, keys_dir=keys_dir, passphrase=passphrase)

    conn.execute(
        """
        INSERT INTO reports(id, incident_id, version, manifest, signature, key_id, pdf, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (report_id, inc["id"], int(inc["version"]), manifest_bytes, manifest_sig, key_id, pdf_bytes, ts),
    )

    append_audit(
        conn,
        run_id=inc["run_id"],
        actor=actor_username,
        verb="report.exported",
        object_id=report_id,
        body={
            "incident_id": inc["id"],
            "incident_version": int(inc["version"]),
            "pdf_sha3": file_digests["report.pdf"],
            "manifest_sha3": sha3_256_hex(manifest_bytes),
            "sig_bytes": len(manifest_sig),
        },
        at_ms=ts,
    )

    return {
        "report_id": report_id,
        "incident_id": inc["id"],
        "version": int(inc["version"]),
        "key_id": key_id,
        "key_fingerprint": key_row["fingerprint"],
        "pdf_sha3": file_digests["report.pdf"],
        "manifest_sha3": sha3_256_hex(manifest_bytes),
        "signature_bytes": len(manifest_sig),
        "created_at": ts,
    }


def build_report_zip_bytes(conn: sqlite3.Connection, report_id: str) -> bytes:
    """Package report.pdf, manifest.json, manifest.sig, and signed source evidence into a ZIP."""
    rep = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
    if not rep:
        raise ValueError(f"Report not found: {report_id}")

    manifest_bytes = bytes(rep["manifest"])
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    sig_bytes = bytes(rep["signature"])
    pdf_bytes = bytes(rep["pdf"])

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("report.pdf", pdf_bytes)
        zf.writestr("manifest.json", manifest_bytes)
        zf.writestr("manifest.sig", sig_bytes)
        for ev in manifest.get("verified_evidence", []):
            pkt = conn.execute(
                "SELECT raw, signature FROM packets WHERE id = ?",
                (int(ev["packet_id"]),),
            ).fetchone()
            if pkt:
                zf.writestr(ev["raw_file"], bytes(pkt["raw"]))
                zf.writestr(ev["sig_file"], bytes(pkt["signature"]))
    return buf.getvalue()


def verify_report_bundle(
    zip_bytes: bytes,
    trusted_report_public_der: bytes,
    trusted_source_keys: dict[str, bytes] | None = None,
) -> dict[str, Any]:
    """Verify an exported report ZIP in memory against an independently supplied trusted public key."""
    if len(zip_bytes) > settings.max_upload_bytes:
        return {
            "valid": False,
            "verdict": "export_modified",
            "errors": [f"Bundle size {len(zip_bytes)} exceeds limit {settings.max_upload_bytes}"],
        }

    errors: list[str] = []
    warnings: list[str] = []
    entries: dict[str, bytes] = {}
    seen_names: set[str] = set()
    total_uncompressed = 0

    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_BUNDLE_FILES:
                return {"valid": False, "verdict": "export_modified", "errors": ["Too many entries in archive"]}
            for info in infos:
                name = info.filename
                if name in seen_names:
                    return {"valid": False, "verdict": "export_modified", "errors": [f"Duplicate zip entry: {name}"]}
                seen_names.add(name)
                if info.is_dir() or name.startswith("/") or name.startswith("\\") or ".." in Path(name).parts or "\\" in name:
                    return {"valid": False, "verdict": "export_modified", "errors": [f"Unsafe archive path rejected: {name}"]}
                # Reject symlinks via external_attr POSIX mode bits
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    return {"valid": False, "verdict": "export_modified", "errors": [f"Symlink rejected: {name}"]}
                total_uncompressed += info.file_size
                if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                    return {"valid": False, "verdict": "export_modified", "errors": ["Uncompressed size exceeds 20 MB limit"]}
                entries[name] = zf.read(info)
    except zipfile.BadZipFile as exc:
        return {"valid": False, "verdict": "export_modified", "errors": [f"Invalid ZIP archive: {exc}"]}

    for required in ("report.pdf", "manifest.json", "manifest.sig"):
        if required not in entries:
            errors.append(f"Missing required archive file: {required}")
    if errors:
        return {"valid": False, "verdict": "export_modified", "errors": errors, "warnings": warnings}

    manifest_bytes = entries["manifest.json"]
    manifest_sig = entries["manifest.sig"]

    sig_ok, verify_ms, sig_err = verify_with_public_der(trusted_report_public_der, manifest_sig, manifest_bytes)
    if not sig_ok:
        errors.append(f"Manifest ML-DSA-65 signature verification failed under supplied trusted key: {sig_err}")
        return {
            "valid": False,
            "verdict": "export_modified",
            "signature_valid": False,
            "verify_ms": verify_ms,
            "errors": errors,
            "warnings": warnings,
        }

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except Exception as exc:
        return {"valid": False, "verdict": "export_modified", "errors": [f"Invalid manifest JSON: {exc}"]}

    expected_files: dict[str, str] = manifest.get("files", {})
    allowed_set = set(expected_files.keys()) | {"manifest.json", "manifest.sig"}
    unexpected = sorted(set(entries.keys()) - allowed_set)
    if unexpected:
        errors.append(f"Unexpected extra files in archive: {unexpected}")

    for fname, expected_digest in expected_files.items():
        if fname not in entries:
            errors.append(f"Missing manifest file: {fname}")
            continue
        actual_digest = sha3_256_hex(entries[fname])
        if actual_digest != expected_digest:
            errors.append(f"Digest mismatch for {fname}: expected {expected_digest[:16]}..., got {actual_digest[:16]}...")

    # Recheck source evidence ML-DSA-65 signatures
    manifest_source_keys = manifest.get("source_public_keys", {})
    evidence_checks: list[dict[str, Any]] = []
    for ev in manifest.get("verified_evidence", []):
        raw_f = ev["raw_file"]
        sig_f = ev["sig_file"]
        kid = ev["key_id"]
        if raw_f not in entries or sig_f not in entries:
            errors.append(f"Missing source evidence pair for packet {ev['packet_id']}")
            continue
        pub_der: bytes | None = None
        if trusted_source_keys and kid in trusted_source_keys:
            pub_der = trusted_source_keys[kid]
        elif kid in manifest_source_keys:
            import base64
            pub_der = base64.b64decode(manifest_source_keys[kid]["public_der_b64"])

        if pub_der is None:
            errors.append(f"No public key available to recheck evidence packet {ev['packet_id']} ({kid})")
            continue
        ev_ok, _, ev_err = verify_with_public_der(pub_der, entries[sig_f], entries[raw_f])
        if not ev_ok:
            errors.append(f"Source evidence ML-DSA-65 signature failed for packet {ev['packet_id']}: {ev_err}")
        evidence_checks.append({"packet_id": ev["packet_id"], "key_id": kid, "valid": ev_ok})

    # Surface quarantined warnings separately from export modification
    for qw in manifest.get("quarantined_warnings", []):
        warnings.append(
            f"Original quarantined event (packet {qw['packet_id']}, {qw['verdict']}): {qw['reason']}"
        )

    valid = len(errors) == 0
    return {
        "valid": valid,
        "verdict": "verified" if valid else "export_modified",
        "signature_valid": True,
        "verify_ms": verify_ms,
        "report_id": manifest.get("report_id"),
        "incident_id": manifest.get("incident_id"),
        "run_id": manifest.get("run_id"),
        "scenario": manifest.get("scenario"),
        "signer_key_id": manifest.get("signer_key_id"),
        "evidence_checks": evidence_checks,
        "original_quarantined_events": manifest.get("quarantined_warnings", []),
        "warnings": warnings,
        "errors": errors,
    }
