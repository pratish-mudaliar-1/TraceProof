import { useEffect, useState } from "react";
import { CheckCircle2, Download, FileCheck2, ShieldCheck } from "lucide-react";
import { api, formatUtcAndIst } from "../api";
import type { IncidentDetail, RunSnapshot, UserInfo } from "../types";

interface AuditReportsPageProps {
  snapshot: RunSnapshot;
  incidentDetail: IncidentDetail | null;
  user: UserInfo;
  showIst: boolean;
  onRefresh: () => void;
}

export function AuditReportsPage({
  snapshot,
  incidentDetail,
  user,
  showIst,
  onRefresh,
}: AuditReportsPageProps) {
  const [auditRows, setAuditRows] = useState<Array<Record<string, unknown>>>([]);
  const [auditVerify, setAuditVerify] = useState<Record<string, unknown> | null>(null);
  const [checkpointRes, setCheckpointRes] = useState<Record<string, unknown> | null>(null);
  const [trustKeys, setTrustKeys] = useState<
    Array<{ key_id: string; purpose: string; fingerprint: string; public_der_b64: string }>
  >([]);
  const [selectedTrustB64, setSelectedTrustB64] = useState("");
  const [bundleFile, setBundleFile] = useState<File | null>(null);
  const [verifyResult, setVerifyResult] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const inc = incidentDetail?.incident ?? snapshot.incidents[0] ?? null;

  useEffect(() => {
    api.auditLog(snapshot.run.id).then((d) => setAuditRows(d.audit)).catch(() => {});
    api
      .trustKeys()
      .then((d) => {
        setTrustKeys(d.keys);
        const repKey = d.keys.find((k) => k.purpose === "report");
        if (repKey) {
          setSelectedTrustB64((prev) => prev || repKey.public_der_b64);
        }
      })
      .catch(() => {});
  }, [snapshot.run.id, snapshot.outbox_cursor]);

  const handleVerifyAudit = async () => {
    setError(null);
    try {
      const res = await api.verifyAudit();
      setAuditVerify(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Audit verification failed");
    }
  };

  const handleCreateCheckpoint = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.createCheckpoint();
      setCheckpointRes(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Checkpoint failed");
    } finally {
      setBusy(false);
    }
  };

  const handleExportReport = async () => {
    if (!inc) return;
    setBusy(true);
    setError(null);
    try {
      await api.exportReport(inc.id);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Export failed");
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyBundle = async () => {
    if (!bundleFile || !selectedTrustB64.trim()) {
      setError("Select a report ZIP and provide an independently trusted public key.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await api.verifyReportUpload(bundleFile, selectedTrustB64.trim());
      setVerifyResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Bundle verification failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {error && (
        <div className="panel" style={{ borderColor: "var(--critical)", color: "#ff77b3" }}>
          {error}
        </div>
      )}

      {/* Signed Report Export & Independent Verification */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Signed Incident Report Export</h2>
            {inc && user.role !== "auditor" && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={handleExportReport}
                data-testid="btn-export-report"
              >
                <FileCheck2 size={14} /> Export Signed Report (.zip)
              </button>
            )}
          </div>
          {incidentDetail && incidentDetail.reports.length > 0 ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {incidentDetail.reports.map((rep) => (
                <div
                  key={rep.id}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    padding: 8,
                    borderRadius: 6,
                    background: "var(--panel-alt)",
                  }}
                >
                  <div>
                    <div className="mono" style={{ fontWeight: 700 }}>{rep.id}</div>
                    <div style={{ fontSize: 11, color: "var(--muted)" }}>
                      Case v{rep.version} • Key {rep.key_id} • {formatUtcAndIst(rep.created_at, showIst)}
                    </div>
                  </div>
                  <a
                    className="btn"
                    href={`/api/v1/reports/${encodeURIComponent(rep.id)}/download`}
                    data-testid={`download-report-${rep.id}`}
                  >
                    <Download size={13} /> Download ZIP
                  </a>
                </div>
              ))}
            </div>
          ) : (
            <div style={{ color: "var(--muted)", fontSize: 12 }}>
              No reports exported for this incident yet.
            </div>
          )}
        </section>

        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Independent Report Bundle Verifier</h2>
          </div>
          <p style={{ margin: "0 0 8px", fontSize: 12, color: "var(--muted)" }}>
            Verifies ML-DSA-65 manifest signature, SHA3-256 PDF &amp; evidence digests against an
            independently supplied trusted public key (never auto-trusts bundled keys).
          </p>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <input
              type="file"
              accept=".zip"
              onChange={(e) => setBundleFile(e.target.files?.[0] ?? null)}
              aria-label="Report ZIP file"
            />
            <select
              className="select"
              aria-label="Out-of-band trusted key"
              value={selectedTrustB64}
              onChange={(e) => setSelectedTrustB64(e.target.value)}
            >
              {trustKeys.map((k) => (
                <option key={k.key_id} value={k.public_der_b64}>
                  {k.key_id} ({k.purpose}, fp={k.fingerprint.slice(0, 12)})
                </option>
              ))}
            </select>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || !bundleFile}
              onClick={handleVerifyBundle}
              data-testid="btn-verify-bundle"
            >
              <ShieldCheck size={14} /> Verify Report Bundle
            </button>

            {verifyResult && (
              <div
                style={{
                  padding: 8,
                  borderRadius: 6,
                  background: verifyResult.valid ? "rgba(31,181,156,0.12)" : "rgba(237,27,118,0.12)",
                  border: `1px solid ${verifyResult.valid ? "var(--verified)" : "var(--critical)"}`,
                  fontSize: 12,
                }}
                data-testid="bundle-verify-result"
              >
                <strong>Verdict: {String(verifyResult.verdict).toUpperCase()}</strong>
                {Array.isArray(verifyResult.errors) && verifyResult.errors.length > 0 && (
                  <ul style={{ margin: "4px 0 0 16px" }}>
                    {verifyResult.errors.map((e, i) => (
                      <li key={i}>{String(e)}</li>
                    ))}
                  </ul>
                )}
                {Array.isArray(verifyResult.warnings) && verifyResult.warnings.length > 0 && (
                  <div style={{ marginTop: 4, color: "var(--pending)" }}>
                    {verifyResult.warnings.map((w, i) => (
                      <div key={i}>{String(w)}</div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Audit Chain Verification & Checkpoints */}
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Append-Only SHA3-256 Audit Chain</h2>
          <div style={{ display: "flex", gap: 8 }}>
            <button type="button" className="btn btn-primary" onClick={handleVerifyAudit} data-testid="btn-verify-audit">
              <CheckCircle2 size={14} /> Verify Audit Chain
            </button>
            {user.role !== "auditor" && (
              <button type="button" className="btn" disabled={busy} onClick={handleCreateCheckpoint}>
                Sign Audit Checkpoint
              </button>
            )}
          </div>
        </div>

        {auditVerify && (
          <div
            style={{
              padding: 8,
              marginBottom: 10,
              borderRadius: 6,
              background: auditVerify.valid ? "rgba(31,181,156,0.12)" : "rgba(237,27,118,0.12)",
              border: `1px solid ${auditVerify.valid ? "var(--verified)" : "var(--critical)"}`,
              fontSize: 12,
            }}
            data-testid="audit-verify-result"
          >
            Chain: <strong>{auditVerify.valid ? "VALID" : "TAMPERED"}</strong> • Entries:{" "}
            {String(auditVerify.total_entries)} • Checkpoints verified:{" "}
            {String(auditVerify.checkpoints_verified)} • Head:{" "}
            <span className="mono">{String(auditVerify.head_hash).slice(0, 20)}…</span>
          </div>
        )}

        {checkpointRes && (
          <div style={{ padding: 8, marginBottom: 10, borderRadius: 6, background: "var(--panel-alt)", fontSize: 12 }}>
            Signed Checkpoint <span className="mono">{String(checkpointRes.checkpoint_id)}</span> (
            {String(checkpointRes.signature_bytes)}B) —{" "}
            <a
              href={`/api/v1/audit/checkpoints/${encodeURIComponent(String(checkpointRes.checkpoint_id))}/download`}
              style={{ color: "var(--verified)" }}
            >
              Download Checkpoint JSON
            </a>
          </div>
        )}

        <div className="table-wrap" style={{ maxHeight: 360, overflowY: "auto" }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Time</th>
                <th>Actor</th>
                <th>Verb</th>
                <th>Object</th>
                <th>Entry Hash</th>
              </tr>
            </thead>
            <tbody>
              {auditRows.map((a) => (
                <tr key={String(a.id)}>
                  <td className="mono">#{String(a.id)}</td>
                  <td className="mono">{formatUtcAndIst(Number(a.at_ms), showIst)}</td>
                  <td className="mono">{String(a.actor)}</td>
                  <td className="mono">{String(a.verb)}</td>
                  <td className="mono">{String(a.object_id)}</td>
                  <td className="mono">{String(a.entry_hash).slice(0, 16)}…</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
