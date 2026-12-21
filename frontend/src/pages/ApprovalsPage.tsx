import { useEffect, useState } from "react";
import { CheckCircle2, Clock, FileSearch, XCircle } from "lucide-react";
import { api, formatUtcAndIst } from "../api";
import type { ApprovalRow, RunSnapshot, UserInfo } from "../types";

interface ApprovalsPageProps {
  snapshot: RunSnapshot;
  user: UserInfo;
  showIst: boolean;
  onRefresh: () => void;
}

export function ApprovalsPage({ snapshot, user, showIst, onRefresh }: ApprovalsPageProps) {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [reason, setReason] = useState("");
  const [password, setPassword] = useState("");
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const resourceMap = new Map(snapshot.resources.map((r) => [r.target, r]));

  const handleDecision = async (
    ap: ApprovalRow,
    decision: "approve" | "reject" | "request_evidence"
  ) => {
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      const res = await api.decideApproval(ap.id, {
        decision,
        reason,
        password,
        expected_digest: ap.digest,
      });
      setPassword("");
      setReason("");
      setFeedback(`Committed decision '${res.state}' for ${ap.id} (incident -> ${res.incident_status}).`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Decision failed");
    } finally {
      setBusy(false);
    }
  };

  const handleCancel = async (ap: ApprovalRow) => {
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      await api.cancelApproval(ap.id, "Cancelled by analyst before review");
      setFeedback(`Cancelled request ${ap.id}.`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Cancel failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {feedback && (
        <div className="panel" style={{ borderColor: "var(--verified)", color: "#4be0c6" }}>
          {feedback}
        </div>
      )}
      {error && (
        <div className="panel" style={{ borderColor: "var(--critical)", color: "#ff77b3" }}>
          {error}
        </div>
      )}

      {snapshot.approvals.length === 0 ? (
        <div className="panel">
          <h2 className="panel-title">Approvals Inbox</h2>
          <p style={{ color: "var(--muted)" }}>
            No authorization requests have been submitted for run{" "}
            <span className="mono">{snapshot.run.id}</span> yet.
          </p>
        </div>
      ) : (
        snapshot.approvals.map((ap) => {
          const isPending = ap.state === "pending";
          const remainingSec = Math.max(0, Math.ceil((ap.expires_at - nowMs) / 1000));
          return (
            <section
              key={ap.id}
              className="panel"
              style={{
                borderColor: isPending ? "var(--pending)" : "var(--border)",
              }}
              data-testid={`approval-card-${ap.id}`}
            >
              <div className="panel-header">
                <div>
                  <span style={{ fontWeight: 700, fontSize: 14 }}>
                    {ap.plan.kind.toUpperCase()} Request{" "}
                    <span className="mono">{ap.id}</span>
                  </span>
                  <div style={{ fontSize: 11, color: "var(--muted)", marginTop: 2 }}>
                    Proposed by <strong>{ap.proposer_name ?? ap.proposer}</strong> • Case{" "}
                    {ap.incident_id} v{ap.case_version} • Requested{" "}
                    {formatUtcAndIst(ap.requested_at, showIst)}
                  </div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  {isPending && (
                    <span className="status-pill pill-pending" data-testid="approval-countdown">
                      <Clock size={12} /> Expires in {remainingSec}s
                    </span>
                  )}
                  <span
                    className={`status-pill ${
                      ap.state === "approved"
                        ? "pill-verified"
                        : ap.state === "pending"
                          ? "pill-pending"
                          : "pill-critical"
                    }`}
                    data-testid="approval-state-pill"
                  >
                    {ap.state.toUpperCase()}
                  </span>
                </div>
              </div>

              <div style={{ marginBottom: 10 }}>
                <div className="kpi-label">Requester Rationale</div>
                <div>{ap.plan.rationale}</div>
                <div className="mono" style={{ fontSize: 11, color: "var(--muted)", marginTop: 4 }}>
                  Canonical Plan SHA3-256: {ap.digest}
                </div>
              </div>

              {/* Side-by-side Proposed vs Current Resource State */}
              {ap.plan.steps.length > 0 ? (
                <div className="table-wrap" style={{ marginBottom: 10 }}>
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Action</th>
                        <th>Target</th>
                        <th>Current Resource State</th>
                        <th>Proposed Effect</th>
                        <th>Disruption &amp; Rollback Limits</th>
                      </tr>
                    </thead>
                    <tbody>
                      {ap.plan.steps.map((st, idx) => {
                        const cur = resourceMap.get(st.target);
                        return (
                          <tr key={idx}>
                            <td>{st.label}</td>
                            <td className="mono">{st.target}</td>
                            <td className="mono">
                              {cur ? `${cur.state} (v${cur.version})` : "unprovisioned"}
                            </td>
                            <td className="mono" style={{ color: "var(--verified)" }}>
                              {st.previous_state} → {st.expected_state}
                            </td>
                            <td style={{ fontSize: 11, color: "var(--muted)" }}>
                              <div>{st.disruption}</div>
                              <div>{st.rollback_limit}</div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div style={{ padding: 8, background: "var(--panel-alt)", borderRadius: 6, marginBottom: 10 }}>
                  Dismissal proposal: zero resources will be modified.
                </div>
              )}

              {/* Role-specific decision controls */}
              {isPending && user.role === "reviewer" && (
                <div
                  style={{
                    padding: 10,
                    borderRadius: 6,
                    background: "var(--panel-alt)",
                    border: "1px solid var(--pending)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 8,
                  }}
                >
                  <div style={{ fontWeight: 700, color: "#fbbf24" }}>
                    Reviewer Decision &amp; Fresh Authentication Required
                  </div>
                  <input
                    className="input"
                    placeholder="Decision reason (required for audit trail)…"
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    aria-label="Reviewer decision reason"
                    data-testid="reviewer-reason-input"
                  />
                  <input
                    className="input"
                    type="password"
                    placeholder="Re-enter reviewer password to bind confirmation to plan digest…"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    aria-label="Fresh reviewer password"
                    data-testid="reviewer-password-input"
                  />
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={busy || !reason.trim() || !password}
                      onClick={() => handleDecision(ap, "approve")}
                      data-testid="btn-approve"
                    >
                      <CheckCircle2 size={14} /> Approve &amp; Execute
                    </button>
                    <button
                      type="button"
                      className="btn btn-critical"
                      disabled={busy || !reason.trim() || !password}
                      onClick={() => handleDecision(ap, "reject")}
                      data-testid="btn-reject"
                    >
                      <XCircle size={14} /> Reject (No Action)
                    </button>
                    <button
                      type="button"
                      className="btn btn-amber"
                      disabled={busy || !reason.trim() || !password}
                      onClick={() => handleDecision(ap, "request_evidence")}
                      data-testid="btn-request-evidence"
                    >
                      <FileSearch size={14} /> Request More Evidence
                    </button>
                  </div>
                </div>
              )}

              {isPending && user.role === "analyst" && (
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: 8, background: "var(--panel-alt)", borderRadius: 6 }}>
                  <span style={{ color: "#fbbf24" }}>
                    Waiting for an independent <strong>reviewer</strong> in a separate session to authorize or reject this digest.
                  </span>
                  <button type="button" className="btn" disabled={busy} onClick={() => handleCancel(ap)}>
                    Cancel Request
                  </button>
                </div>
              )}

              {!isPending && ap.reason && (
                <div style={{ fontSize: 12, color: "var(--muted)" }}>
                  <strong>Outcome Reason ({ap.reviewer_name ?? "system"}):</strong> {ap.reason}
                </div>
              )}
            </section>
          );
        })
      )}
    </div>
  );
}
