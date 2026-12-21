import { useState } from "react";
import { Activity, AlertTriangle, CheckCircle2, FastForward, KeyRound, ShieldCheck } from "lucide-react";
import { api, formatTimeShort } from "../api";
import type { RunSnapshot, UserInfo } from "../types";

interface RecoveryPageProps {
  snapshot: RunSnapshot;
  user: UserInfo;
  showIst: boolean;
  onRefresh: () => void;
}

export function RecoveryPage({ snapshot, user, showIst, onRefresh }: RecoveryPageProps) {
  const [followupSession, setFollowupSession] = useState("S501");
  const [newSessionTarget, setNewSessionTarget] = useState("S502");
  const [recoveryRationale, setRecoveryRationale] = useState(
    "Health check passed and clean monitoring interval completed; release WS-07 isolation and provision fresh session S502 while keeping S501 permanently revoked."
  );
  const [resolutionNotes, setResolutionNotes] = useState(
    "Containment verified (S501 denied), recovery applied (WS-07 released, S502 active), timeline and evidence preserved."
  );
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const inc = snapshot.incidents[0] ?? null;
  const sched = snapshot.scheduler;
  const followups = snapshot.events.filter((e) => e.action === "followup_access_check");
  const cleanReady =
    Boolean(sched?.health_check_passed) &&
    sched?.clean_interval_started_at != null &&
    snapshot.run.virtual_ms - sched.clean_interval_started_at >= sched.clean_interval_ms;

  const runAction = async (action: string, extra: Record<string, unknown> = {}) => {
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      const res = await api.control(snapshot.run.id, { action, ...extra });
      setFeedback(`Action '${action}' completed: ${JSON.stringify(res)}`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Action failed");
    } finally {
      setBusy(false);
    }
  };

  const handleProposeRecovery = async () => {
    if (!inc) return;
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      const apr = await api.createProposal(inc.id, {
        kind: "recovery",
        actions: [
          { action_id: "release_host", target: "WS-07" },
          { action_id: "provision_session", target: newSessionTarget.trim() },
        ],
        justification: recoveryRationale,
      });
      setFeedback(`Submitted separate recovery proposal ${apr.id} for independent reviewer approval.`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Recovery proposal failed");
    } finally {
      setBusy(false);
    }
  };

  const handleResolve = async () => {
    if (!inc) return;
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      await api.resolveIncident(inc.id, resolutionNotes);
      setFeedback(`Incident ${inc.id} resolved with preserved audit & evidence timeline.`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Resolution failed");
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

      {/* Current Resource States */}
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Simulated Resource States</h2>
          {inc && (
            <span className="status-pill pill-muted">
              Incident Status: {inc.status.toUpperCase()}
            </span>
          )}
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: 8 }}>
          {snapshot.resources.map((r) => (
            <div
              key={r.target}
              style={{
                padding: 8,
                borderRadius: 6,
                background: "var(--panel-alt)",
                border: `1px solid ${r.state === "active" ? "var(--border)" : "var(--critical)"}`,
              }}
              data-testid={`resource-${r.target}`}
            >
              <div className="mono" style={{ fontWeight: 700 }}>{r.target}</div>
              <div style={{ marginTop: 2 }}>
                <span className={`status-pill ${r.state === "active" ? "pill-verified" : "pill-critical"}`}>
                  {r.state} (v{r.version})
                </span>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* VERIFY: 02:13 Follow-up Access Check */}
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">VERIFY — Synthetic 02:13 Follow-Up Access Check</h2>
        </div>
        <p style={{ margin: "0 0 8px", fontSize: 12, color: "var(--muted)" }}>
          Emits a fresh ML-DSA-65 signed access check reading live SQLite resource states. A denied
          check proves enforcement for this request only—downloaded data cannot be recovered.
        </p>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
          <select
            className="select"
            aria-label="Follow-up session"
            value={followupSession}
            onChange={(e) => setFollowupSession(e.target.value)}
          >
            {snapshot.resources
              .filter((r) => r.target.startsWith("S"))
              .map((r) => (
                <option key={r.target} value={r.target}>
                  {r.target} ({r.state})
                </option>
              ))}
          </select>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || user.role === "auditor"}
            onClick={() => runAction("followup", { session_ref: followupSession })}
            data-testid="btn-followup-check"
          >
            <KeyRound size={14} /> Trigger Follow-Up Access Check
          </button>
        </div>

        {followups.length > 0 && (
          <div style={{ marginTop: 10, display: "flex", flexDirection: "column", gap: 6 }}>
            {followups.map((f) => {
              const outcome = String(f.details.outcome ?? "");
              return (
                <div
                  key={f.id}
                  style={{
                    padding: 8,
                    borderRadius: 6,
                    background: "var(--panel-alt)",
                    border: `1px solid ${outcome === "denied" ? "var(--critical)" : "var(--verified)"}`,
                  }}
                  data-testid="followup-result"
                >
                  <strong className="mono">{formatTimeShort(f.event_ms, showIst)}</strong> • Session{" "}
                  <span className="mono">{f.session_ref}</span> →{" "}
                  <strong style={{ color: outcome === "denied" ? "#ff77b3" : "var(--verified)" }}>
                    {outcome.toUpperCase()}
                  </strong>{" "}
                  — {String(f.details.policy_reason ?? "")}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* RECOVER: Health Check, Monitoring Interval, Separate Recovery Proposal & Closure */}
      {inc && (
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">RECOVER — Health Check, Monitoring &amp; Separate Recovery Approval</h2>
          </div>

          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 12 }}>
            <button
              type="button"
              className="btn"
              disabled={busy || user.role === "auditor" || !["contained", "monitoring"].includes(inc.status)}
              onClick={() => runAction("health_check", { incident_id: inc.id })}
              data-testid="btn-health-check"
            >
              <Activity size={14} /> Run Simulated Health Check
            </button>
            <button
              type="button"
              className="btn"
              disabled={busy || user.role === "auditor" || !sched?.health_check_passed}
              onClick={() => runAction("advance_clean_interval")}
              data-testid="btn-advance-clean"
            >
              <FastForward size={14} /> Advance Clean Interval (+5m Virtual)
            </button>
            <button
              type="button"
              className="btn btn-amber"
              disabled={busy || user.role === "auditor" || inc.status !== "monitoring"}
              onClick={() => runAction("renewed_alert")}
              data-testid="btn-renewed-alert"
            >
              <AlertTriangle size={14} /> Simulate Renewed Suspicious Activity
            </button>
          </div>

          {user.role === "analyst" && inc.status === "monitoring" && cleanReady && (
            <div
              style={{
                padding: 10,
                borderRadius: 6,
                background: "var(--panel-alt)",
                border: "1px solid var(--verified)",
                marginBottom: 12,
              }}
            >
              <div style={{ fontWeight: 700, marginBottom: 6 }}>
                Propose Separate Recovery (Releases WS-07, Provisions New Session, Keeps S501 Revoked)
              </div>
              <div style={{ display: "flex", gap: 8, marginBottom: 6 }}>
                <label style={{ fontSize: 12 }}>
                  New Session ID:{" "}
                  <input
                    className="input mono"
                    value={newSessionTarget}
                    onChange={(e) => setNewSessionTarget(e.target.value)}
                    style={{ width: 100 }}
                  />
                </label>
              </div>
              <textarea
                className="textarea"
                rows={2}
                style={{ width: "100%", marginBottom: 8 }}
                value={recoveryRationale}
                onChange={(e) => setRecoveryRationale(e.target.value)}
              />
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={handleProposeRecovery}
                data-testid="btn-propose-recovery"
              >
                <ShieldCheck size={14} /> Submit Recovery Proposal for Review
              </button>
            </div>
          )}

          {user.role !== "auditor" && inc.status === "monitoring" && (
            <div
              style={{
                padding: 10,
                borderRadius: 6,
                background: "var(--panel-alt)",
                border: "1px solid var(--border)",
              }}
            >
              <div style={{ fontWeight: 700, marginBottom: 6 }}>Final Case Closure (Requires Recovery &amp; Passing Checks)</div>
              <textarea
                className="textarea"
                rows={2}
                style={{ width: "100%", marginBottom: 8 }}
                value={resolutionNotes}
                onChange={(e) => setResolutionNotes(e.target.value)}
                aria-label="Resolution notes"
              />
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={handleResolve}
                data-testid="btn-resolve-incident"
              >
                <CheckCircle2 size={14} /> Resolve &amp; Close Incident
              </button>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
