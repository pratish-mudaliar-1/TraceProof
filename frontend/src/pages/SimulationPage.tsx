import { useState } from "react";
import { Play, PlusCircle, SkipForward, GitCompare } from "lucide-react";
import { api } from "../api";
import type { RunSnapshot, RunSummary, ScenarioDef, UserInfo } from "../types";

interface SimulationPageProps {
  scenarios: ScenarioDef[];
  runs: RunSummary[];
  snapshot: RunSnapshot;
  user: UserInfo;
  onSelectRun: (runId: string) => void;
  onRefresh: () => void;
}

export function SimulationPage({
  scenarios,
  runs,
  snapshot,
  user,
  onSelectRun,
  onRefresh,
}: SimulationPageProps) {
  const [selectedScenario, setSelectedScenario] = useState(snapshot.run.scenario);
  const [stepMode, setStepMode] = useState(false);
  const [leftRunId, setLeftRunId] = useState<string>(snapshot.run.id);
  const [rightRunId, setRightRunId] = useState<string>("");
  const [comparison, setComparison] = useState<{ left: RunSnapshot; right: RunSnapshot } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const canMutate = user.role !== "auditor";

  const handleStartNewRun = async (scenarioId: string) => {
    setBusy(true);
    setError(null);
    try {
      const created = await api.createRun({
        scenario: scenarioId,
        step_mode: stepMode,
        include_background: !stepMode,
        auto_pause_at_review: false,
      });
      onSelectRun(created.id);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create run");
    } finally {
      setBusy(false);
    }
  };

  const handleControl = async (action: string, extra: Record<string, unknown> = {}) => {
    setBusy(true);
    setError(null);
    try {
      await api.control(snapshot.run.id, { action, ...extra });
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Control failed");
    } finally {
      setBusy(false);
    }
  };

  const handleCompare = async () => {
    if (!leftRunId || !rightRunId || leftRunId === rightRunId) {
      setError("Choose two distinct independently executed runs to compare.");
      return;
    }
    setError(null);
    try {
      const res = await api.compareRuns(leftRunId, rightRunId);
      setComparison(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Comparison failed");
    }
  };

  const lastPacket = snapshot.packets[snapshot.packets.length - 1] ?? null;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {error && (
        <div className="panel" style={{ borderColor: "var(--critical)", color: "#ff77b3" }}>
          {error}
        </div>
      )}

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Simulation Inputs (Preset Scenarios)</h2>
          <span className="status-pill pill-muted">
            Labels configure simulation inputs only — never detector or verifier logic
          </span>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: 8 }}>
          {scenarios.map((s) => {
            const active = selectedScenario === s.id;
            return (
              <div
                key={s.id}
                onClick={() => setSelectedScenario(s.id)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") setSelectedScenario(s.id);
                }}
                style={{
                  padding: 10,
                  borderRadius: 6,
                  cursor: "pointer",
                  background: active ? "rgba(31,181,156,0.1)" : "var(--panel-alt)",
                  border: `1px solid ${active ? "var(--verified)" : "var(--border)"}`,
                }}
              >
                <div style={{ fontWeight: 700, fontSize: 12 }}>{s.name}</div>
                <div style={{ fontSize: 11, color: "var(--muted)", marginTop: 4 }}>{s.description}</div>
              </div>
            );
          })}
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, marginTop: 12 }}>
          <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12 }}>
            <input
              type="checkbox"
              checked={stepMode}
              onChange={(e) => setStepMode(e.target.checked)}
            />
            Clean Step Mode (no background traffic for exact counts)
          </label>

          <button
            type="button"
            className="btn btn-primary"
            disabled={!canMutate || busy}
            onClick={() => handleStartNewRun(selectedScenario)}
            data-testid="btn-launch-scenario"
          >
            <PlusCircle size={14} /> Launch New Isolated Run
          </button>

          <button
            type="button"
            className="btn"
            disabled={!canMutate || busy}
            onClick={() => handleControl("step")}
          >
            <SkipForward size={14} /> Step Next Packet
          </button>

          <button
            type="button"
            className="btn"
            disabled={!canMutate || busy}
            onClick={() => handleControl("run_all")}
            data-testid="btn-run-all"
          >
            <Play size={14} /> Deliver All Scenario Packets
          </button>
        </div>
      </div>

      {/* Last Packet Transformation Inspector */}
      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Last Packet Transformation</h2>
          <span className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>
            Run {snapshot.run.id} • Cursor {snapshot.run.cursor}
          </span>
        </div>
        {lastPacket ? (
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10 }}>
            <div>
              <div className="kpi-label">Channel &amp; Key Hint</div>
              <div className="mono">{lastPacket.channel} / {lastPacket.key_hint ?? "none"}</div>
            </div>
            <div>
              <div className="kpi-label">Verdict</div>
              <span className={`status-pill ${lastPacket.verdict === "accepted" ? "pill-verified" : "pill-critical"}`}>
                {lastPacket.verdict}
              </span>
            </div>
            <div>
              <div className="kpi-label">ML-DSA-65 Signature Length</div>
              <div className="mono">{lastPacket.sig_bytes} bytes</div>
            </div>
            <div>
              <div className="kpi-label">Verification Reason</div>
              <div style={{ fontSize: 12 }}>{lastPacket.reason}</div>
            </div>
          </div>
        ) : (
          <div style={{ color: "var(--muted)" }}>No packets delivered yet in this run.</div>
        )}
      </div>

      {/* Side-by-Side Branch Comparison */}
      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Side-by-Side Branch Comparison (Independent Runs)</h2>
        </div>
        <p style={{ margin: "0 0 10px", fontSize: 12, color: "var(--muted)" }}>
          Compare two independently executed runs (for example, an Approved containment branch vs a
          Rejected/Expired branch). Results are never synthesized if only one run executed.
        </p>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
          <select
            className="select"
            aria-label="Left branch run"
            value={leftRunId}
            onChange={(e) => setLeftRunId(e.target.value)}
          >
            {runs.map((r) => (
              <option key={r.id} value={r.id}>
                {r.id} ({r.scenario} • {r.state})
              </option>
            ))}
          </select>
          <span>vs</span>
          <select
            className="select"
            aria-label="Right branch run"
            value={rightRunId}
            onChange={(e) => setRightRunId(e.target.value)}
          >
            <option value="">Select second run…</option>
            {runs
              .filter((r) => r.id !== leftRunId)
              .map((r) => (
                <option key={r.id} value={r.id}>
                  {r.id} ({r.scenario} • {r.state})
                </option>
              ))}
          </select>
          <button type="button" className="btn btn-primary" onClick={handleCompare}>
            <GitCompare size={14} /> Compare Runs
          </button>
        </div>

        {comparison && (
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "1fr 1fr",
              gap: 10,
              marginTop: 12,
            }}
          >
            {[comparison.left, comparison.right].map((branch) => {
              const followups = branch.events.filter(
                (e) => e.action === "followup_access_check"
              );
              const inc = branch.incidents[0];
              return (
                <div
                  key={branch.run.id}
                  style={{
                    padding: 10,
                    borderRadius: 6,
                    background: "var(--panel-alt)",
                    border: "1px solid var(--border)",
                  }}
                >
                  <div style={{ fontWeight: 700 }} className="mono">
                    {branch.run.id} ({branch.run.scenario})
                  </div>
                  <div style={{ fontSize: 12, marginTop: 4 }}>
                    Incident: {inc ? `${inc.status} (risk ${inc.risk})` : "none"}
                  </div>
                  <div style={{ fontSize: 12, marginTop: 4 }}>
                    Approvals:{" "}
                    {branch.approvals.map((a) => `${a.state}`).join(", ") || "none"}
                  </div>
                  <div style={{ fontSize: 12, marginTop: 6 }}>
                    <strong>Resources:</strong>{" "}
                    {branch.resources
                      .filter((r) => ["S501", "S502", "WS-07"].includes(r.target))
                      .map((r) => `${r.target}=${r.state}`)
                      .join(", ")}
                  </div>
                  <div style={{ fontSize: 12, marginTop: 6 }}>
                    <strong>Follow-up Access Checks:</strong>{" "}
                    {followups.length === 0
                      ? "None triggered"
                      : followups
                          .map(
                            (f) =>
                              `${f.session_ref}: ${String(f.details.outcome ?? "")} (${String(f.details.policy_reason ?? "")})`
                          )
                          .join("; ")}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
