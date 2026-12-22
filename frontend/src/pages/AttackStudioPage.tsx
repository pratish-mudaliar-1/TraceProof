import { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  ArchiveRestore,
  CheckCircle2,
  FlaskConical,
  Play,
  RotateCcw,
  ShieldAlert,
  Zap,
} from "lucide-react";
import { api } from "../api";
import type { RunSnapshot, ThreatDef, UserInfo } from "../types";

interface AttackStudioPageProps {
  threats: ThreatDef[];
  snapshot: RunSnapshot;
  user: UserInfo;
  onSelectRun: (runId: string) => void;
  onRefresh: () => void;
}

export function AttackStudioPage({
  threats,
  snapshot,
  user,
  onSelectRun,
  onRefresh,
}: AttackStudioPageProps) {
  const navigate = useNavigate();
  const [sessionRef, setSessionRef] = useState("S501");
  const [categoryFilter, setCategoryFilter] = useState<string>("all");
  const [lastThreatId, setLastThreatId] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<Array<Record<string, unknown>> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const canMutate = user.role !== "auditor";
  const isClean =
    snapshot.incidents.length === 0 && snapshot.metrics.quarantined === 0;
  const unretrievedArchive = snapshot.archive_copies.some((a) => a.retrieved === 0);

  const categories = Array.from(new Set(threats.map((t) => t.category)));
  const visibleThreats =
    categoryFilter === "all"
      ? threats
      : threats.filter((t) => t.category === categoryFilter);

  const handleResetCleanBaseline = async () => {
    setBusy(true);
    setError(null);
    setLastResult(null);
    setLastThreatId(null);
    try {
      const run = await api.createRun({
        scenario: "clean_baseline",
        step_mode: false,
        include_background: true,
        auto_pause_at_review: false,
      });
      await api.control(run.id, { action: "play" });
      onSelectRun(run.id);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reset to clean baseline");
    } finally {
      setBusy(false);
    }
  };

  const handleInjectLive = async (threatId: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.injectThreat(snapshot.run.id, threatId, sessionRef);
      if (snapshot.run.state !== "playing") {
        await api.control(snapshot.run.id, { action: "play" });
      }
      setLastThreatId(threatId);
      setLastResult(res.packets);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Threat injection failed");
    } finally {
      setBusy(false);
    }
  };

  const handleRunIsolated = async (threat: ThreatDef) => {
    setBusy(true);
    setError(null);
    setLastResult(null);
    try {
      const created = await api.createRun({
        scenario: "clean_baseline",
        step_mode: false,
        include_background: true,
        auto_pause_at_review: false,
      });
      await api.control(created.id, { action: "run_all" });
      const res = await api.injectThreat(created.id, threat.id, "S501");
      await api.control(created.id, { action: "play" });
      setLastThreatId(threat.id);
      setLastResult(res.packets);
      onSelectRun(created.id);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Isolated threat run failed");
    } finally {
      setBusy(false);
    }
  };

  const handleDeliverArchiveOrLate = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.control(snapshot.run.id, { action: "retrieve_archive" });
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Late/archive retrieval failed");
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

      {/* Clean Normal Operations Status & Controls */}
      <section
        className="panel"
        style={{
          borderColor: isClean ? "var(--verified)" : "var(--critical)",
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
        }}
      >
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            {isClean ? (
              <CheckCircle2 size={16} color="#1FB59C" />
            ) : (
              <ShieldAlert size={16} color="#ED1B76" />
            )}
            <strong style={{ fontSize: 14 }}>
              {isClean
                ? "Normal Operations Active — Zero Threats"
                : `Threat Telemetry Active — ${snapshot.incidents.length} Case(s), ${snapshot.metrics.quarantined} Quarantined`}
            </strong>
          </div>
          <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 3 }}>
            Without injecting a threat, TraceProof streams routine baseline telemetry with zero
            incidents. Pick any threat below to inject it live or run it isolated for judge
            comparison.
          </div>
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
          <label style={{ fontSize: 12, display: "inline-flex", alignItems: "center", gap: 5 }}>
            Session:
            <select
              className="select mono"
              value={sessionRef}
              onChange={(e) => setSessionRef(e.target.value)}
              aria-label="Target session for injected threat"
            >
              <option value="S501">S501</option>
              <option value="S503">S503</option>
              <option value="S504">S504</option>
            </select>
          </label>
          <button
            type="button"
            className="btn btn-primary"
            disabled={!canMutate || busy}
            onClick={handleResetCleanBaseline}
            data-testid="btn-reset-clean-baseline"
          >
            <RotateCcw size={13} /> Reset to Clean Normal Baseline
          </button>
        </div>
      </section>

      {/* Last Injected Threat Feedback */}
      {lastResult && lastThreatId && (
        <section
          className="panel"
          style={{ borderColor: "var(--pending)", background: "rgba(245,158,11,0.08)" }}
          data-testid="threat-injection-result"
        >
          <div className="panel-header" style={{ marginBottom: 6 }}>
            <h2 className="panel-title">
              Injected Threat:{" "}
              {threats.find((t) => t.id === lastThreatId)?.name ?? lastThreatId}
            </h2>
            <div style={{ display: "flex", gap: 6 }}>
              {unretrievedArchive && canMutate && (
                <button
                  type="button"
                  className="btn btn-amber"
                  disabled={busy}
                  onClick={handleDeliverArchiveOrLate}
                  data-testid="btn-deliver-late-archive"
                >
                  <ArchiveRestore size={13} /> Deliver Missing Late / Pristine Packet
                </button>
              )}
              <button type="button" className="btn" onClick={() => navigate("/overview")}>
                View Graph on Overview →
              </button>
              <button type="button" className="btn" onClick={() => navigate("/evidence")}>
                Inspect Evidence →
              </button>
            </div>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            {lastResult.map((p, i) => (
              <div
                key={i}
                style={{
                  padding: "6px 9px",
                  borderRadius: 6,
                  background: "var(--panel)",
                  border: "1px solid var(--border)",
                  fontSize: 12,
                }}
              >
                <span className="mono">#{String(p.packet_id)}</span>{" "}
                <strong>{String(p.label)}</strong> →{" "}
                <span
                  className={`status-pill ${
                    p.verdict === "accepted" ? "pill-verified" : "pill-critical"
                  }`}
                >
                  {String(p.verdict)}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Threat Injection Buttons Grid */}
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">
            <Zap size={13} style={{ verticalAlign: "middle", marginRight: 5 }} />
            On-Demand Threat Buttons (Click to Simulate)
          </h2>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
            <button
              type="button"
              className={`btn ${categoryFilter === "all" ? "btn-primary" : ""}`}
              onClick={() => setCategoryFilter("all")}
            >
              All ({threats.length})
            </button>
            {categories.map((cat) => (
              <button
                key={cat}
                type="button"
                className={`btn ${categoryFilter === cat ? "btn-primary" : ""}`}
                onClick={() => setCategoryFilter(cat)}
              >
                {cat}
              </button>
            ))}
          </div>
        </div>

        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))",
            gap: 10,
          }}
        >
          {visibleThreats.map((t) => {
            const isLast = lastThreatId === t.id;
            return (
              <div
                key={t.id}
                style={{
                  padding: 10,
                  borderRadius: 8,
                  background: "var(--panel-alt)",
                  border: `1px solid ${isLast ? "var(--pending)" : "var(--border)"}`,
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "space-between",
                  gap: 8,
                }}
                data-testid={`threat-card-${t.id}`}
              >
                <div>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                    <span style={{ fontSize: 10, color: "var(--muted)", textTransform: "uppercase", fontWeight: 700 }}>
                      {t.category}
                    </span>
                    <span className="status-pill pill-muted">{t.expected_risk}</span>
                  </div>
                  <div style={{ fontWeight: 700, fontSize: 13, marginTop: 3 }}>{t.name}</div>
                  <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 4 }}>
                    {t.summary}
                  </div>
                  <div style={{ fontSize: 11, marginTop: 6 }}>
                    <strong>Crypto:</strong> {t.crypto_verdict}
                  </div>
                  <div style={{ fontSize: 11, marginTop: 2 }}>
                    <strong>Graph:</strong> {t.correlation_behavior}
                  </div>
                </div>

                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="btn btn-critical"
                    disabled={!canMutate || busy}
                    onClick={() => handleInjectLive(t.id)}
                    data-testid={`btn-inject-${t.id}`}
                  >
                    <Play size={12} /> Trigger Live in Run
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={!canMutate || busy}
                    onClick={() => handleRunIsolated(t)}
                    data-testid={`btn-isolated-${t.id}`}
                  >
                    <FlaskConical size={12} /> Run Isolated
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Judge Comparison Matrix: How Each Threat Differs */}
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Threat Comparison Matrix — How Each Threat Differs</h2>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Threat</th>
                <th>ML-DSA-65 Crypto Verdict</th>
                <th>ML vs Rule Detector</th>
                <th>Graph &amp; Window Outcome</th>
                <th>Expected Risk</th>
                <th>Required Human Action</th>
              </tr>
            </thead>
            <tbody>
              {threats.map((t) => (
                <tr key={t.id} className={lastThreatId === t.id ? "selected-row" : ""}>
                  <td>
                    <strong>{t.name}</strong>
                    <div style={{ fontSize: 11, color: "var(--muted)" }}>{t.category}</div>
                  </td>
                  <td>{t.crypto_verdict}</td>
                  <td>{t.detector_behavior}</td>
                  <td>{t.correlation_behavior}</td>
                  <td className="mono">{t.expected_risk}</td>
                  <td>{t.human_action}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
