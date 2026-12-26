import { useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { ShieldAlert, MessageSquarePlus, CheckSquare } from "lucide-react";
import { api, formatTimeShort } from "../api";
import { GraphSelectionInspector } from "../components/GraphSelectionInspector";
import { IncidentGraph } from "../components/IncidentGraph";
import type { GraphSelection, IncidentDetail, RunSnapshot, UserInfo } from "../types";

interface IncidentsPageProps {
  snapshot: RunSnapshot;
  incidentDetail: IncidentDetail | null;
  user: UserInfo;
  showIst: boolean;
  selectedEventId: number | null;
  onSelectEvent: (id: number | null) => void;
  onRefresh: () => void;
}

export function IncidentsPage({
  snapshot,
  incidentDetail,
  user,
  showIst,
  selectedEventId,
  onSelectEvent,
  onRefresh,
}: IncidentsPageProps) {
  const location = useLocation();
  const [revokeS501, setRevokeS501] = useState(true);
  const [isolateWs07, setIsolateWs07] = useState(true);
  const [justification, setJustification] = useState(
    "Containment requested: correlated anomalous login, admin grant on WS-07, and 1,500 MB DB-02 bulk read within 9 minutes."
  );
  const [dismissReason, setDismissReason] = useState(
    "Verified authorized maintenance ticket CHG-2026-441; dismissing without resource changes."
  );
  const [noteBody, setNoteBody] = useState("");
  const [graphSelection, setGraphSelection] = useState<GraphSelection | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (location.hash === "#proposal-section") {
      const el = document.getElementById("proposal-section");
      if (el) {
        el.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }
  }, [location.hash, incidentDetail?.incident.id]);

  const inc = incidentDetail?.incident ?? snapshot.incidents[0] ?? null;

  if (!inc || !incidentDetail) {
    return (
      <div className="panel">
        <h2 className="panel-title">Incidents</h2>
        <p style={{ color: "var(--muted)" }}>
          No incidents have been opened in run <span className="mono">{snapshot.run.id}</span> yet.
        </p>
      </div>
    );
  }

  const handleSubmitContainment = async () => {
    const actions: Array<{ action_id: string; target: string }> = [];
    if (revokeS501) actions.push({ action_id: "revoke_session", target: "S501" });
    if (isolateWs07) actions.push({ action_id: "isolate_host", target: "WS-07" });
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      const apr = await api.createProposal(inc.id, {
        kind: "containment",
        actions,
        justification,
      });
      setFeedback(`Submitted containment proposal ${apr.id} for independent reviewer sign-off.`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Proposal failed");
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitDismissal = async () => {
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      const apr = await api.createProposal(inc.id, {
        kind: "dismissal",
        actions: [],
        justification: dismissReason,
      });
      setFeedback(`Submitted benign-maintenance dismissal proposal ${apr.id} for reviewer confirmation.`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Dismissal proposal failed");
    } finally {
      setBusy(false);
    }
  };

  const handleAddNote = async () => {
    if (!noteBody.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await api.addNote(inc.id, noteBody);
      setNoteBody("");
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add note");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {feedback && (
        <div
          className="panel"
          style={{
            borderColor: "var(--verified)",
            color: "#4be0c6",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
          }}
        >
          <span>{feedback}</span>
          <Link to="/approvals" className="btn btn-primary">
            Open Approvals →
          </Link>
        </div>
      )}
      {error && (
        <div className="panel" style={{ borderColor: "var(--critical)", color: "#ff77b3" }}>
          {error}
        </div>
      )}

      {/* Top Split: Risk vs Evidence Quality */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Policy Risk Assessment — {inc.case_key}</h2>
            <span className={`status-pill ${inc.risk >= 75 ? "pill-critical" : "pill-pending"}`}>
              Risk {inc.risk} / 100 • {inc.factors.severity.toUpperCase()}
            </span>
          </div>
          <div style={{ fontSize: 12, color: "var(--muted)", marginBottom: 8 }}>
            {inc.factors.formula} — {inc.factors.disclaimer}
          </div>
          {(["A", "C", "I", "S"] as const).map((k) => {
            const item = inc.factors.inputs[k];
            return (
              <div key={k} style={{ marginBottom: 6 }}>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                  <span>
                    <strong>{k}</strong>: {item.reason}
                  </span>
                  <span className="mono">{item.contribution} pts</span>
                </div>
                <div className="bar-track" style={{ marginTop: 2 }}>
                  <div className="bar-fill" style={{ width: `${item.value}%` }} />
                </div>
              </div>
            );
          })}
        </section>

        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Evidence Quality &amp; Integrity</h2>
            <span className="status-pill pill-muted">
              Case v{inc.version} • Status: {inc.status.toUpperCase()}
            </span>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 12 }}>
            <div>
              <strong>Evidence State:</strong>{" "}
              <span className="mono">{inc.evidence_state}</span>
            </div>
            <div>
              <strong>Matched Stages:</strong>{" "}
              {inc.factors.matched_stages.join(" -> ") || "None"}
            </div>
            <div>
              <strong>Missing Stages (Gaps):</strong>{" "}
              <span style={{ color: inc.factors.missing_stages.length ? "#ff77b3" : "var(--verified)" }}>
                {inc.factors.missing_stages.join(", ") || "None"}
              </span>
            </div>
            <div>
              <strong>Quarantined Integrity Warnings:</strong>{" "}
              {inc.factors.quarantined_warning_count}
            </div>
            <div>
              <strong>Open Sequence Gaps:</strong> {inc.factors.open_gap_count}
            </div>
            <div style={{ color: "var(--muted)", marginTop: 4 }}>
              <strong>Recommendation:</strong>{" "}
              {inc.factors.missing_stages.length > 0 || inc.factors.quarantined_warning_count > 0
                ? "Partial or tampered evidence present. Inspect Evidence & Quarantine ledger and retrieve archive copies before taking destructive action."
                : "All detected stages verified with ML-DSA-65 within 15 minutes. Propose scoped containment (Revoke S501, Isolate WS-07) for reviewer sign-off."}
            </div>
          </div>
        </section>
      </div>

      {/* Interactive Incident Graph + Selection Inspector */}
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Episode Attack Graph (Actor, Session, Endpoint, Database &amp; Gaps)</h2>
          <span style={{ fontSize: 11, color: "var(--muted)" }}>
            Click any node or edge to inspect
          </span>
        </div>
        <div className="incidents-graph-grid">
          <IncidentGraph
            nodes={incidentDetail.graph.nodes}
            edges={incidentDetail.graph.edges}
            selectedEventId={selectedEventId}
            selection={graphSelection}
            incidentStatus={inc.status}
            onSelectEvent={onSelectEvent}
            onSelectGraphItem={(sel) => {
              setGraphSelection(sel);
              if (sel.kind === "node" && sel.node.event_id != null) {
                onSelectEvent(sel.node.event_id);
              }
            }}
            height={320}
          />
          <GraphSelectionInspector
            selection={graphSelection}
            snapshot={snapshot}
            incidentDetail={incidentDetail}
            showIst={showIst}
            onClear={() => {
              setGraphSelection(null);
              onSelectEvent(null);
            }}
          />
        </div>
      </section>

      {/* Evidence Table */}
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Linked Evidence &amp; Warnings</h2>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Relation</th>
                <th>Source / Seq</th>
                <th>Time</th>
                <th>Action / Asset</th>
                <th>Verdict / Sig</th>
                <th>SHA3-256</th>
                <th>Reason</th>
              </tr>
            </thead>
            <tbody>
              {incidentDetail.evidence.map((ev) => (
                <tr key={ev.packet_id}>
                  <td>
                    <span className={`status-pill ${ev.relation === "support" ? "pill-verified" : "pill-critical"}`}>
                      {ev.relation}
                    </span>
                  </td>
                  <td className="mono">
                    {ev.channel} #{ev.seq ?? "?"}
                  </td>
                  <td className="mono">
                    {formatTimeShort(ev.event_ms ?? ev.received_at, showIst)}
                  </td>
                  <td>
                    {ev.action ?? "unverified"} → {ev.asset ?? "-"}
                  </td>
                  <td className="mono">
                    {ev.verdict} ({ev.sig_bytes}B)
                  </td>
                  <td className="mono">{ev.sha3 ? ev.sha3.slice(0, 14) + "…" : "-"}</td>
                  <td>{ev.packet_reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Analyst Containment / Dismissal Proposal Form */}
      <section id="proposal-section" className="panel" style={{ borderColor: inc.status === "open" ? "var(--critical)" : "var(--border)" }}>
        <div className="panel-header">
          <h2 className="panel-title">Request Human Authorization (Allowlisted Actions Only)</h2>
          <span className="status-pill pill-muted">Case Status: {inc.status.toUpperCase()}</span>
        </div>

        {inc.status !== "open" ? (
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
            <span style={{ color: "var(--muted)" }}>
              {inc.status === "review"
                ? "A proposal is currently pending independent reviewer authorization in Approvals."
                : `Incident is currently '${inc.status}'. Manage containment verification and recovery in Recovery.`}
            </span>
            <Link to={inc.status === "review" ? "/approvals" : "/recovery"} className="btn btn-primary">
              {inc.status === "review" ? "Go to Approvals →" : "Go to Recovery →"}
            </Link>
          </div>
        ) : user.role !== "analyst" ? (
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
            <span style={{ color: "var(--muted)" }}>
              Signed in as <strong>{user.role}</strong>. Only an <strong>analyst</strong> may submit a containment or dismissal proposal; reviewers authorize pending proposals in Approvals.
            </span>
            {user.role === "reviewer" && (
              <Link to="/approvals" className="btn btn-amber">
                Open Approvals Inbox →
              </Link>
            )}
          </div>
        ) : (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
            <div>
              <div style={{ fontWeight: 700, marginBottom: 6 }}>Containment Plan (S501 / WS-07)</div>
              <label style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 4 }}>
                <input
                  type="checkbox"
                  checked={revokeS501}
                  onChange={(e) => setRevokeS501(e.target.checked)}
                />
                Revoke Session S501 (permanently invalidates S501)
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 8 }}>
                <input
                  type="checkbox"
                  checked={isolateWs07}
                  onChange={(e) => setIsolateWs07(e.target.checked)}
                />
                Isolate Endpoint WS-07 (blocks simulated DB/lateral access)
              </label>
              <textarea
                className="textarea"
                rows={3}
                style={{ width: "100%" }}
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
                aria-label="Containment justification"
              />
              <button
                type="button"
                className="btn btn-critical"
                style={{ marginTop: 8 }}
                disabled={busy || (!revokeS501 && !isolateWs07)}
                onClick={handleSubmitContainment}
                data-testid="btn-submit-proposal"
              >
                <ShieldAlert size={14} /> Submit Containment Proposal for Review
              </button>
            </div>

            <div>
              <div style={{ fontWeight: 700, marginBottom: 6 }}>
                Or Propose Benign Authorized Maintenance Dismissal
              </div>
              <p style={{ fontSize: 11, color: "var(--muted)", margin: "0 0 8px" }}>
                Requires independent reviewer confirmation; preserves all historical findings and
                modifies zero resources.
              </p>
              <textarea
                className="textarea"
                rows={3}
                style={{ width: "100%" }}
                value={dismissReason}
                onChange={(e) => setDismissReason(e.target.value)}
                aria-label="Dismissal rationale"
              />
              <button
                type="button"
                className="btn btn-amber"
                style={{ marginTop: 8 }}
                disabled={busy}
                onClick={handleSubmitDismissal}
                data-testid="btn-submit-dismissal"
              >
                <CheckSquare size={14} /> Submit Dismissal Proposal
              </button>
            </div>
          </div>
        )}
      </section>

      {/* Notes & Material Revisions */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
        <section className="panel">
          <h2 className="panel-title" style={{ marginBottom: 8 }}>Case Notes</h2>
          {user.role !== "auditor" && (
            <div style={{ display: "flex", gap: 6, marginBottom: 8 }}>
              <input
                className="input"
                style={{ flex: 1 }}
                placeholder="Add investigator note…"
                value={noteBody}
                onChange={(e) => setNoteBody(e.target.value)}
              />
              <button type="button" className="btn" onClick={handleAddNote} disabled={busy}>
                <MessageSquarePlus size={14} /> Add Note
              </button>
            </div>
          )}
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {incidentDetail.notes.map((n) => (
              <div key={n.id} style={{ padding: 7, borderRadius: 6, background: "var(--panel-alt)" }}>
                <div style={{ fontSize: 11, color: "var(--muted)" }}>
                  [{n.kind}] {n.author_name} ({n.author_role})
                </div>
                <div style={{ fontSize: 12 }}>{n.body}</div>
              </div>
            ))}
          </div>
        </section>

        <section className="panel">
          <h2 className="panel-title" style={{ marginBottom: 8 }}>Material Case Revisions</h2>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {incidentDetail.versions.map((v) => (
              <div key={v.version} style={{ padding: 7, borderRadius: 6, background: "var(--panel-alt)", fontSize: 12 }}>
                <strong className="mono">v{v.version}</strong> • risk={v.risk} • {v.evidence_state}
                <div style={{ color: "var(--muted)", fontSize: 11 }}>{v.summary}</div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
