import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { AlertTriangle, CheckCircle2, PauseCircle, ShieldAlert } from "lucide-react";
import { formatTimeShort } from "../api";
import { GraphSelectionInspector } from "../components/GraphSelectionInspector";
import { IncidentGraph } from "../components/IncidentGraph";
import { TimelineChart } from "../components/TimelineChart";
import type { GraphSelection, IncidentDetail, RunSnapshot, UserInfo } from "../types";

interface OverviewPageProps {
  snapshot: RunSnapshot;
  incidentDetail: IncidentDetail | null;
  user: UserInfo;
  showIst: boolean;
  selectedEventId: number | null;
  onSelectEvent: (eventId: number | null) => void;
}

export function OverviewPage({
  snapshot,
  incidentDetail,
  user,
  showIst,
  selectedEventId,
  onSelectEvent,
}: OverviewPageProps) {
  const navigate = useNavigate();
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [pauseVisual, setPauseVisual] = useState(false);
  const [graphSelection, setGraphSelection] = useState<GraphSelection | null>(null);
  const feedRef = useRef<HTMLDivElement | null>(null);

  const activeIncident = incidentDetail?.incident ?? snapshot.incidents[0] ?? null;

  const { events, findings } = snapshot;

  const findingsByEvent = useMemo(() => {
    const m = new Map<number, typeof findings>();
    for (const f of findings) {
      const list = m.get(f.event_id) ?? [];
      list.push(f);
      m.set(f.event_id, list);
    }
    return m;
  }, [findings]);

  const filteredEvents = useMemo(() => {
    return events.filter((ev) => {
      if (sourceFilter !== "all" && ev.source_id !== sourceFilter) return false;
      if (severityFilter !== "all") {
        const fs = findingsByEvent.get(ev.id) ?? [];
        const hasMatch = fs.some((f) => Boolean(f.reason?.is_outlier || f.reason?.matched));
        if (severityFilter === "flagged" && !hasMatch) return false;
        if (severityFilter === "normal" && hasMatch) return false;
      }
      return true;
    });
  }, [events, sourceFilter, severityFilter, findingsByEvent]);

  const activeGraphSelection: GraphSelection | null = useMemo(() => {
    if (graphSelection) return graphSelection;
    if (selectedEventId != null && incidentDetail) {
      const node = incidentDetail.graph.nodes.find((n) => n.event_id === selectedEventId);
      if (node) return { kind: "node", node };
      const ev = snapshot.events.find((e) => e.id === selectedEventId);
      if (ev) {
        return {
          kind: "node",
          node: {
            id: `event:${ev.id}`,
            kind: "event",
            label: `${ev.action} (${ev.asset})`,
            verified: true,
            event_id: ev.id,
            seq: ev.seq,
          },
        };
      }
    }
    return null;
  }, [graphSelection, selectedEventId, incidentDetail, snapshot.events]);

  useEffect(() => {
    if (!pauseVisual && feedRef.current) {
      feedRef.current.scrollTop = feedRef.current.scrollHeight;
    }
  }, [filteredEvents.length, pauseVisual]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      {/* KPI strip */}
      <div className="kpi-strip" data-testid="kpi-strip">
        <div className="kpi-card">
          <div className="kpi-label">Packet Attempts</div>
          <div className="kpi-value" data-testid="kpi-attempts">{snapshot.metrics.attempts}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Accepted Events</div>
          <div className="kpi-value" style={{ color: "var(--verified)" }} data-testid="kpi-accepted">
            {snapshot.metrics.accepted}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Quarantined</div>
          <div className="kpi-value" style={{ color: "var(--critical)" }} data-testid="kpi-quarantined">
            {snapshot.metrics.quarantined}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Duplicates</div>
          <div className="kpi-value" style={{ color: "var(--pending)" }} data-testid="kpi-duplicates">
            {snapshot.metrics.duplicates}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Active Cases</div>
          <div className="kpi-value" data-testid="kpi-cases">{snapshot.metrics.active_cases}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Pending Decisions</div>
          <div className="kpi-value" style={{ color: "var(--pending)" }} data-testid="kpi-pending">
            {snapshot.metrics.pending_decisions}
          </div>
        </div>
      </div>

      {/* 3-Column Overview Grid */}
      <div className="overview-grid">
        {/* Left: Chronological Feed */}
        <section className="panel" style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: 540 }}>
          <div className="panel-header" style={{ marginBottom: 4 }}>
            <h2 className="panel-title">Telemetry Feed</h2>
            <button
              type="button"
              className={`btn ${pauseVisual ? "btn-amber" : ""}`}
              onClick={() => setPauseVisual((p) => !p)}
              title="Freeze feed scrolling without stopping ingestion"
            >
              <PauseCircle size={13} /> {pauseVisual ? "Frozen" : "Live"}
            </button>
          </div>
          <div style={{ display: "flex", gap: 6 }}>
            <select
              className="select"
              aria-label="Filter by source"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              style={{ flex: 1 }}
            >
              <option value="all">All sources</option>
              <option value="id-collector">Identity</option>
              <option value="edr-collector">Endpoint</option>
              <option value="db-collector">Database</option>
              <option value="cloud-collector">Cloud</option>
              <option value="web-collector">Web App</option>
            </select>
            <select
              className="select"
              aria-label="Filter by finding"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              style={{ flex: 1 }}
            >
              <option value="all">All events</option>
              <option value="flagged">Flagged only</option>
              <option value="normal">Baseline only</option>
            </select>
          </div>

          <div ref={feedRef} style={{ overflowY: "auto", display: "flex", flexDirection: "column", gap: 6, flex: 1 }}>
            {filteredEvents.length === 0 && snapshot.packets.length === 0 && (
              <div style={{ color: "var(--muted)", padding: 12 }}>
                Run is paused at cursor 0. Click Play or Next Event in the top bar.
              </div>
            )}
            {filteredEvents.map((ev) => {
              const fs = findingsByEvent.get(ev.id) ?? [];
              const probeOutcome = ev.action === "access_check" || ev.action === "followup_access_check"
                ? String(ev.details?.outcome ?? "")
                : "";
              const flagged =
                fs.some((f) => Boolean(f.reason?.is_outlier || f.reason?.matched)) ||
                probeOutcome === "allowed";
              const isSelected = ev.id === selectedEventId;
              return (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => {
                    setGraphSelection(null);
                    onSelectEvent(ev.id);
                  }}
                  style={{
                    textAlign: "left",
                    padding: "8px 10px",
                    borderRadius: 6,
                    border: `1px solid ${isSelected ? "var(--pending)" : flagged ? "rgba(237,27,118,0.45)" : "var(--border)"}`,
                    background: isSelected ? "rgba(245,158,11,0.09)" : "var(--panel-alt)",
                    cursor: "pointer",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11 }}>
                    <span className="mono" style={{ color: flagged ? "#ff77b3" : "var(--verified)" }}>
                      {formatTimeShort(ev.event_ms, showIst)}
                    </span>
                    <span className="mono" style={{ color: "var(--muted)" }}>
                      {ev.source_id} #{ev.seq}
                    </span>
                  </div>
                  <div style={{ fontWeight: 600, marginTop: 2 }}>
                    {ev.actor} • {ev.action}{" "}
                    {probeOutcome && (
                      <span style={{ color: probeOutcome === "allowed" ? "#ff77b3" : "#4be0c6" }}>
                        [{probeOutcome.toUpperCase()}]
                      </span>
                    )}{" "}
                    <span style={{ color: "var(--muted)" }}>→ {ev.asset}</span>
                  </div>
                  <div style={{ fontSize: 11, color: "var(--muted)" }}>
                    Session {ev.session_ref} • Host {ev.host}
                  </div>
                </button>
              );
            })}

            {snapshot.packets
              .filter((p) => p.verdict !== "accepted")
              .map((p) => (
                <div
                  key={`q-${p.id}`}
                  style={{
                    padding: "8px 10px",
                    borderRadius: 6,
                    border: "1px dashed var(--critical)",
                    background: "rgba(237,27,118,0.08)",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11 }}>
                    <span style={{ color: "#ff77b3", fontWeight: 700 }}>
                      QUARANTINED ({p.verdict})
                    </span>
                    <span className="mono">{p.channel}</span>
                  </div>
                  <div style={{ fontSize: 11, color: "var(--muted)", marginTop: 3 }}>{p.reason}</div>
                </div>
              ))}
          </div>
        </section>

        {/* Center: Incident Graph + Time Chart */}
        <section style={{ display: "flex", flexDirection: "column", gap: 10, minWidth: 0 }}>
          <div className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">
                  Correlated Episode Graph{" "}
                  {activeIncident ? `— ${activeIncident.case_key}` : ""}
                </h2>
                {activeIncident && (
                  <div
                    style={{
                      fontSize: 11,
                      marginTop: 2,
                      color: ["contained", "monitoring", "resolved", "dismissed"].includes(activeIncident.status)
                        ? "#4be0c6"
                        : "#ff77b3",
                    }}
                  >
                    {["contained", "monitoring", "resolved", "dismissed"].includes(activeIncident.status)
                      ? "● Verified & contained by reviewer"
                      : "● Error path highlighted in red until reviewer approves"}
                  </div>
                )}
              </div>
              {activeIncident && (
                <button
                  type="button"
                  className="btn"
                  onClick={() => navigate("/incidents")}
                >
                  Inspect Full Case →
                </button>
              )}
            </div>
            <IncidentGraph
              nodes={incidentDetail?.graph.nodes ?? []}
              edges={incidentDetail?.graph.edges ?? []}
              selectedEventId={selectedEventId}
              selection={activeGraphSelection}
              incidentStatus={activeIncident?.status}
              onSelectEvent={(eid) => onSelectEvent(eid)}
              onSelectGraphItem={(sel) => {
                setGraphSelection(sel);
                if (sel.kind === "node" && sel.node.event_id != null) {
                  onSelectEvent(sel.node.event_id);
                }
              }}
              height={340}
            />
          </div>

          <div className="panel">
            <div className="panel-header" style={{ marginBottom: 4 }}>
              <h2 className="panel-title">Event &amp; Quarantine Timeline</h2>
              <span style={{ fontSize: 11, color: "var(--muted)" }}>
                ● Verified event &nbsp; ▲ Quarantined packet
              </span>
            </div>
            <TimelineChart events={snapshot.events} packets={snapshot.packets} showIst={showIst} />
          </div>
        </section>

        {/* Right: Evidence & Risk Drawer */}
        <section className="panel" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div className="panel-header" style={{ marginBottom: 2 }}>
            <h2 className="panel-title">Evidence &amp; Risk Drawer</h2>
            {activeIncident && (
              <span
                className={`status-pill ${
                  activeIncident.risk >= 75
                    ? "pill-critical"
                    : activeIncident.risk >= 50
                      ? "pill-pending"
                      : "pill-verified"
                }`}
              >
                Risk {activeIncident.risk} ({activeIncident.factors.severity.toUpperCase()})
              </span>
            )}
          </div>

          {activeIncident ? (
            <>
              <div
                style={{
                  padding: 8,
                  borderRadius: 6,
                  background: "var(--panel-alt)",
                  border: "1px solid var(--border)",
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                  <span>Case Status</span>
                  <strong style={{ textTransform: "uppercase" }}>{activeIncident.status}</strong>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, marginTop: 4 }}>
                  <span>Evidence Quality</span>
                  <span className="mono" style={{ color: activeIncident.evidence_state.includes("warning") || activeIncident.evidence_state.includes("partial") ? "var(--pending)" : "var(--verified)" }}>
                    {activeIncident.evidence_state}
                  </span>
                </div>
                <div style={{ fontSize: 11, color: "var(--muted)", marginTop: 6 }}>
                  {activeIncident.factors.formula}
                </div>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {(["A", "C", "I", "S"] as const).map((k) => {
                  const item = activeIncident.factors.inputs[k];
                  return (
                    <div key={k}>
                      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11 }}>
                        <span>
                          <strong>{k}</strong> ({item.value} × {item.weight})
                        </span>
                        <span className="mono">{item.contribution} pts</span>
                      </div>
                      <div className="bar-track" style={{ marginTop: 2 }}>
                        <div
                          className="bar-fill"
                          style={{
                            width: `${Math.min(100, item.value)}%`,
                            background: item.value >= 80 ? "var(--critical)" : "var(--verified)",
                          }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>

              {activeIncident.factors.missing_stages.length > 0 && (
                <div
                  style={{
                    padding: 8,
                    borderRadius: 6,
                    background: "rgba(245,158,11,0.1)",
                    border: "1px solid rgba(245,158,11,0.4)",
                    fontSize: 12,
                  }}
                >
                  <AlertTriangle size={13} style={{ verticalAlign: "middle", marginRight: 5 }} />
                  Missing stage(s): {activeIncident.factors.missing_stages.join(", ")}. A high
                  score cannot confirm an unverified step.
                </div>
              )}

              {user.role === "analyst" && activeIncident.status === "open" && (
                <button
                  type="button"
                  className="btn btn-critical"
                  onClick={() => navigate("/incidents#proposal-section")}
                >
                  <ShieldAlert size={14} /> Prepare Human Review Proposal
                </button>
              )}
            </>
          ) : (
            <div style={{ color: "var(--muted)", fontSize: 12 }}>
              <CheckCircle2 size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
              No active incidents in this run.
            </div>
          )}

          <div style={{ borderTop: "1px solid var(--border)", paddingTop: 10 }}>
            <GraphSelectionInspector
              selection={activeGraphSelection}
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
      </div>
    </div>
  );
}
