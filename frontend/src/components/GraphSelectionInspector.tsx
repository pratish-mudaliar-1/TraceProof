import { X } from "lucide-react";
import { formatUtcAndIst } from "../api";
import type {
  GraphSelection,
  IncidentDetail,
  RunSnapshot,
} from "../types";

interface GraphSelectionInspectorProps {
  selection: GraphSelection | null;
  snapshot: RunSnapshot;
  incidentDetail: IncidentDetail | null;
  showIst: boolean;
  onClear?: () => void;
}

const ASSET_SENSITIVITY_MAP: Record<string, number> = {
  "DB-02": 90,
  "WS-07": 60,
  identity: 50,
  IdP: 50,
  "DB-01": 40,
  "WS-12": 30,
};

export function GraphSelectionInspector({
  selection,
  snapshot,
  incidentDetail,
  showIst,
  onClear,
}: GraphSelectionInspectorProps) {
  if (!selection) {
    return (
      <div
        style={{
          padding: 9,
          borderRadius: 6,
          background: "var(--panel-alt)",
          border: "1px dashed var(--border)",
          fontSize: 12,
          color: "var(--muted)",
        }}
        data-testid="graph-inspector-empty"
      >
        Click any node (actor, session, event, gap, host, asset) or link in the graph to inspect
        its evidence, status, and issue details.
      </div>
    );
  }

  const inc = incidentDetail?.incident ?? snapshot.incidents[0] ?? null;
  const approved =
    inc != null &&
    ["contained", "monitoring", "resolved", "dismissed"].includes(inc.status);

  if (selection.kind === "edge") {
    const { edge } = selection;
    const isGap = edge.kind === "gap_link";
    const isAttackEdge = edge.kind === "stage_link" || isGap;
    return (
      <div
        style={{
          padding: 10,
          borderRadius: 6,
          background: "var(--panel-alt)",
          border: `1px solid ${isGap || (isAttackEdge && !approved) ? "var(--critical)" : "var(--verified)"}`,
          display: "flex",
          flexDirection: "column",
          gap: 6,
          fontSize: 12,
        }}
        data-testid="graph-inspector-panel"
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <strong>
            Graph Link: <span className="mono">{edge.source}</span> →{" "}
            <span className="mono">{edge.target}</span>
          </strong>
          {onClear && (
            <button type="button" className="btn" onClick={onClear} aria-label="Clear selection">
              <X size={12} />
            </button>
          )}
        </div>
        <div>
          <span
            className={`status-pill ${
              isGap || (isAttackEdge && !approved) ? "pill-critical" : "pill-verified"
            }`}
          >
            {edge.kind} • {isGap ? "UNVERIFIED GAP" : approved ? "APPROVED / CONTAINED" : "UNCONTAINED"}
          </span>
        </div>
        <div>
          <strong>Label:</strong> {edge.label}
        </div>
        {edge.elapsed_ms != null && (
          <div>
            <strong>Elapsed Time:</strong> {(edge.elapsed_ms / 1000).toFixed(1)}s (within 900s
            correlation window)
          </div>
        )}
        {edge.explanation && (
          <div style={{ color: "var(--muted)" }}>{edge.explanation}</div>
        )}
      </div>
    );
  }

  const { node } = selection;

  // 1. Event node
  if (node.kind === "event" && node.event_id != null) {
    const ev = snapshot.events.find((e) => e.id === node.event_id);
    const findings = snapshot.findings.filter((f) => f.event_id === node.event_id);
    const pkt = ev ? snapshot.packets.find((p) => p.id === ev.packet_id) : null;
    const isErr = Boolean(node.stage) || Boolean(node.in_chain);
    return (
      <div
        style={{
          padding: 10,
          borderRadius: 6,
          background: "var(--panel-alt)",
          border: `1px solid ${isErr && !approved ? "var(--critical)" : "var(--verified)"}`,
          display: "flex",
          flexDirection: "column",
          gap: 6,
          fontSize: 12,
        }}
        data-testid="graph-inspector-panel"
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <strong>
            Event #{ev?.seq ?? node.seq}: {ev?.action ?? node.label}
          </strong>
          {onClear && (
            <button type="button" className="btn" onClick={onClear} aria-label="Clear selection">
              <X size={12} />
            </button>
          )}
        </div>
        <div>
          <span className={`status-pill ${isErr && !approved ? "pill-critical" : "pill-verified"}`}>
            {isErr
              ? approved
                ? `Stage: ${node.stage ?? "chain"} (Contained)`
                : `Issue Stage: ${node.stage ?? "chain"} (Uncontained)`
              : "Baseline Event"}
          </span>
        </div>
        {ev && (
          <>
            <div className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>
              {formatUtcAndIst(ev.event_ms, showIst)} • {ev.source_id}
            </div>
            <div>
              Actor <strong className="mono">{ev.actor}</strong> • Session{" "}
              <strong className="mono">{ev.session_ref}</strong> • Host{" "}
              <strong className="mono">{ev.host}</strong> • Asset{" "}
              <strong className="mono">{ev.asset}</strong>
            </div>
            <div className="mono" style={{ fontSize: 11, color: "var(--muted)", wordBreak: "break-all" }}>
              Key: {ev.key_id} • Sig: {pkt?.sig_bytes ?? "?"}B • SHA3: {ev.sha3.slice(0, 20)}…
            </div>
            <pre
              className="mono"
              style={{
                margin: 0,
                padding: 8,
                borderRadius: 6,
                background: "var(--bg)",
                border: "1px solid var(--border)",
                fontSize: 11,
                overflowX: "auto",
              }}
            >
              {JSON.stringify(ev.details, null, 2)}
            </pre>
          </>
        )}
        {findings.map((f) => (
          <div
            key={f.id}
            style={{
              padding: 7,
              borderRadius: 6,
              background: "var(--bg)",
              border: `1px solid ${f.reason?.is_outlier || f.reason?.matched ? "var(--critical)" : "var(--border)"}`,
              fontSize: 11,
            }}
          >
            <strong>{f.detector}</strong> ({f.version}) • score={f.score}
            <div style={{ color: "var(--muted)", marginTop: 2 }}>
              {String(f.reason?.summary ?? "")}
            </div>
          </div>
        ))}
      </div>
    );
  }

  // 2. Gap node
  if (node.kind === "gap") {
    const quarantined = snapshot.packets.filter((p) => p.verdict !== "accepted");
    return (
      <div
        style={{
          padding: 10,
          borderRadius: 6,
          background: "rgba(237,27,118,0.1)",
          border: "1px dashed var(--critical)",
          display: "flex",
          flexDirection: "column",
          gap: 6,
          fontSize: 12,
        }}
        data-testid="graph-inspector-panel"
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <strong style={{ color: "#ff77b3" }}>Missing Stage Gap: {node.stage ?? node.label}</strong>
          {onClear && (
            <button type="button" className="btn" onClick={onClear} aria-label="Clear selection">
              <X size={12} />
            </button>
          )}
        </div>
        <div>
          This stage is <strong>unverified / missing</strong>. TraceProof never turns missing or
          quarantined telemetry into confirmed support events.
        </div>
        {quarantined.length > 0 && (
          <div style={{ fontSize: 11 }}>
            <strong>Related Quarantine Warnings ({quarantined.length}):</strong>
            {quarantined.map((q) => (
              <div key={q.id} style={{ color: "var(--muted)", marginTop: 2 }}>
                • Packet #{q.id} ({q.channel}): <strong>{q.verdict}</strong> — {q.reason}
              </div>
            ))}
          </div>
        )}
        {snapshot.source_gaps.length > 0 && (
          <div style={{ fontSize: 11 }}>
            <strong>Source Sequence Gaps:</strong>
            {snapshot.source_gaps.map((g) => (
              <div key={g.id} style={{ color: "var(--muted)", marginTop: 2 }}>
                • {g.source_id} seq {g.seq_start}..{g.seq_end} ({g.status})
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  // 3. Actor / Session / Host / Asset nodes
  const targetName = node.label;
  const resource = snapshot.resources.find((r) => r.target === targetName);
  const relatedEvents = snapshot.events.filter(
    (e) =>
      (node.kind === "actor" && e.actor === targetName) ||
      (node.kind === "session" && e.session_ref === targetName) ||
      (node.kind === "host" && e.host === targetName) ||
      (node.kind === "asset" && e.asset === targetName)
  );
  const relatedFindings = snapshot.findings.filter((f) =>
    relatedEvents.some((e) => e.id === f.event_id) &&
    Boolean(f.reason?.is_outlier || f.reason?.matched)
  );
  const sensitivity = ASSET_SENSITIVITY_MAP[targetName];

  return (
    <div
      style={{
        padding: 10,
        borderRadius: 6,
        background: "var(--panel-alt)",
        border: `1px solid ${relatedFindings.length > 0 && !approved ? "var(--critical)" : "var(--verified)"}`,
        display: "flex",
        flexDirection: "column",
        gap: 6,
        fontSize: 12,
      }}
      data-testid="graph-inspector-panel"
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <strong>
          {node.kind.toUpperCase()}: <span className="mono">{targetName}</span>
        </strong>
        {onClear && (
          <button type="button" className="btn" onClick={onClear} aria-label="Clear selection">
            <X size={12} />
          </button>
        )}
      </div>

      {resource && (
        <div>
          <strong>Current Resource State:</strong>{" "}
          <span
            className={`status-pill ${
              resource.state === "active" ? "pill-verified" : "pill-critical"
            }`}
          >
            {resource.state} (v{resource.version})
          </span>
        </div>
      )}

      {sensitivity != null && (
        <div>
          <strong>Policy Asset Sensitivity:</strong> {sensitivity} / 100
        </div>
      )}

      <div>
        <strong>Linked Events ({relatedEvents.length}):</strong>{" "}
        <span className="mono" style={{ color: "var(--muted)" }}>
          {relatedEvents.map((e) => `${e.action}(#${e.seq})`).join(", ") || "None"}
        </span>
      </div>

      {relatedFindings.length > 0 ? (
        <div style={{ fontSize: 11 }}>
          <strong style={{ color: approved ? "#4be0c6" : "#ff77b3" }}>
            {approved ? "Contained Issue Summary:" : "Active Issue Details:"}
          </strong>
          {relatedFindings.map((f) => (
            <div key={f.id} style={{ color: "var(--muted)", marginTop: 2 }}>
              • {String(f.reason?.summary ?? f.detector)}
            </div>
          ))}
        </div>
      ) : (
        <div style={{ color: "var(--muted)", fontSize: 11 }}>
          No anomalous findings directly flagged on this {node.kind}.
        </div>
      )}
    </div>
  );
}

