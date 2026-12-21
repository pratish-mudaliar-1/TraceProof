import { useState } from "react";
import { ArchiveRestore, RefreshCw, ShieldAlert } from "lucide-react";
import { api, formatUtcAndIst } from "../api";
import type { RunSnapshot, UserInfo } from "../types";

interface EvidencePageProps {
  snapshot: RunSnapshot;
  user: UserInfo;
  showIst: boolean;
  onRefresh: () => void;
}

export function EvidencePage({ snapshot, user, showIst, onRefresh }: EvidencePageProps) {
  const [selectedPacketId, setSelectedPacketId] = useState<number | null>(null);
  const [packetDetail, setPacketDetail] = useState<Record<string, unknown> | null>(null);
  const [reverifyRes, setReverifyRes] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);

  const inspectPacket = async (pid: number) => {
    setSelectedPacketId(pid);
    setReverifyRes(null);
    setError(null);
    try {
      const detail = await api.packetDetail(pid);
      setPacketDetail(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load packet");
    }
  };

  const handleReverify = async (pid: number) => {
    setError(null);
    try {
      const res = await api.reverifyPacket(pid);
      setReverifyRes(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Reverification failed");
    }
  };

  const handleRetrieveArchive = async () => {
    setError(null);
    try {
      await api.control(snapshot.run.id, { action: "retrieve_archive" });
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Archive retrieval failed");
    }
  };

  const unretrievedArchive = snapshot.archive_copies.some((a) => a.retrieved === 0);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {error && (
        <div className="panel" style={{ borderColor: "var(--critical)", color: "#ff77b3" }}>
          {error}
        </div>
      )}

      {/* Streams & Sequence Gaps */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Collector Sequence Streams</h2>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Last Seq</th>
                  <th>Next Expected</th>
                </tr>
              </thead>
              <tbody>
                {snapshot.streams.map((s) => (
                  <tr key={s.source_id}>
                    <td className="mono">{s.source_id}</td>
                    <td className="mono">{s.last_seq}</td>
                    <td className="mono">{s.next_expected_seq}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Sequence Gaps &amp; Archive Copies</h2>
            {unretrievedArchive && user.role !== "auditor" && (
              <button
                type="button"
                className="btn btn-amber"
                onClick={handleRetrieveArchive}
                data-testid="btn-retrieve-archive"
              >
                <ArchiveRestore size={13} /> Retrieve Pristine Archive Copy
              </button>
            )}
          </div>
          {snapshot.source_gaps.length === 0 ? (
            <div style={{ color: "var(--muted)", fontSize: 12 }}>No sequence gaps detected.</div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {snapshot.source_gaps.map((g) => (
                <div key={g.id} style={{ padding: 7, borderRadius: 6, background: "var(--panel-alt)", fontSize: 12 }}>
                  <span className="mono">{g.source_id}</span> seq {g.seq_start}..{g.seq_end} —{" "}
                  <span className={`status-pill ${g.status === "filled" ? "pill-verified" : "pill-critical"}`}>
                    {g.status}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Packet Ledger */}
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Packet Ingestion &amp; Quarantine Ledger</h2>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Packet</th>
                <th>Channel</th>
                <th>Key Hint</th>
                <th>Verdict</th>
                <th>Sig Bytes</th>
                <th>Reason</th>
                <th>Inspect</th>
              </tr>
            </thead>
            <tbody>
              {snapshot.packets.map((p) => (
                <tr key={p.id} className={selectedPacketId === p.id ? "selected-row" : ""}>
                  <td className="mono">#{p.id}</td>
                  <td className="mono">{p.channel}</td>
                  <td className="mono">{p.key_hint ?? "-"}</td>
                  <td>
                    <span className={`status-pill ${p.verdict === "accepted" ? "pill-verified" : "pill-critical"}`}>
                      {p.verdict}
                    </span>
                  </td>
                  <td className="mono">{p.sig_bytes}</td>
                  <td>{p.reason}</td>
                  <td>
                    <button type="button" className="btn" onClick={() => inspectPacket(p.id)}>
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Packet Detail Inspector */}
      {packetDetail && (
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Packet #{String((packetDetail.packet as Record<string, unknown>).id)} Cryptographic Detail</h2>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => handleReverify(Number((packetDetail.packet as Record<string, unknown>).id))}
            >
              <RefreshCw size={13} /> Reverify ML-DSA-65 Signature
            </button>
          </div>
          {reverifyRes && (
            <div
              style={{
                padding: 8,
                marginBottom: 8,
                borderRadius: 6,
                background: reverifyRes.signature_valid ? "rgba(31,181,156,0.12)" : "rgba(237,27,118,0.12)",
                border: `1px solid ${reverifyRes.signature_valid ? "var(--verified)" : "var(--critical)"}`,
              }}
            >
              Reverify Result: <strong>{reverifyRes.signature_valid ? "VALID" : "INVALID"}</strong> •{" "}
              {String(reverifyRes.reason)} ({String(reverifyRes.signature_bytes)}B)
            </div>
          )}
          {Boolean((packetDetail.packet as Record<string, unknown>).unauthenticated_preview) && (
            <div
              style={{
                padding: 8,
                marginBottom: 8,
                borderRadius: 6,
                border: "1px dashed var(--critical)",
                background: "rgba(237,27,118,0.08)",
              }}
            >
              <div style={{ fontWeight: 700, color: "#ff77b3", marginBottom: 4 }}>
                <ShieldAlert size={13} style={{ verticalAlign: "middle", marginRight: 4 }} />
                UNAUTHENTICATED QUARANTINE PREVIEW (NEVER TRUSTED AS EVIDENCE)
              </div>
              <pre className="mono" style={{ margin: 0, whiteSpace: "pre-wrap", fontSize: 11 }}>
                {String((packetDetail.packet as Record<string, unknown>).unauthenticated_preview)}
              </pre>
            </div>
          )}
          <div style={{ fontSize: 12, color: "var(--muted)", marginBottom: 6 }}>
            Received: {formatUtcAndIst(Number((packetDetail.packet as Record<string, unknown>).received_at), showIst)} • SHA3-256:{" "}
            <span className="mono">{String((packetDetail.packet as Record<string, unknown>).raw_sha3)}</span>
          </div>
          {Boolean((packetDetail.packet as Record<string, unknown>).verified_payload) && (
            <pre className="mono" style={{ margin: 0, padding: 8, background: "var(--bg)", borderRadius: 6, overflowX: "auto", fontSize: 11 }}>
              {JSON.stringify((packetDetail.packet as Record<string, unknown>).verified_payload, null, 2)}
            </pre>
          )}
        </section>
      )}
    </div>
  );
}
