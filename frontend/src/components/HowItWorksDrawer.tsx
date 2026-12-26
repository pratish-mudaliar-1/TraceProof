import { X } from "lucide-react";

interface HowItWorksDrawerProps {
  open: boolean;
  onClose: () => void;
}

export function HowItWorksDrawer({ open, onClose }: HowItWorksDrawerProps) {
  if (!open) return null;

  return (
    <div className="drawer-backdrop" role="dialog" aria-modal="true" aria-label="How TraceProof works">
      <div className="drawer-panel">
        <div className="panel-header">
          <h2 className="panel-title">How TraceProof Works &amp; Security Limits</h2>
          <button type="button" className="btn" onClick={onClose} aria-label="Close drawer">
            <X size={14} /> Close
          </button>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <section className="panel">
            <h3 style={{ margin: "0 0 6px", color: "var(--verified)", fontSize: 13 }}>
              1. ML-DSA-65 (NIST FIPS 204) Packet Integrity
            </h3>
            <p style={{ margin: 0, color: "var(--muted)" }}>
              Every simulated collector signs canonical UTF-8 JSON bytes using a classical CPU
              ML-DSA-65 private key (3,309-byte signature). Verification establishes that exact
              bytes came from a pinned key—it does <strong>not</strong> prove a compromised endpoint
              told the truth, provide encryption, or stop replay without sequence/event-UID checks.
            </p>
          </section>

          <section className="panel">
            <h3 style={{ margin: "0 0 6px", color: "var(--info)", fontSize: 13 }}>
              2. IsolationForest Baseline vs Rules
            </h3>
            <p style={{ margin: 0, color: "var(--muted)" }}>
              The ML model is trained once on 1,500 synthetic baseline logins (seed=42,
              contamination=0.02) over [recent_failures, hour_utc, device_count]. A negative
              decision_function score means the login is rare relative to baseline ranges—never an
              attack probability. Deterministic rules detect admin role changes, lateral movement
              across hosts, bulk reads &ge; 1,000 MB, cloud admin policy changes, cloud storage
              reads &ge; 1,000 MB, and web login failure bursts (10+ failed attempts) separately.
            </p>
          </section>

          <section className="panel">
            <h3 style={{ margin: "0 0 6px", color: "var(--pending)", fontSize: 13 }}>
              3. Human-in-the-Loop Authorization
            </h3>
            <p style={{ margin: 0, color: "var(--muted)" }}>
              Automated detection never revokes sessions or isolates endpoints. Analysts propose a
              canonical SHA3-256 plan; a separate reviewer confirms with fresh password
              authentication inside a serialized SQLite BEGIN IMMEDIATE transaction before 120s
              real-time expiry.
            </p>
          </section>

          <section className="panel">
            <h3 style={{ margin: "0 0 6px", color: "var(--critical)", fontSize: 13 }}>
              4. Simulation &amp; Audit Trust Boundaries
            </h3>
            <p style={{ margin: 0, color: "var(--muted)" }}>
              All entities (U102, S501, WS-07, DB-02) live solely inside local SQLite. Local
              triggers and SHA3-256 chains detect application-level edits, while offline report
              verification requires an independently supplied trusted public key.
            </p>
          </section>
        </div>
      </div>
    </div>
  );
}
