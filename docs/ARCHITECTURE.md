# TraceProof Architecture & Trust Boundaries

## System Overview

TraceProof runs as a **single-origin local application** bound strictly to loopback (`127.0.0.1:8000`):
- **FastAPI Backend (`backend/`)**: Serves `/api/v1/*`, authenticated `/ws/runs/{id}?after=cursor`, and the compiled React SPA (`frontend/dist/`).
- **SQLite Persistence (`runtime/traceproof.db`)**: WAL mode, `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout=5000`, serialized `BEGIN IMMEDIATE` writes, append-only triggers, and a migration ledger (`schema_migrations`).
- **Private Key Store (`runtime/keys/`)**: Directory `0700`, PKCS#8 PEM files `0600` (optionally encrypted via `TRACEPROOF_KEY_PASSPHRASE`). Private keys are never stored in SQLite, API responses, or logs.

```
[Simulated Collectors] --(ML-DSA-65 signed raw bytes + detached sig)--> [Ingestion Gate]
                                                                               |
       +---(Quarantine: bad_signature / duplicate / conflict / unknown_key)----+
       |                                                                       |
       v                                                                       v (accepted only)
 [packets table] <---(support_only trigger blocks unverified)---> [events + findings + incidents]
                                                                               |
       [Analyst Session] --(canonical SHA3-256 plan)--> [approvals (pending, 120s TTL)]
                                                                               |
       [Reviewer Session] --(fresh pw + BEGIN IMMEDIATE)--> [effects + resource_history]
```

## Trust Boundaries & Security Limits

1. **Same-Host Simulation Assumption**: Collectors, verifier, database, and UI run on the same local workstation (`127.0.0.1`). File permissions (`0700`/`0600`) protect private keys from unprivileged local users, not from the workstation owner or root/Administrator.
2. **ML-DSA-65 (NIST FIPS 204) Scope**:
   - Proves exact canonical UTF-8 JSON bytes were signed by a pinned key (`k-id-collector-v1`, `k-edr-collector-v1`, `k-db-collector-v1`, `k-cloud-collector-v1`, `k-web-collector-v1`, `k-report-signer-v1`, `k-checkpoint-signer-v1`).
   - Does **not** prove an endpoint was honest, does **not** encrypt data, and does **not** detect replay without per-run `event_uid` and per-source monotonic `seq` tracking.
3. **IsolationForest vs Deterministic Rules**:
   - Trained once on 1,500 synthetic baseline rows (`random.Random(42)`, `IsolationForest(random_state=42, contamination=0.02)`), never on live run events.
   - Outputs feature rarity relative to synthetic baseline `[0..2, 8..19, 1..2]` — never attack probability or causal intent.
   - Deterministic rules (`admin_grant`, `lateral_move`, `bulk_read >= 1000 MB`, `cloud_admin_grant`, `cloud_bulk_read`, `web_bruteforce`) and NetworkX 15-minute ordered-subsequence correlation execute independently.
4. **Human-in-the-Loop Enforcement**:
   - Automatic detectors cannot mutate `resources`.
   - `approvals` enforces `reviewer <> proposer`, non-empty reason, fresh password confirmation, `decided_at < expires_at`, and `case_version` / resource `version` matching inside `BEGIN IMMEDIATE`.
   - `effects` has an `approval_required` trigger requiring `approvals.state = 'approved'`.
5. **Audit & Export Verification**:
   - `audit` links every row in a global SHA3-256 hash chain from `TRACEPROOF_AUDIT_GENESIS_V1`, protected by SQLite `immutable_*` triggers and signed periodic `checkpoint_records`. Local triggers cannot stop a privileged host user from rewriting the DB file; external signed checkpoints mitigate silent truncation.
   - Exported report verification (`make verify` / `/api/v1/reports/verify`) strictly requires an out-of-band trusted public key and never trusts keys bundled inside the ZIP.
