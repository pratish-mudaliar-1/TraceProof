# TraceProof

**`SIMULATION • LOCAL DATA`** — A local, defensive incident investigation simulator built for **HackCrypt 2.0 (PS-01)**.

TraceProof demonstrates how separate identity, endpoint, and database telemetry streams can be cryptographically authenticated, analyzed for anomalous behavior and multi-stage attack chains, contained only through **two-person human-in-the-loop authorization**, audited with tamper-evident hash chains, and exported as **independently verifiable incident reports**.

> [!IMPORTANT]
> **Simulation & Scope Notice:** All actors (`U102`, `U200`), sessions (`S501`, `S502`), hosts (`WS-07`, `WS-12`), and databases (`DB-02`, `DB-01`) are synthetic records inside a local SQLite database. TraceProof binds exclusively to loopback (`127.0.0.1`), makes no external network calls, executes no shell commands from API requests, and never touches real OS users, logs, or network interfaces.

---

## Table of Contents
1. [Key Capabilities](#key-capabilities)
2. [System Architecture & Trust Boundaries](#system-architecture--trust-boundaries)
3. [Cryptographic Integrity & Ingestion Pipeline](#cryptographic-integrity--ingestion-pipeline)
4. [ML Anomaly Detection, Graph Correlation & Risk Policy](#ml-anomaly-detection-graph-correlation--risk-policy)
5. [Human-in-the-Loop Intervention Lifecycle](#human-in-the-loop-intervention-lifecycle)
6. [Database Schema & Append-Only Audit Chain](#database-schema--append-only-audit-chain)
7. [Signed Report Export & Offline Verification](#signed-report-export--offline-verification)
8. [Built-In Simulation Scenarios](#built-in-simulation-scenarios)
9. [Repository Layout](#repository-layout)
10. [Quick Start & Commands](#quick-start--commands)
11. [API Surface](#api-surface)
12. [Verified Test Results & Known Limitations](#verified-test-results--known-limitations)

---

## Key Capabilities

| Area | Implementation |
| :--- | :--- |
| **Post-Quantum Telemetry Signing** | Real **ML-DSA-65 (NIST FIPS 204)** signatures (`3,309` bytes) over canonical UTF-8 JSON envelopes using `cryptography`, verified against server-pinned public keys. |
| **Replay, Conflict & Gap Tracking** | Strict per-run `event_uid` and per-source monotonic `seq` validation distinguishes duplicates, conflicting sequence reuse, missing gaps, and late arrivals. |
| **Unsupervised ML + Rules** | `IsolationForest(random_state=42, contamination=0.02)` trained on `1,500` synthetic baseline logins (`random.Random(42)`), cleanly separated from deterministic rules: admin grant, lateral movement across hosts, bulk read (`>= 1,000 MB`), cloud admin policy change, cloud storage read (`>= 1,000 MB`), and web login failure burst (`>= 10` failures). |
| **Episode Correlation** | **NetworkX** directed graph links ordered subsequences (`anomalous_login -> admin_grant -> [lateral_move] -> bulk_read`) within a `15`-minute inclusive window per `(actor, session_ref)`. `lateral_move` joins the chain when a lateral event is present. Web and cloud rule matches fill the matching chain stages too. |
| **Two-Person Authorization** | Server-enforced RBAC (`analyst`, `reviewer`, `auditor`), Argon2id passwords, HttpOnly SameSite cookies, CSRF tokens, `120`s real-time approval expiry, and atomic `BEGIN IMMEDIATE` execution. |
| **Tamper-Evident Audit & Reports** | Global **SHA3-256** audit hash chain with signed **ML-DSA-65** checkpoints, plus downloadable `PDF + manifest.json + manifest.sig + evidence` ZIP bundles with offline verification. |
| **Operations Workspace** | Single-origin React + TypeScript dark workspace (`#0B0B0D` / `#1A1A20` / `#ED1B76` / `#1FB59C`) with a **Clean Normal Baseline** default mode, an interactive **Attack Studio** window (on-demand threat injection buttons + comparison matrix), click-anywhere `@xyflow/react` attack graphs, Apache ECharts timelines, WebSocket streaming + polling fallback, and locally bundled Inter / JetBrains Mono fonts. |

---

## System Architecture & Trust Boundaries

TraceProof runs as a **single-origin local web application** (`uvicorn` single worker bound to `127.0.0.1:8000`) serving the FastAPI REST API, authenticated WebSocket stream, and compiled React SPA (`frontend/dist/`).

```mermaid
flowchart LR
    subgraph Collectors["Simulated Collectors (Local Process)"]
        ID["id-collector\n(Identity / IdP)"]
        EDR["edr-collector\n(Endpoint / EDR)"]
        DB["db-collector\n(Database Audit)"]
        CLD["cloud-collector\n(Cloud Audit)"]
        WEB["web-collector\n(Web App / WAF)"]
    end

    subgraph Gate["Ingestion & Verification Gate"]
        B64["Strict Base64 & JSON Parser"]
        PQC["ML-DSA-65 Verifier\n(Pinned SPKI Public Keys)"]
        SEQ["Replay / Conflict /\nGap Tracker"]
    end

    subgraph Core["Detection, Correlation & State (SQLite WAL)"]
        PKT[("packets\n(Append-Only)")]
        EVT[("events\n(verified_only trigger)")]
        ML["IsolationForest + Rules\n(findings)"]
        NX["NetworkX 15m Graph\n(incidents + risk)"]
        RES[("resources\n(S501, WS-07, DB-02)")]
    end

    subgraph HITL["Human-in-the-Loop Authorization"]
        AN["Analyst Session\n(Propose Plan)"]
        REV["Reviewer Session\n(Fresh Password + Decide)"]
        TX["BEGIN IMMEDIATE\nAtomic Apply"]
    end

    ID & EDR & DB & CLD & WEB -->|"Canonical UTF-8 JSON + 3,309B sig"| B64 --> PQC --> SEQ
    SEQ -->|"bad_signature / duplicate /\nconflict / unknown_key"| PKT
    SEQ -->|"accepted"| PKT --> EVT --> ML --> NX
    NX -->|"Critical Match\n(No auto-action)"| AN -->|"SHA3-256 Plan\n(120s TTL)"| REV --> TX --> RES
```

### Trust Boundaries
1. **Unverified Packets Never Become Events**: SQLite trigger `verified_only` aborts any `events` insert unless the referenced packet has `verdict='accepted'` and matching `channel` and `key_hint`. Trigger `support_only` blocks linking quarantined packets as `'support'` evidence.
2. **Packets Cannot Supply Their Own Keys**: Public keys are pinned per source at setup (`signing_keys`). Any unknown `key_hint`, mismatched `purpose`, or retired key is quarantined immediately.
3. **Automation Cannot Mutate Resources**: Detectors and the correlation graph only open/update incidents and alerts. Resource changes (`revoke_session`, `isolate_host`, `release_host`, `provision_session`) can only be written inside `decide_approval` (`BEGIN IMMEDIATE`) and require `approvals.state = 'approved'` enforced by the `approval_required` SQLite trigger.
4. **Same-Host Simulation Boundary**: Private keys live in `runtime/keys/` (`0700` dir, `0600` files, optionally encrypted with `TRACEPROOF_KEY_PASSPHRASE`), never in SQLite or API responses. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full threat-model notes.

---

## Cryptographic Integrity & Ingestion Pipeline

Implemented in [backend/crypto.py](backend/crypto.py) and [backend/ingestion.py](backend/ingestion.py):

- **Algorithm**: `MLDSA65PrivateKey` / `MLDSA65PublicKey` (NIST FIPS 204), verified on startup via a live sign/verify + PKCS#8/SPKI reload smoke test (`3,309`-byte signatures). If ML-DSA-65 is unavailable, ingestion is blocked rather than silently substituting another algorithm.
- **Separate Key Purposes**:
  - Event collectors: `k-id-collector-v1`, `k-edr-collector-v1`, `k-db-collector-v1`, `k-cloud-collector-v1`, `k-web-collector-v1` (`purpose='event'`)
  - Export bundles: `k-report-signer-v1` (`purpose='report'`, enforced by `report_key_purpose` trigger)
  - Audit checkpoints: `k-checkpoint-signer-v1` (`purpose='checkpoint'`, enforced by `checkpoint_key_purpose` trigger)
- **Canonical Envelope**: Fixed schema (`schema_version`, `run_id`, `source_id`, `key_id`, `event_uid`, `seq`, `event_ms`, `actor`, `session_ref`, `host`, `asset`, `action`, `details`) serialized with sorted keys and compact UTF-8 separators (`allow_nan=False`). Duplicate JSON keys and non-integer metrics are rejected.
- **Explicit Packet Verdicts**: Every attempt is persisted in `packets` with one of `accepted`, `bad_signature`, `duplicate`, `conflict`, `unknown_key`, `malformed`, `wrong_context`, or `retired_key`. Invalid packets never consume valid `seq` slots.

> [!NOTE]
> **What ML-DSA-65 Proves (and Does Not Prove):** A valid signature proves exact bytes came from a holder of the pinned key. It does **not** prove an endpoint told the truth, provide confidentiality/encryption, or prevent replay alone (replay protection comes from per-run `event_uid` and per-source `seq` uniqueness).

---

## ML Anomaly Detection, Graph Correlation & Risk Policy

Implemented in [backend/ml.py](backend/ml.py) and [backend/correlation.py](backend/correlation.py):

1. **IsolationForest Baseline (`iforest-v1.0-seed42`)**:
   - Trained once at initialization on `1,500` synthetic rows generated deterministically with `random.Random(42)`:
     - `recent_failures`: `rng.choice([0, 0, 0, 1, 2])` (range `[0, 2]`)
     - `hour_utc`: `rng.randint(8, 19)` (working hours `[8, 19]`)
     - `device_count`: `rng.choice([1, 1, 2])` (range `[1, 2]`)
   - Never trained on live simulation runs.
   - Scores identity `login` events: `[12, 2, 6]` yields `decision_function = -0.012841` (`predict = -1`, outlier); routine `[0, 13, 1]` yields `+0.163421` (`predict = 1`, inlier). Explanations report deviations from training ranges rather than claiming causal intent or attack probabilities.
2. **Deterministic Rules**:
   - `rule_admin_grant`: endpoint `role_change` granting `admin` / privileged roles.
   - `rule_bulk_read`: database `bulk_read` with `volume_mb >= 1000`.
3. **NetworkX Directed Graph & Windowing**:
   - Groups accepted events into `(actor, session_ref)` episodes (avoiding brittle IP-only joins).
   - Searches for ordered subsequences (`anomalous_login -> admin_grant -> bulk_read`) within `<= 900,000 ms` (`15` minutes inclusive) so unrelated interleaved traffic cannot break a match.
   - Missing or quarantined stages render explicitly as dashed `MISSING` gap nodes—never fabricated as confirmed events.
4. **Transparent Policy Risk Formula**:
   $$R = 0.30 A + 0.30 C + 0.20 I + 0.20 S$$
   - $A \in \{0, 100\}$: anomalous login detected
   - $C \in \{0, 50, 100\}$: $100$ for 3-stage match in window, $50$ for 2-stage ordered match, $0$ otherwise
   - $I \in \{0, 60, 100\}$: $100$ for verified bulk read (`>= 1,000 MB`) or cloud storage read, $60$ for admin grant or lateral movement alone
   - $S$: max seeded asset sensitivity (`DB-02 = 90`, `WS-07 = 60`, `identity = 50`)
   - **Original complete chain (`original_chain`)**: $0.30(100) + 0.30(100) + 0.20(100) + 0.20(90) = 98.0$ (`critical`, since `<25` low, `<50` medium, `<75` high, `>=75` critical).

---

## Human-in-the-Loop Intervention Lifecycle

Implemented in [backend/lifecycle.py](backend/lifecycle.py) and [backend/auth.py](backend/auth.py):

```mermaid
stateDiagram-v2
    [*] --> open: Critical/Partial Incident Opened
    open --> review: Analyst Submits Canonical Plan (SHA3-256)
    review --> open: Reviewer Rejects / Requests Evidence / 120s Expiry / Stale
    review --> contained: Reviewer Approves (Fresh Password + BEGIN IMMEDIATE)
    contained --> monitoring: Simulated Health Check Passes
    monitoring --> open: Renewed Suspicious Activity
    monitoring --> review: Analyst Proposes Recovery (After Clean Interval)
    review --> monitoring: Reviewer Approves Recovery (Release WS-07 + New S502)
    monitoring --> resolved: Analyst Resolution Notes (S501 Stays Revoked)
    open --> dismissed: Analyst & Reviewer Dismiss Authorized Maintenance
```

- **Zero Self-Approval**: Enforced in SQLite (`CHECK(reviewer IS NULL OR reviewer<>proposer)`) and server RBAC (`analyst` proposes, `reviewer` decides, `auditor` is strictly read-only).
- **120-Second Real-Time Expiry**: Pending requests expire on real server wall-clock time even when virtual simulation playback is paused, returning `410 Gone` on late decisions and changing zero resources.
- **Stale & Concurrency Protection**: Decisions execute inside serialized `BEGIN IMMEDIATE` transactions with `Idempotency-Key` support, checking incident `version` and resource `version` (`409 Conflict` if drifted or already decided).
- **Permanent Session Revocation**: Once `S501` is revoked, it remains permanently invalid; recovery requires provisioning a fresh session (`S502`) after passing health checks and the virtual monitoring interval.

---

## Database Schema & Append-Only Audit Chain

SQLite runs with `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`, and `WAL` mode:

- [sql/001_init.sql](sql/001_init.sql) — Core tables (`users`, `sessions`, `runs`, `sources`, `signing_keys`, `packets`, `events`, `findings`, `incidents`, `evidence`, `resources`, `approvals`, `effects`, `audit`, `reports`, `outbox`), `approval_history` view, and `immutable_*` update/delete triggers.
- [sql/002_extensions.sql](sql/002_extensions.sql) — Migration ledger (`schema_migrations`), `idempotency_keys`, `streams`, `source_gaps`, `incident_notes`, `material_revisions`, `model_metadata`, `checkpoint_records`, `detector_settings`, `simulation_scheduler`, `resource_history`, `alerts`, `archive_copies`, `login_attempts`, and key-purpose triggers.
- [sql/schema.sql](sql/schema.sql) — Consolidated equivalent schema.
- [sql/inspect.sql](sql/inspect.sql) — Read-only diagnostic queries (failed packets, approval history, pre-approval resource changes, affected runs, post-containment denials). See [docs/SQL.md](docs/SQL.md) for the full ER diagram.

Every security-relevant action (logins without secrets, packet verdicts, case changes, proposals, decisions, effects, recovery, exports) is linked into a global **SHA3-256** chain starting at `TRACEPROOF_AUDIT_GENESIS_V1` and can be sealed into downloadable **ML-DSA-65 signed checkpoints**.

---

## Signed Report Export & Offline Verification

Implemented in [backend/reports.py](backend/reports.py) and [backend/cli.py](backend/cli.py):

1. **Export (`POST /api/v1/incidents/{id}/reports`)**: Generates a `report.pdf` (stamped `SIMULATION • LOCAL DATA` on every page), canonical `manifest.json` (SHA3-256 digests of the PDF and every supporting event/signature file, risk breakdown, approvals, resource before/after states, quarantined warnings, and limitations), and `manifest.sig` signed by `k-report-signer-v1`.
2. **Download (`GET /api/v1/reports/{id}/download`)**: Bundles `report.pdf`, `manifest.json`, `manifest.sig`, and `evidence/pkt_*.json` + `.sig` into a ZIP archive.
3. **Independent Verification**: Both the UI verifier (`POST /api/v1/reports/verify`) and the offline CLI (`verify-report`) **require an independently supplied trusted public key** (never auto-trusting a key bundled inside the archive). The verifier rejects path traversal, symlinks, duplicate entries, oversized archives, altered PDFs, wrong signers, and missing files, while displaying `"original quarantined event"` warnings separately from `"export modified"` tampering errors.

---

## Built-In Simulation Scenarios

Scenario presets configure simulation inputs only (labels never alter detector, verifier, or policy logic):

| # | Scenario ID | What It Demonstrates |
| :--- | :--- | :--- |
| 1 | `original_chain` | Complete 9-minute cross-source chain (`01:55` `U200` baseline, `02:03` `U102` `[12,2,6]`, `02:06` admin on `WS-07`, `02:12` `1,500 MB` `bulk_read` on `DB-02`) -> `Risk 98` (`critical`). |
| 2 | `tampered_endpoint` | Mutates `role_change` to `normal_read` after ML-DSA-65 signing -> quarantined as `bad_signature`; optional scoped retrieval of pristine archive copy. |
| 3 | `replay_db_packet` | Resubmits the exact previously accepted `02:12` DB packet & signature -> rejected as `duplicate`; risk and case version remain unchanged. |
| 4 | `split_session_s502` | Moves `02:12` `bulk_read` into `S502` -> prevents false cross-session join with `S501`. |
| 5 | `routine_login_only` | Single `U102` login `[0, 13, 1]` -> IsolationForest inlier (`+0.1634`), zero incidents. |
| 6 | `expired_window_0238` | Delays `bulk_read` to `02:38` (`35m > 15m` window) -> partial match only. |
| 7 | `sequence_gap_late` | Omits `edr-collector` `seq=2`, emits `seq=3` (flags missing gap), then delivers `seq=2` late -> fills gap and completes correlation. |
| 8 | `unknown_source_key` | Endpoint packet signed by unpinned external ML-DSA-65 key -> `unknown_key` quarantine. |
| 9 | `benign_maintenance` | Signed off-hours maintenance (`CHG-2026-441`) triggering ML outlier -> analyst & reviewer dismiss as authorized without changing resources. |
| 10 | `lateral_movement_chain` | Complete 4-stage chain: `02:03` login -> `02:06` admin on `WS-07` -> `02:09` `lateral_move` from `WS-07` to `SRV-01` -> `02:12` `1,500 MB` bulk read on `DB-02` -> risk `98` (`critical`, 4/4 stages). |
| 11 | `cloud_web_breach` | Web login failure burst on `WEB-01` -> cloud admin IAM policy change on `CLD-01` -> `1,200 MB` cloud `storage_read` -> risk `97` (`critical`). |

---

## Repository Layout

```text
TraceProof/
├── backend/                # FastAPI app, ML-DSA-65 crypto, ingestion, IsolationForest, NetworkX, lifecycle, reports, CLI
│   ├── main.py             # Single-origin API v1, WebSocket stream, SPA static host
│   ├── crypto.py           # NIST FIPS 204 ML-DSA-65 + canonical JSON + key provisioning
│   ├── ingestion.py        # Collector verification, quarantine verdicts, sequence & gap tracking
│   ├── ml.py               # Synthetic IsolationForest (seed=42) + rule detectors
│   ├── correlation.py      # NetworkX episode graph + transparent policy risk scoring
│   ├── lifecycle.py        # REQUEST / REVIEW / APPLY / VERIFY / RECOVER + expiry/staleness
│   ├── audit.py            # Append-only SHA3-256 chain + ML-DSA-65 checkpoints
│   ├── reports.py          # ReportLab PDF + canonical manifest + offline ZIP verifier
│   ├── simulator.py        # Anchored UTC virtual clock + run isolation + control actions
│   ├── scenarios.py        # All 11 deterministic presets + follow-up & renewed-alert builders
│   └── cli.py              # setup, doctor, demo-info, new-run, verify-report, verify-audit
├── frontend/               # React 19 + TypeScript strict + Vite SPA + Vitest + Playwright
│   ├── src/pages/          # Overview, Simulation, Incidents, Evidence, Approvals, Recovery, Audit & Reports
│   ├── src/components/     # IncidentGraph (@xyflow/react), TimelineChart (ECharts), HowItWorksDrawer
│   └── tests/e2e.spec.ts   # Dual-browser Playwright E2E (analyst + reviewer + restart persistence)
├── sql/                    # 001_init.sql, 002_extensions.sql, schema.sql, inspect.sql
├── fixtures/               # Exported static scenario catalog metadata
├── tests/                  # Pytest suite + E2E server runner
├── scripts/                # Cross-platform PowerShell (.ps1) and Bash (.sh) helpers
├── docs/                   # ARCHITECTURE.md, DEMO.md, SQL.md, TEST_RESULTS.md
├── runtime/                # Git-ignored local SQLite DB, private keys (0700/0600), local credentials, screenshots
├── Makefile                # setup, doctor, demo, dev, test, e2e, build, verify, new-run
├── requirements.txt        # Pinned minimum Python dependencies
└── requirements.lock       # Frozen verified Python environment lockfile
```

---

## Quick Start & Commands

### Prerequisites
- **Python**: 3.11+ (verified on Python `3.14.8`; Linux PoC targets Python `3.11`/`3.12` with `cryptography>=50.0.0`, `scikit-learn>=1.8.0`)
- **Node.js**: LTS (verified on Node `v24.21.0`)

### 1. One-Time Setup
Installs Python & Node packages, installs Playwright Chromium, applies SQLite migrations, generates ML-DSA-65 keys and local demo credentials, exports the public trust store, and builds the frontend:

```bash
# Linux / macOS
make setup
```
```powershell
# Windows PowerShell
.\scripts\setup.ps1
```

### 2. Health & Crypto Check (`doctor`)
```bash
make doctor
# Windows: .\.venv\Scripts\python.exe -m backend.cli doctor
```

### 3. Run the Offline Demo (`http://127.0.0.1:8000`)
```bash
make demo
# Windows PowerShell:
# .\.venv\Scripts\python.exe -m backend.cli demo-info
# .\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --workers 1
```

#### Demo Accounts & Role Credentials
Every installation generates **random local passwords once** during `setup` (stored in SQLite as **Argon2id** hashes and saved privately in `runtime/local_credentials.json`, never committed to Git). Running `make demo` or `backend.cli demo-info` prints the exact credentials for your machine:

| Role | Username | Password Source | Permissions |
| :--- | :--- | :--- | :--- |
| **Analyst** | `analyst` | Generated at `setup` -> printed by `demo-info` | Control simulation runs, inspect telemetry/graphs, submit containment/recovery/dismissal proposals, resolve cases, export reports |
| **Reviewer** | `reviewer` | Generated at `setup` -> printed by `demo-info` | Inspect evidence & canonical plan digests, **Approve / Reject / Request More Evidence** (with fresh password confirmation); cannot self-approve own requests |
| **Auditor** | `auditor` | Generated at `setup` -> printed by `demo-info` | Strictly read-only access to telemetry, cases, approvals history, audit chain verification, and report downloads |

To view your local passwords at any time:
```bash
# Linux / macOS
.venv/bin/python -m backend.cli demo-info

# Windows PowerShell
.\.venv\Scripts\python.exe -m backend.cli demo-info
```
Example output:
```text
============================================================
  TraceProof Local Defensive Incident Simulator
  SIMULATION • LOCAL DATA  |  http://127.0.0.1:8000
============================================================
  Sign-in accounts (use normal window for analyst, private window for reviewer):
    - analyst    username: analyst    password: <randomly-generated-at-setup>
    - reviewer   username: reviewer   password: <randomly-generated-at-setup>
    - auditor    username: auditor    password: <randomly-generated-at-setup>
============================================================
```
Open two independent browser contexts at `http://127.0.0.1:8000` (a normal browser window signed in as `analyst`, and a Private/Incognito window signed in as `reviewer`) so both roles stay authenticated simultaneously. For the timed 3-minute walkthrough, see [docs/DEMO.md](docs/DEMO.md).

### 4. Offline Report & Audit Verification
```bash
# Verify a downloaded report bundle against an independently provisioned trust file
make verify REPORT=path/to/rep-xxxx.zip TRUST=runtime/trusted_report_pubkey.json

# Verify the SQLite SHA3-256 audit chain and signed checkpoints
.\.venv\Scripts\python.exe -m backend.cli verify-audit
```

### 5. Create a New Isolated Run Without Deleting History
```bash
make new-run SCENARIO=tampered_endpoint
# Windows: .\scripts\new_run.ps1 -Scenario tampered_endpoint -StepMode
```

### 6. Run Tests
```bash
make test    # Runs pytest (backend) + Vitest (frontend)
make e2e     # Runs Playwright dual-browser E2E suite
```

---

## API Surface

All endpoints live under `/api/v1` (plus interactive OpenAPI docs at `http://127.0.0.1:8000/docs`) and authenticated WebSocket `/ws/runs/{run_id}?after=cursor`:

- **Health & Auth**: `GET /health`, `GET /me`, `GET /auth/status`, `POST /auth/login`, `POST /auth/logout`
- **Simulation & Attack Studio**: `GET /scenarios`, `GET /threats`, `GET /runs`, `POST /runs`, `GET /runs/{id}/snapshot`, `POST /runs/{id}/control`, `POST /runs/{id}/threats`, `GET /compare`
- **Telemetry & Evidence**: `POST /ingest`, `GET /runs/{id}/packets`, `GET /packets/{id}`, `POST /packets/{id}/reverify`, `GET /runs/{id}/events`, `GET /runs/{id}/findings`, `GET /runs/{id}/resources`, `GET /runs/{id}/alerts`, `GET /runs/{id}/metrics`, `GET /runs/{id}/outbox`
- **Incidents & Approvals**: `GET /runs/{id}/incidents`, `GET /incidents/{id}`, `POST /incidents/{id}/notes`, `POST /incidents/{id}/proposals`, `POST /incidents/{id}/resolve`, `GET /approvals`, `GET /approvals/{id}`, `POST /approvals/{id}/decision`, `POST /approvals/{id}/cancel`
- **Audit & Reports**: `GET /runs/{id}/audit`, `GET /audit/verify`, `POST /audit/checkpoints`, `GET /audit/checkpoints/{id}/download`, `POST /incidents/{id}/reports`, `GET /reports/{id}/download`, `POST /reports/verify`, `GET /trust-keys`

---

## Verified Test Results & Known Limitations

All checks were executed against disposable databases and generated keys; full command logs are recorded in [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md):

| Check | Result | Scope |
| :--- | :--- | :--- |
| `backend.cli doctor` | **Passed** | ML-DSA-65 (`3,309B` sig + reload), IsolationForest (`[12,2,6]` outlier, `[0,13,1]` inlier), audit chain `VALID` |
| `pytest -v tests` | **12 passed, 0 failed** | Clean baseline + on-demand threat injection, all 11 attack presets, continuous background stream, ongoing feed at 1x speed, attacker probes, crypto/schema rejections, DB triggers, 15m exact boundary, RBAC, 410 expiry, 409 stale, threaded approve/reject race, recovery, audit & report verification |
| `tsc --noEmit` & `eslint src` | **0 errors, 0 warnings** | Strict TypeScript & React hooks/linting |
| `vitest --run` | **2 passed, 0 failed** | Time formatting (UTC/IST) & drawer rendering |
| `playwright test` (headless & `--headed`) | **1 passed, 0 failed** | Dual-context (`analyst` + `reviewer`), rejection vs approval follow-ups, offline recovery, server restart persistence, recovery review, report download & verification, `1366×768` & `390×844` layout |

### Known Limitations
- **Host Trust Boundary**: Local file permissions (`0700`/`0600`) and SQLite triggers/SHA3-256 chains cannot protect against a privileged host administrator modifying local files unless `TRACEPROOF_KEY_PASSPHRASE` and external signed checkpoints are used.
- **No Production Accuracy Claims**: `IsolationForest` scores feature rarity against a synthetic `1,500`-row baseline, and scripted test passes do not imply real-world threat detection accuracy.
- **Environment Pin Variance**: Developed and verified on Windows (`Python 3.14.8`, `cryptography==51.0.1`, `scikit-learn==1.10.0`); exact installed packages are captured in [requirements.lock](requirements.lock).
