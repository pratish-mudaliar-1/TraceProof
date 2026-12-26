# TraceProof Build & Verification Checklist

## Phase 1: Toolchain & Crypto
- [x] Python virtualenv & compatible dependencies (`cryptography` ML-DSA-65, `scikit-learn`, `FastAPI`, `NetworkX`, `ReportLab`, `argon2-cffi`, `pytest`, `httpx`)
- [x] Real ML-DSA-65 sign/verify/reload smoke test passing (measured 3,309-byte signature)
- [x] Pinned `requirements.lock` / `requirements.txt`

## Phase 2: Database, Fixtures & Crypto Provisioning
- [x] `sql/001_init.sql` (Appendix A)
- [x] `sql/002_extensions.sql` (migrations ledger, idempotency, streams, source_gaps, notes, material_revisions, model_metadata, checkpoint_records, detector_settings, simulation_scheduler, resource_history, alerts, archive_copies)
- [x] `sql/schema.sql` (consolidated equivalent)
- [x] `sql/inspect.sql` (read-only diagnostic queries)
- [x] Private `runtime/` keys (0700/0600, PKCS8 encrypted if passphrase supplied)
- [x] Deterministic signed fixtures and all 11 named scenario presets

## Phase 3: Backend Core
- [x] Auth & RBAC (`analyst`, `reviewer`, `auditor`, Argon2id, HttpOnly SameSite cookies, CSRF, login throttling, origin/host checks)
- [x] ML-DSA-65 collector verification, strict canonical JSON, replay/conflict/gap tracking, quarantine context
- [x] IsolationForest (1,500 rows, seed=42) + rule detectors + NetworkX correlation graph (15-min window, ordered subsequence, gaps) + transparent policy risk score (`R=0.30A+0.30C+0.20I+0.20S`, original=98)
- [x] Anchored UTC virtual clock, play/pause/step/speed/follow-up/health-check/clean-interval/archive, WebSocket `/ws/runs/{id}?after=cursor` + polling fallback
- [x] Append-only SHA3-256 audit chain + signed checkpoints

## Phase 4: Human Intervention, Recovery & Reporting
- [x] `REQUEST` canonical SHA3-256 plan + 120s real expiry
- [x] `REVIEW` inbox, fresh reviewer password confirmation, Approve/Reject/Request more evidence
- [x] `APPLY` `BEGIN IMMEDIATE` atomic transaction, idempotency keys, 403/409/410 handling
- [x] `VERIFY` follow-up signed check at 02:13 reading current resource state
- [x] `RECOVER` health check -> monitoring -> clean interval -> separate recovery proposal & review -> new session S502 / permanently invalid S501 -> analyst resolution / dismissal
- [x] PDF + `manifest.json` + `manifest.sig` + evidence bundle export & offline `verify` CLI + `/api/v1/reports/verify`

## Phase 5: Frontend Workspace
- [x] Dark-theme (`#0B0B0D`, `#1A1A20`, `#F4EFE8`, `#ED1B76`, `#1FB59C`, amber) + Inter + local monospace font
- [x] Permanent `SIMULATION • LOCAL DATA` badge on every screen & PDF
- [x] Left navigation: Overview, Simulation, Incidents, Evidence, Approvals, Recovery, Audit & Reports
- [x] Interactive `@xyflow/react` incident graph, Apache ECharts timeline, synchronized drawers
- [x] Dual-session workflow (analyst vs reviewer vs auditor), "How it works" drawer

## Phase 6: Verification, E2E, Docs & Packaging
- [x] `Makefile` + cross-platform `scripts/` (`setup`, `doctor`, `demo`, `dev`, `test`, `e2e`, `build`, `verify`, `new-run`)
- [x] Comprehensive `pytest` suite (12 passed)
- [x] `Vitest` unit tests (2 passed) + `Playwright` dual-context E2E tests (1 passed) + dark-theme screenshots (`1366x768` & `390x844`)
- [x] `README.md`, `docs/ARCHITECTURE.md`, `docs/DEMO.md`, `docs/SQL.md`, `docs/TEST_RESULTS.md`
