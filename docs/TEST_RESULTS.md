# TraceProof Verification & Test Results

## Test Environment
- **OS**: Windows (workspace `c:\Users\prati\Downloads\TraceProof`)
- **Python**: `3.14.8` (`.venv`)
- **Key Libraries**: `cryptography==51.0.1` (ML-DSA-65 verified with 3,309-byte signatures), `scikit-learn==1.10.0` (IsolationForest), `fastapi==0.168.4`, `networkx==3.7`, `reportlab==5.1.3`, `argon2-cffi==25.1.0`, `sqlite3==3.50.4`
- **Node.js**: `v24.21.0`, `npm 11.19.0`, `Playwright` Chromium headless shell

> Note on version pins: The earlier Linux Mint PoC referenced `cryptography==50.0.0` and `scikit-learn==1.8.0` on Python 3.11/3.12. In this Python 3.14.8 environment, `cryptography==51.0.1` and `scikit-learn==1.10.0` passed all ML-DSA-65 (3,309B signature + PKCS8/SPKI reload) and IsolationForest (`seed=42`, `1,500` synthetic rows) checks; `requirements.txt` pins `>=50.0.0` and `>=1.8.0`, and `requirements.lock` captures the exact installed environment.

## Commands & Observed Outcomes

### 1. Environment & Crypto Doctor
```powershell
.\.venv\Scripts\python.exe -m backend.cli doctor
```
- **Result**: Exit code `0`
- **Observed**:
  - `ML-DSA-65: OK (sig_bytes=3309, reload=True)`
  - `IsolationForest: OK (outlier [12,2,6]=-0.012841, inlier [0,13,1]=0.163421)`
  - `Audit chain: VALID`

### 2. Backend Pytest Suite
```powershell
.\.venv\Scripts\python.exe -m pytest -v tests
```
- **Result**: **11 passed, 0 failed, 0 skipped** (`11.28s`)
- **Coverage**:
  - `test_mldsa65_smoke_and_signature_size` — real ML-DSA-65 keygen/sign/verify/reload, measured 3,309-byte signature
  - `test_ingestion_security_rejections_and_replay` — unknown key, forged key hint, duplicate-key JSON, wrong context, conflict sequence reuse, replay after restart
  - `test_sqlite_triggers_block_quarantined_support_and_mutation` — `support_only` and `immutable_packets_UPDATE` triggers enforce SQL invariants
  - `test_rbac_self_approval_rejection_and_recovery_flow` — analyst/reviewer/auditor RBAC, self-approval 403, wrong password 403, rejection branch (`allowed`), approval branch (`denied`), health check, monitoring, separate recovery review (`WS-07` active, `S502` allowed, `S501` stays permanently revoked), resolution
  - `test_expiry_stale_and_concurrent_decisions` — expiry 410, resource version drift 409 stale, threaded approve/reject race (`[200, 409]`)
  - `test_audit_chain_checkpoints_and_report_verification` — SHA3-256 chain + signed checkpoint, report ZIP valid, tampered PDF fails, wrong signer fails, missing file fails, original quarantined event surfaced separately
  - `test_benign_maintenance_dismissal_and_archive_cancels_pending` — dismissal without resource changes + archival cancellation
  - `test_all_nine_scenarios` — all 9 named presets (`original_chain` risk 98, `tampered_endpoint` + archive restore, `replay_db_packet` invariant risk/version, `split_session_s502`, `routine_login_only`, `expired_window_0238`, `sequence_gap_late` gap fill, `unknown_source_key`, `benign_maintenance`)
  - `test_exact_15_minute_boundary_and_out_of_order` — `900,000 ms` matches (`98.0`), `900,001 ms` expires (`83.0`), out-of-order ingestion handled
  - `test_continuous_background_stream_past_initial_seven` — verified continuous signed routine telemetry keeps streaming past initial 7 events
  - `test_clean_baseline_and_on_demand_threat_injection` — verified `clean_baseline` produces 0 incidents/quarantined packets, and on-demand `inject_threat_into_run` works for `full_attack_chain`, `unknown_key_spoof`, and `sequence_gap_attack` + late fill

### 3. Frontend TypeScript, ESLint, Vitest & Production Build
```powershell
Push-Location frontend; npm run typecheck; npm run lint; npm test -- --run; npm run build; Pop-Location
```
- **TypeScript (`tsc --noEmit`)**: Exit code `0` (0 errors)
- **ESLint (`eslint src`)**: Exit code `0` (0 errors, 0 warnings)
- **Vitest**: **2 passed, 0 failed, 0 skipped** (`src/App.test.tsx`)
- **Vite Production Build**: Exit code `0`, output written to `frontend/dist/`

### 4. Playwright Dual-Browser E2E Suite
```powershell
Push-Location frontend; npm run test:e2e; Pop-Location
```
- **Result**: **1 passed, 0 failed, 0 skipped** (`29.4s` test execution, `45.9s` total)
- **Verified in real Chromium with two separate browser contexts (`analyst` + `reviewer`) against a disposable server/DB/keys**:
  - Zero `console.error` / `pageerror` outside simulated network-drop checks
  - Zero horizontal overflow at `1366×768` and `390×844`
  - Dark-theme screenshots captured in `runtime/screenshots/`
  - Zero effects before review, rejection follow-up `ALLOWED`, approval follow-up `DENIED`, disconnected client recovery (`OFFLINE` -> recovered), server restart persistence, separate recovery review (`S502` active, `S501` stays revoked), incident resolution, audit chain verification, and post-restart report ZIP download & verification

## Note on Detection Scope
All scenarios and fixtures are synthetic simulations for investigating deterministic rules, ML baseline rarity scoring, and human-in-the-loop controls; scripted pass counts do not imply real-world production detection accuracy.
