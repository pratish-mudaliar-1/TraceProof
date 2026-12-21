# TraceProof 3-Minute Judge Walkthrough (`docs/DEMO.md`)

## Pre-Demo Preparation
1. Start the offline server:
   ```bash
   make demo
   ```
2. Open two browser contexts to `http://127.0.0.1:8000` (already signed in before starting the timer):
   - **Browser 1 (Normal Window)**: Signed in as `analyst`
   - **Browser 2 (Private/Incognito Window)**: Signed in as `reviewer`
3. Verify the permanent **SIMULATION • LOCAL DATA** badge is visible in both windows, and that the default `original_chain` run starts **paused** at `01:50 UTC`.

---

## Minute 1 — Telemetry Ingestion, ML Anomaly & Cross-Source Correlation
1. In **Browser 1 (Analyst)** on **Overview**, click **Play** (or **Next Event** to step cleanly).
2. Point out the routine `01:55` `U200` sign-in (baseline inlier, no incident).
3. Observe `02:03` `U102` sign-in (`[12, 2, 6]`): IsolationForest flags a negative `decision_function` score (`-0.0128`) and opens a finding explaining deviations from `[0..2]`, `[8..19]`, `[1..2]`.
4. Observe `02:06` `role_change` granting `admin` on `WS-07` and `02:12` `1,500 MB` `bulk_read` from `DB-02`.
5. Playback auto-pauses when the 9-minute sequence completes: highlight the **NetworkX graph**, **Risk = 98 (`0.30*100 + 0.30*100 + 0.20*100 + 0.20*90`)**, and the persistent **"Human decision required"** banner. Confirm resources `S501` and `WS-07` are still `active` (zero automated containment).

## Minute 2 — Dual-Browser Human Authorization, Rejection Comparison & Verification
1. In **Browser 1 (Analyst -> Incidents)**, keep **Revoke Session S501** and **Isolate Endpoint WS-07** checked, enter rationale, and click **Submit Containment Proposal for Review**.
2. Switch to **Browser 2 (Reviewer -> Approvals)**: show the canonical SHA3-256 plan digest, side-by-side current vs proposed resource state, rollback limits, and live **120s real-time countdown**.
3. Click **Approve & Execute** after entering a reason and re-entering the `reviewer` password.
4. Return to **Browser 1 (Recovery)**, confirm `S501=revoked` and `WS-07=isolated`, click **Trigger Follow-Up Access Check (02:13)** -> fresh ML-DSA-65 signed **DENIED** result.
5. Open **Simulation -> Side-by-Side Branch Comparison** (or launch a second run with **Restart as NEW Run** / reject in Browser 2) to show a separate rejection branch where `S501` remains `active` and follow-up access is **ALLOWED**.

## Minute 3 — Tampered-Log Quarantine, Recovery & Signed Report Verification
1. In **Simulation**, select **2. Tampered Endpoint Packet**, enable step mode, click **Launch New Isolated Run** and **Deliver All Scenario Packets**.
2. Open **Evidence**: point out the `bad_signature` quarantined endpoint packet (and unauthenticated preview warning), while `02:03` login + `02:12` bulk read remain visible without fabricating the missing `admin_grant` stage. Optionally click **Retrieve Pristine Archive Copy**.
3. Switch back to the contained run in **Recovery**: run **Simulated Health Check** (`contained -> monitoring`), click **Advance Clean Interval (+5m)**, submit a **separate Recovery Proposal** (`Release WS-07`, `Provision S502`), and approve it in **Browser 2 (Reviewer)**.
4. Test `S501` follow-up (still **DENIED**) vs `S502` follow-up (**ALLOWED**), enter resolution notes, and click **Resolve & Close Incident**.
5. Open **Audit & Reports**: click **Verify Audit Chain** (`VALID`), click **Export Signed Report (.zip)**, download it, and verify it in the **Independent Report Bundle Verifier** (and optionally via CLI `make verify REPORT=... TRUST=runtime/trusted_report_pubkey.json`).

---

## Troubleshooting
- **Forgot generated passwords**: Check `runtime/local_credentials.json` or run `.venv/Scripts/python.exe -m backend.cli demo-info`.
- **Approval expired (`410`)**: Pending requests expire strictly after 120s real server time; the case safely returns to `open` with zero changes—simply submit a fresh proposal.
- **Need a clean run without wiping history**: Click **Restart as NEW Run** in the top simulation bar, or run `make new-run`.
