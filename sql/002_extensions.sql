PRAGMA foreign_keys=ON;
BEGIN;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY NOT NULL,
    applied_at INTEGER NOT NULL,
    sha3 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    key TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    request_sha3 TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (key, actor_id, method, path)
);

CREATE TABLE IF NOT EXISTS streams (
    run_id TEXT NOT NULL REFERENCES runs,
    source_id TEXT NOT NULL REFERENCES sources,
    next_expected_seq INTEGER NOT NULL DEFAULT 1,
    last_seq INTEGER NOT NULL DEFAULT 0,
    last_event_ms INTEGER,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (run_id, source_id)
);

CREATE TABLE IF NOT EXISTS source_gaps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs,
    source_id TEXT NOT NULL REFERENCES sources,
    seq_start INTEGER NOT NULL CHECK (seq_start > 0),
    seq_end INTEGER NOT NULL CHECK (seq_end >= seq_start),
    status TEXT NOT NULL CHECK (status IN ('missing', 'filled', 'proven_deleted')),
    detected_at INTEGER NOT NULL,
    resolved_at INTEGER,
    resolution_packet_id INTEGER REFERENCES packets(id),
    UNIQUE (run_id, source_id, seq_start, seq_end)
);

CREATE TABLE IF NOT EXISTS incident_notes (
    id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    author_id TEXT NOT NULL REFERENCES users,
    kind TEXT NOT NULL CHECK (kind IN ('note', 'resolution', 'dismissal', 'evidence_request')),
    body TEXT NOT NULL CHECK (length(trim(body)) > 0),
    created_at INTEGER NOT NULL,
    FOREIGN KEY (run_id, incident_id) REFERENCES incidents(run_id, id)
);

CREATE TABLE IF NOT EXISTS material_revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    evidence_state TEXT NOT NULL,
    risk REAL NOT NULL CHECK (risk BETWEEN 0 AND 100),
    factors_json TEXT NOT NULL CHECK (json_valid(factors_json)),
    summary TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (run_id, incident_id) REFERENCES incidents(run_id, id),
    UNIQUE (incident_id, version)
);

CREATE TABLE IF NOT EXISTS model_metadata (
    id TEXT PRIMARY KEY NOT NULL,
    detector TEXT NOT NULL,
    version TEXT NOT NULL,
    seed INTEGER NOT NULL,
    training_rows INTEGER NOT NULL,
    contamination REAL NOT NULL,
    feature_names_json TEXT NOT NULL CHECK (json_valid(feature_names_json)),
    feature_ranges_json TEXT NOT NULL CHECK (json_valid(feature_ranges_json)),
    params_json TEXT NOT NULL CHECK (json_valid(params_json)),
    created_at INTEGER NOT NULL,
    UNIQUE (detector, version)
);

CREATE TABLE IF NOT EXISTS checkpoint_records (
    id TEXT PRIMARY KEY NOT NULL,
    from_audit_id INTEGER NOT NULL,
    to_audit_id INTEGER NOT NULL,
    head_hash TEXT NOT NULL,
    key_id TEXT NOT NULL REFERENCES signing_keys(id),
    signature BLOB NOT NULL,
    manifest_json TEXT NOT NULL CHECK (json_valid(manifest_json)),
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS detector_settings (
    id TEXT PRIMARY KEY NOT NULL,
    version TEXT NOT NULL,
    bulk_read_mb_threshold INTEGER NOT NULL DEFAULT 1000 CHECK (bulk_read_mb_threshold > 0),
    window_ms INTEGER NOT NULL DEFAULT 900000 CHECK (window_ms > 0),
    approval_ttl_ms INTEGER NOT NULL DEFAULT 120000 CHECK (approval_ttl_ms > 0),
    monitoring_clean_ms INTEGER NOT NULL DEFAULT 300000 CHECK (monitoring_clean_ms > 0),
    risk_weights_json TEXT NOT NULL CHECK (json_valid(risk_weights_json)),
    severity_thresholds_json TEXT NOT NULL CHECK (json_valid(severity_thresholds_json)),
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS simulation_scheduler (
    run_id TEXT PRIMARY KEY NOT NULL REFERENCES runs,
    auto_pause_at_review INTEGER NOT NULL DEFAULT 1 CHECK (auto_pause_at_review IN (0, 1)),
    include_background INTEGER NOT NULL DEFAULT 1 CHECK (include_background IN (0, 1)),
    step_mode INTEGER NOT NULL DEFAULT 0 CHECK (step_mode IN (0, 1)),
    clean_interval_started_at INTEGER,
    clean_interval_ms INTEGER NOT NULL DEFAULT 300000,
    last_tick_real_ms INTEGER NOT NULL,
    pending_followup_count INTEGER NOT NULL DEFAULT 0,
    health_check_passed INTEGER NOT NULL DEFAULT 0 CHECK (health_check_passed IN (0, 1)),
    health_check_at INTEGER,
    renewed_alert_triggered INTEGER NOT NULL DEFAULT 0 CHECK (renewed_alert_triggered IN (0, 1))
);

CREATE TABLE IF NOT EXISTS resource_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs,
    target TEXT NOT NULL,
    resource_version INTEGER NOT NULL,
    prev_state TEXT,
    new_state TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    reason TEXT NOT NULL,
    approval_id TEXT REFERENCES approvals(id),
    changed_at INTEGER NOT NULL,
    FOREIGN KEY (run_id, target) REFERENCES resources(run_id, target)
);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL REFERENCES runs,
    incident_id TEXT,
    packet_id INTEGER REFERENCES packets(id),
    severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical', 'warning')),
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0, 1)),
    created_at INTEGER NOT NULL,
    FOREIGN KEY (run_id, incident_id) REFERENCES incidents(run_id, id)
);

CREATE TABLE IF NOT EXISTS archive_copies (
    id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL REFERENCES runs,
    source_id TEXT NOT NULL REFERENCES sources,
    seq INTEGER NOT NULL CHECK (seq > 0),
    key_id TEXT NOT NULL REFERENCES signing_keys(id),
    raw BLOB NOT NULL,
    signature BLOB NOT NULL,
    retrieved INTEGER NOT NULL DEFAULT 0 CHECK (retrieved IN (0, 1)),
    created_at INTEGER NOT NULL,
    UNIQUE (run_id, source_id, seq)
);

CREATE TABLE IF NOT EXISTS login_attempts (
    username TEXT NOT NULL,
    ip TEXT NOT NULL,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    last_attempt_at INTEGER NOT NULL,
    PRIMARY KEY (username, ip)
);

CREATE INDEX IF NOT EXISTS idx_events_run_time ON events(run_id, event_ms, id);
CREATE INDEX IF NOT EXISTS idx_packets_run_received ON packets(run_id, received_at, id);
CREATE INDEX IF NOT EXISTS idx_approvals_run_state ON approvals(run_id, state, expires_at);
CREATE INDEX IF NOT EXISTS idx_resource_history_target ON resource_history(run_id, target, changed_at);
CREATE INDEX IF NOT EXISTS idx_alerts_run_time ON alerts(run_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit(at_ms, id);
CREATE INDEX IF NOT EXISTS idx_source_gaps_run ON source_gaps(run_id, source_id, status);

CREATE TRIGGER IF NOT EXISTS report_key_purpose BEFORE INSERT ON reports
WHEN NOT EXISTS (SELECT 1 FROM signing_keys WHERE id = NEW.key_id AND purpose = 'report')
BEGIN
    SELECT RAISE(ABORT, 'report requires signing key with purpose=report');
END;

CREATE TRIGGER IF NOT EXISTS checkpoint_key_purpose BEFORE INSERT ON checkpoint_records
WHEN NOT EXISTS (SELECT 1 FROM signing_keys WHERE id = NEW.key_id AND purpose = 'checkpoint')
BEGIN
    SELECT RAISE(ABORT, 'checkpoint requires signing key with purpose=checkpoint');
END;

CREATE TRIGGER IF NOT EXISTS immutable_material_revisions_UPDATE BEFORE UPDATE ON material_revisions BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER IF NOT EXISTS immutable_material_revisions_DELETE BEFORE DELETE ON material_revisions BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER IF NOT EXISTS immutable_checkpoint_records_UPDATE BEFORE UPDATE ON checkpoint_records BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER IF NOT EXISTS immutable_checkpoint_records_DELETE BEFORE DELETE ON checkpoint_records BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER IF NOT EXISTS immutable_resource_history_UPDATE BEFORE UPDATE ON resource_history BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER IF NOT EXISTS immutable_resource_history_DELETE BEFORE DELETE ON resource_history BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER IF NOT EXISTS immutable_incident_notes_UPDATE BEFORE UPDATE ON incident_notes BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER IF NOT EXISTS immutable_incident_notes_DELETE BEFORE DELETE ON incident_notes BEGIN SELECT RAISE(ABORT, 'append only'); END;

COMMIT;
