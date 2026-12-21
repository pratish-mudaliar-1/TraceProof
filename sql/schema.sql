-- Consolidated TraceProof SQLite Schema (001_init.sql + 002_extensions.sql)
PRAGMA foreign_keys=ON;
BEGIN;

CREATE TABLE users(
    id TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('analyst','reviewer','auditor')),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN(0,1))
);

CREATE TABLE sessions(
    token_hash TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users,
    csrf_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE runs(
    id TEXT PRIMARY KEY NOT NULL,
    scenario TEXT NOT NULL,
    seed INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('ready','playing','paused','finished','archived')),
    cursor INTEGER NOT NULL DEFAULT 0,
    virtual_ms INTEGER NOT NULL,
    speed REAL NOT NULL CHECK(speed>0),
    created_at INTEGER NOT NULL
);

CREATE TABLE sources(
    id TEXT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    label TEXT NOT NULL
);

CREATE TABLE signing_keys(
    id TEXT PRIMARY KEY NOT NULL,
    source_id TEXT NOT NULL REFERENCES sources,
    purpose TEXT NOT NULL CHECK(purpose IN ('event','report','checkpoint')),
    public_der BLOB NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    retired_at INTEGER,
    UNIQUE(source_id,id)
);

CREATE TABLE packets(
    id INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs,
    channel TEXT NOT NULL,
    key_hint TEXT,
    received_at INTEGER NOT NULL,
    raw BLOB NOT NULL,
    signature BLOB NOT NULL,
    verdict TEXT NOT NULL CHECK(verdict IN ('accepted','bad_signature','duplicate','conflict','unknown_key','malformed','wrong_context','retired_key')),
    reason TEXT NOT NULL,
    UNIQUE(run_id,id)
);

CREATE TABLE events(
    id INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL,
    packet_id INTEGER NOT NULL UNIQUE,
    source_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    event_uid TEXT NOT NULL,
    seq INTEGER NOT NULL CHECK(seq>0),
    event_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    session_ref TEXT NOT NULL,
    host TEXT NOT NULL,
    action TEXT NOT NULL,
    asset TEXT NOT NULL,
    details_json TEXT NOT NULL CHECK(json_valid(details_json)),
    sha3 TEXT NOT NULL,
    UNIQUE(run_id,event_uid),
    UNIQUE(run_id,source_id,seq),
    UNIQUE(run_id,id),
    FOREIGN KEY(run_id,packet_id) REFERENCES packets(run_id,id),
    FOREIGN KEY(source_id,key_id) REFERENCES signing_keys(source_id,id)
);

CREATE TRIGGER verified_only BEFORE INSERT ON events
WHEN NOT EXISTS(SELECT 1 FROM packets WHERE id=NEW.packet_id AND run_id=NEW.run_id AND verdict='accepted' AND channel=NEW.source_id AND key_hint=NEW.key_id)
BEGIN
    SELECT RAISE(ABORT,'requires accepted packet');
END;

CREATE TABLE findings(
    id INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    detector TEXT NOT NULL,
    version TEXT NOT NULL,
    score REAL,
    reason_json TEXT NOT NULL,
    UNIQUE(event_id,detector,version),
    FOREIGN KEY(run_id,event_id) REFERENCES events(run_id,id)
);

CREATE TABLE incidents(
    id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL REFERENCES runs,
    case_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('open','review','contained','monitoring','resolved','dismissed')),
    evidence_state TEXT NOT NULL,
    risk REAL NOT NULL CHECK(risk BETWEEN 0 AND 100),
    factors_json TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(run_id,case_key),
    UNIQUE(run_id,id)
);

CREATE TABLE evidence(
    run_id TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    packet_id INTEGER NOT NULL,
    relation TEXT NOT NULL CHECK(relation IN ('support','context','warning')),
    PRIMARY KEY(incident_id,packet_id),
    FOREIGN KEY(run_id,incident_id) REFERENCES incidents(run_id,id),
    FOREIGN KEY(run_id,packet_id) REFERENCES packets(run_id,id)
);

CREATE TRIGGER support_only BEFORE INSERT ON evidence
WHEN NEW.relation='support' AND NOT EXISTS(SELECT 1 FROM events WHERE packet_id=NEW.packet_id AND run_id=NEW.run_id)
BEGIN
    SELECT RAISE(ABORT,'unverified support');
END;

CREATE TABLE resources(
    run_id TEXT NOT NULL REFERENCES runs,
    target TEXT NOT NULL,
    state TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY(run_id,target)
);

CREATE TABLE approvals(
    id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    case_version INTEGER NOT NULL,
    proposer TEXT NOT NULL REFERENCES users,
    reviewer TEXT REFERENCES users,
    plan_json TEXT NOT NULL,
    digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending','approved','rejected','expired','cancelled','stale')),
    requested_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    decided_at INTEGER,
    reason TEXT,
    CHECK(reviewer IS NULL OR reviewer<>proposer),
    CHECK(state NOT IN ('approved','rejected') OR (reviewer IS NOT NULL AND decided_at IS NOT NULL AND length(trim(coalesce(reason,'')))>0 AND decided_at<expires_at)),
    FOREIGN KEY(run_id,incident_id) REFERENCES incidents(run_id,id)
);

CREATE UNIQUE INDEX one_pending ON approvals(incident_id) WHERE state='pending';

CREATE TABLE effects(
    approval_id TEXT NOT NULL REFERENCES approvals,
    ordinal INTEGER NOT NULL,
    target TEXT NOT NULL,
    before_json TEXT NOT NULL,
    after_json TEXT NOT NULL,
    applied_at INTEGER NOT NULL,
    PRIMARY KEY(approval_id,ordinal)
);

CREATE TRIGGER approval_required BEFORE INSERT ON effects
WHEN NOT EXISTS(SELECT 1 FROM approvals WHERE id=NEW.approval_id AND state='approved')
BEGIN
    SELECT RAISE(ABORT,'approval required');
END;

CREATE TABLE audit(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT REFERENCES runs,
    actor TEXT NOT NULL,
    verb TEXT NOT NULL,
    object_id TEXT NOT NULL,
    at_ms INTEGER NOT NULL,
    body_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE
);

CREATE TABLE reports(
    id TEXT PRIMARY KEY NOT NULL,
    incident_id TEXT NOT NULL REFERENCES incidents,
    version INTEGER NOT NULL,
    manifest BLOB NOT NULL,
    signature BLOB NOT NULL,
    key_id TEXT NOT NULL REFERENCES signing_keys,
    pdf BLOB NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE outbox(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs,
    topic TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    at_ms INTEGER NOT NULL
);

CREATE TABLE schema_migrations (
    version TEXT PRIMARY KEY NOT NULL,
    applied_at INTEGER NOT NULL,
    sha3 TEXT NOT NULL
);

CREATE TABLE idempotency_keys (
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

CREATE TABLE streams (
    run_id TEXT NOT NULL REFERENCES runs,
    source_id TEXT NOT NULL REFERENCES sources,
    next_expected_seq INTEGER NOT NULL DEFAULT 1,
    last_seq INTEGER NOT NULL DEFAULT 0,
    last_event_ms INTEGER,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (run_id, source_id)
);

CREATE TABLE source_gaps (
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

CREATE TABLE incident_notes (
    id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    author_id TEXT NOT NULL REFERENCES users,
    kind TEXT NOT NULL CHECK (kind IN ('note', 'resolution', 'dismissal', 'evidence_request')),
    body TEXT NOT NULL CHECK (length(trim(body)) > 0),
    created_at INTEGER NOT NULL,
    FOREIGN KEY (run_id, incident_id) REFERENCES incidents(run_id, id)
);

CREATE TABLE material_revisions (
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

CREATE TABLE model_metadata (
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

CREATE TABLE checkpoint_records (
    id TEXT PRIMARY KEY NOT NULL,
    from_audit_id INTEGER NOT NULL,
    to_audit_id INTEGER NOT NULL,
    head_hash TEXT NOT NULL,
    key_id TEXT NOT NULL REFERENCES signing_keys(id),
    signature BLOB NOT NULL,
    manifest_json TEXT NOT NULL CHECK (json_valid(manifest_json)),
    created_at INTEGER NOT NULL
);

CREATE TABLE detector_settings (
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

CREATE TABLE simulation_scheduler (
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

CREATE TABLE resource_history (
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

CREATE TABLE alerts (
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

CREATE TABLE archive_copies (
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

CREATE TABLE login_attempts (
    username TEXT NOT NULL,
    ip TEXT NOT NULL,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    last_attempt_at INTEGER NOT NULL,
    PRIMARY KEY (username, ip)
);

CREATE INDEX event_window ON events(run_id,actor,session_ref,event_ms);
CREATE INDEX packet_status ON packets(run_id,verdict,id);
CREATE INDEX case_queue ON incidents(run_id,status,risk DESC);
CREATE INDEX stream_cursor ON outbox(run_id,id);
CREATE INDEX audit_history ON audit(run_id,id);
CREATE INDEX idx_events_run_time ON events(run_id, event_ms, id);
CREATE INDEX idx_packets_run_received ON packets(run_id, received_at, id);
CREATE INDEX idx_approvals_run_state ON approvals(run_id, state, expires_at);
CREATE INDEX idx_resource_history_target ON resource_history(run_id, target, changed_at);
CREATE INDEX idx_alerts_run_time ON alerts(run_id, created_at DESC);
CREATE INDEX idx_audit_time ON audit(at_ms, id);
CREATE INDEX idx_source_gaps_run ON source_gaps(run_id, source_id, status);

CREATE VIEW approval_history AS
SELECT a.run_id,a.incident_id,a.id AS approval_id,u.username AS requested_by,v.username AS reviewed_by,a.state,a.reason,a.requested_at,a.decided_at,(SELECT count(*) FROM effects e WHERE e.approval_id=a.id) AS effect_count
FROM approvals a
JOIN users u ON u.id=a.proposer
LEFT JOIN users v ON v.id=a.reviewer;

CREATE TRIGGER immutable_packets_UPDATE BEFORE UPDATE ON packets BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER immutable_packets_DELETE BEFORE DELETE ON packets BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER immutable_events_UPDATE BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER immutable_events_DELETE BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER immutable_evidence_UPDATE BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER immutable_evidence_DELETE BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER immutable_audit_UPDATE BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER immutable_audit_DELETE BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER immutable_effects_UPDATE BEFORE UPDATE ON effects BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER immutable_effects_DELETE BEFORE DELETE ON effects BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER immutable_reports_UPDATE BEFORE UPDATE ON reports BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER immutable_reports_DELETE BEFORE DELETE ON reports BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER report_key_purpose BEFORE INSERT ON reports
WHEN NOT EXISTS (SELECT 1 FROM signing_keys WHERE id = NEW.key_id AND purpose = 'report')
BEGIN
    SELECT RAISE(ABORT, 'report requires signing key with purpose=report');
END;
CREATE TRIGGER checkpoint_key_purpose BEFORE INSERT ON checkpoint_records
WHEN NOT EXISTS (SELECT 1 FROM signing_keys WHERE id = NEW.key_id AND purpose = 'checkpoint')
BEGIN
    SELECT RAISE(ABORT, 'checkpoint requires signing key with purpose=checkpoint');
END;
CREATE TRIGGER immutable_material_revisions_UPDATE BEFORE UPDATE ON material_revisions BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER immutable_material_revisions_DELETE BEFORE DELETE ON material_revisions BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER immutable_checkpoint_records_UPDATE BEFORE UPDATE ON checkpoint_records BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER immutable_checkpoint_records_DELETE BEFORE DELETE ON checkpoint_records BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER immutable_resource_history_UPDATE BEFORE UPDATE ON resource_history BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER immutable_resource_history_DELETE BEFORE DELETE ON resource_history BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER immutable_incident_notes_UPDATE BEFORE UPDATE ON incident_notes BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER immutable_incident_notes_DELETE BEFORE DELETE ON incident_notes BEGIN SELECT RAISE(ABORT, 'append only'); END;
COMMIT;
