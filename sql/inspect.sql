-- Read-only diagnostic inspection queries for TraceProof

-- 1. Which packet/event failed verification and why?
SELECT p.id AS packet_id, p.run_id, p.channel, p.key_hint, p.verdict, p.reason, p.received_at
FROM packets p
WHERE p.verdict != 'accepted'
ORDER BY p.received_at DESC;

-- 2. Who approved (or rejected/expired) what, and with how many effects?
SELECT ah.run_id, ah.incident_id, ah.approval_id, ah.requested_by, ah.reviewed_by,
       ah.state, ah.reason, ah.requested_at, ah.decided_at, ah.effect_count
FROM approval_history ah
ORDER BY ah.requested_at DESC;

-- 3. Did any resource change before approval? (Compare resource_history vs approval requested_at)
SELECT rh.run_id, rh.target, rh.resource_version, rh.prev_state, rh.new_state,
       rh.changed_by, rh.reason, rh.changed_at, a.id AS approval_id, a.requested_at, a.state AS approval_state
FROM resource_history rh
JOIN approvals a ON a.run_id = rh.run_id
WHERE rh.changed_at < a.requested_at
   OR (rh.changed_at BETWEEN a.requested_at AND COALESCE(a.decided_at, a.expires_at) AND rh.approval_id IS NULL)
ORDER BY rh.changed_at DESC;

-- 4. Which run is affected by incidents, quarantine warnings, or gaps?
SELECT r.id AS run_id, r.scenario, r.state AS run_state,
       (SELECT COUNT(*) FROM incidents i WHERE i.run_id = r.id) AS incident_count,
       (SELECT COUNT(*) FROM packets p WHERE p.run_id = r.id AND p.verdict != 'accepted') AS quarantined_count,
       (SELECT COUNT(*) FROM source_gaps g WHERE g.run_id = r.id AND g.status = 'missing') AS open_gaps
FROM runs r
ORDER BY r.created_at DESC;

-- 5. What follow-up access was denied (or allowed) afterward?
SELECT e.run_id, e.id AS event_id, e.event_ms, e.actor, e.session_ref, e.host, e.asset, e.action,
       json_extract(e.details_json, '$.outcome') AS outcome,
       json_extract(e.details_json, '$.policy_reason') AS policy_reason
FROM events e
WHERE e.action IN ('access_check', 'followup_access_check')
ORDER BY e.event_ms ASC;
