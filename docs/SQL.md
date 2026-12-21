# TraceProof SQLite Schema & Inspection Queries

## Schema Overview & ER Diagram

```mermaid
erDiagram
    users ||--o{ sessions : "authenticates"
    users ||--o{ approvals : "proposes / reviews"
    runs ||--o{ packets : "receives"
    runs ||--o{ events : "accepts"
    runs ||--o{ incidents : "correlates"
    runs ||--o{ resources : "tracks"
    runs ||--o{ streams : "sequences"
    runs ||--o{ source_gaps : "detects"
    sources ||--o{ signing_keys : "pins"
    packets ||--o| events : "verified_only trigger"
    events ||--o{ findings : "scores"
    incidents ||--o{ evidence : "links"
    packets ||--o{ evidence : "support_only trigger"
    incidents ||--o{ material_revisions : "versions"
    incidents ||--o{ incident_notes : "documents"
    incidents ||--o{ approvals : "one_pending index"
    approvals ||--o{ effects : "approval_required trigger"
    incidents ||--o{ reports : "exports"
```

## Migration & Integrity Guarantees
- `sql/001_init.sql`: Core tables, triggers (`verified_only`, `support_only`, `approval_required`, `immutable_*`), and `approval_history` view.
- `sql/002_extensions.sql`: Migration ledger (`schema_migrations`), `idempotency_keys`, `streams`, `source_gaps`, `incident_notes`, `material_revisions`, `model_metadata`, `checkpoint_records`, `detector_settings`, `simulation_scheduler`, `resource_history`, `alerts`, `archive_copies`, `login_attempts`, plus report/checkpoint key-purpose triggers.
- `sql/schema.sql`: Consolidated equivalent of `001_init.sql` + `002_extensions.sql`.

## Read-Only Inspection Queries (`sql/inspect.sql`)

Run read-only queries locally via SQLite (never exposed to browser input):

```bash
sqlite3 runtime/traceproof.db < sql/inspect.sql
```

Questions answered in `sql/inspect.sql`:
1. **Which event failed verification and why?** (`packets WHERE verdict != 'accepted'`)
2. **Who approved what?** (`approval_history` view)
3. **Did any resource change before approval?** (`resource_history` joined with `approvals`)
4. **Which run is affected?** (`runs` summary with incident, quarantine, and open-gap counts)
5. **What was denied afterward?** (`events WHERE action IN ('access_check', 'followup_access_check')`)
