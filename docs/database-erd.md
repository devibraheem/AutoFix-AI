# Database ERD (Supabase PostgreSQL)

```mermaid
erDiagram
  AUTH_USERS ||--|| PROFILES : "id"
  PROFILES ||--o{ PROJECTS : owns
  PROJECTS ||--o{ TARGET_AUTHORIZATIONS : has
  TARGET_AUTHORIZATIONS ||--o{ SCANS : authorizes
  PROJECTS ||--o{ SCANS : has
  SCANS ||--o{ AGENT_RUNS : has
  SCANS ||--o{ FINDINGS : produces
  SCANS ||--o{ EVIDENCE : stores
  SCANS ||--o{ REPORTS : has
  FINDINGS ||--o{ EVIDENCE : "optional link"
  FINDINGS ||--o{ VALIDATION_TESTS : "AIBV"
  FINDINGS ||--o{ REPAIRS : fixed_by
  REPAIRS ||--o{ VERIFICATION_RUNS : verified_by
  PROFILES ||--o{ EXPERIMENTS : runs
  PROFILES ||--o{ AUDIT_LOGS : "actor/owner"
```

All tables except `profiles` and `audit_logs` have `owner_id → profiles.id` (cascade delete) with RLS `owner_id = auth.uid()`. `audit_logs` is read-only for users (written by service role). `validation_tests.priority` is a generated column implementing the experimental heuristic `G / (C·(1+N))`.

Migrations: `supabase/migrations/20261203000001_core_schema.sql`, `...000002_rls_and_storage.sql`. Applied with `backend/scripts/apply_migrations.py`.
