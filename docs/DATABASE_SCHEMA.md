# SENTINEL AI — Database Schema & Migration Design

## 1. Current Schema vs. Target Enterprise Schema

### Current Tables (Migration `a074f0fe27d0` + `token_revocations` / enum fixes in Phase 2)
`tenants`, `users`, `projects`, `assets`, `asset_authorizations`, `scan_jobs`, `scanner_executions`, `findings`, `finding_evidence`, `duplicate_groups`, `finding_status_history`, `remediation_records`, `verification_records`, `reports`, `audit_logs`.

### Key Deficiencies Identified in Audit
1. Missing `psycopg[binary]` driver in `requirements.txt` for PostgreSQL 16+.
2. `API_SPEC_AUDIT` present in ORM `ScannerName` enum but missing in initial Alembic migration.
3. `alembic/env.py` missing `import app.models` (breaks `--autogenerate`).
4. Missing `tenant_id` denormalization + PostgreSQL RLS policies on child tables (`assets`, `scan_jobs`, `findings`, `remediations`, `reports`).
5. 1:1 `User -> Tenant` binding (needs `OrganizationMembership` for multi-org enterprise users).

---

## 2. Target Normalized PostgreSQL Entity-Relationship Model

```mermaid
erDiagram
    TENANTS ||--o{ MEMBERSHIPS : has
    USERS ||--o{ MEMBERSHIPS : holds
    TENANTS ||--o{ PROJECTS : owns
    PROJECTS ||--o{ ASSETS : contains
    ASSETS ||--o{ ASSET_AUTHORIZATIONS : governed_by
    ASSETS ||--o{ SCAN_JOBS : assessed_by
    SCAN_JOBS ||--o{ SCANNER_EXECUTIONS : runs
    SCAN_JOBS ||--o{ FINDINGS : discovers
    FINDINGS ||--o{ FINDING_EVIDENCE : substantiated_by
    FINDINGS ||--o{ FINDING_STATUS_HISTORY : tracks
    FINDINGS ||--o{ REMEDIATION_RECORDS : remediated_by
    FINDINGS ||--o{ VERIFICATION_RECORDS : verified_by
    DUPLICATE_GROUPS ||--o{ FINDINGS : clusters
    TENANTS ||--o{ AUDIT_LOGS : records
    USERS ||--o{ TOKEN_REVOCATIONS : revokes
```

### Target Phase 3–9 Expansion Entities
- **Identity & Multi-Org:** `memberships` (`tenant_id`, `user_id`, `role`, `team_id`), `api_keys` (hashed prefix/secret, scopes, expiry), `token_revocations` (`jti`, `expires_at`).
- **Discovery & Attack Surface:** `asset_components` (discovered tech stack, frameworks, SBOM packages + PURLs), `discovered_endpoints` (HTTP/GraphQL routes, auth requirements).
- **Assessment Modes:** `assessment_profiles` (`mode`: `BLACK_BOX | GRAY_BOX | WHITE_BOX | CONTINUOUS`, encrypted gray-box credentials ref, allowed engines).
- **Threat Intelligence & Correlation:** `vulnerability_intel` (`cve_id`, `cvss_v3`, `epss_score`, `is_kev`, `source_provenance`, `fetched_at`), `finding_relationships` (root-cause & attack-path edges).
- **Continuous Security & Governance:** `policy_definitions` (versioned per tenant/project), `schedules`, `integrations` (GitHub/GitLab/Slack/Jira encrypted config), `notifications`, `usage_records`.

---

## 3. PostgreSQL Row-Level Security (RLS) & Migration Strategy

1. **Zero `create_all()` in Production:** Schema changes must be applied strictly via `alembic upgrade head` (controlled by `AUTO_CREATE_TABLES=false` in production).
2. **RLS Enforcement:** Every tenant-owned table enforces:
   ```sql
   USING (tenant_id = current_setting('app.current_tenant_id', true))
   ```
   set per-transaction from authenticated JWT/worker context (`SET LOCAL app.current_tenant_id = ...`).
3. **Audit Integrity:** `audit_logs` is append-only (`REVOKE UPDATE, DELETE` in production Postgres role grants).
4. **Encryption at Rest:**Sensitive integration tokens and gray-box test credentials encrypted via AES-256-GCM envelope encryption (`DB_ENCRYPTION_KEY`) before database storage.
