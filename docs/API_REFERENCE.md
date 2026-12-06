# SENTINEL AI — REST API Reference & RBAC Matrix (`/api/v1`)

## 1. Authentication & Session Endpoints

| Method | Path | Auth | Allowed Roles | Description |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/register` | Public | N/A | Creates a **new** isolated tenant + founder `SECURITY_ADMIN` (rejects existing `tenant_id` and `SUPERADMIN`). |
| `POST` | `/api/v1/auth/login` | Public | N/A | Authenticates email/password, returns short-lived access JWT + refresh token. |
| `POST` | `/api/v1/auth/refresh` | Public | Refresh Token | Rotates refresh token and issues new access JWT (rejects revoked tokens). |
| `POST` | `/api/v1/auth/logout` | Bearer | All | Revokes current access/refresh token `jti` until expiry. |
| `POST` | `/api/v1/auth/users` | Bearer | `SECURITY_ADMIN`, `SUPERADMIN` | Provisions a member inside the caller's tenant (`SUPERADMIN` may specify `tenant_id`). |
| `GET` | `/api/v1/auth/me` | Bearer | All | Returns authenticated user profile & tenant context. |

## 2. Core Security & Governance Endpoints

| Method | Path | Allowed Roles | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health/live`, `/ready` | Public | Kubernetes/Docker health probes. |
| `GET` | `/api/v1/projects` | `AUDITOR`, `ENGINEER`, `SECURITY_ADMIN`, `SUPERADMIN` | Tenant-scoped project list. |
| `POST` / `PUT` | `/api/v1/projects`, `/{id}` | `SECURITY_ADMIN`, `SUPERADMIN` | Create/update project within tenant. |
| `GET` | `/api/v1/projects/{id}/assets`, `/assets/{id}` | All authenticated (tenant-scoped) | Read scoped assets. |
| `POST` | `/api/v1/projects/{id}/assets` | `ENGINEER`, `SECURITY_ADMIN`, `SUPERADMIN` | Register target asset (`AUDITOR` forbidden). |
| `POST` / `GET` | `/api/v1/assets/{id}/authorizations` | POST: `SECURITY_ADMIN`, `SUPERADMIN`; GET: All | Formal authorization scope required before DAST/API active scans. |
| `POST` | `/api/v1/projects/{id}/scans` | `ENGINEER`, `SECURITY_ADMIN`, `SUPERADMIN` | Dispatches scan job (Celery queue or explicit sync). Enforces `AssetAuthorization`. |
| `GET` | `/api/v1/projects/{id}/scans`, `/scans/{id}` | All authenticated (tenant-scoped) | Scan job status & per-scanner executions. |
| `POST` | `/api/v1/scans/{id}/cancel` | `ENGINEER`, `SECURITY_ADMIN`, `SUPERADMIN` | Marks scan cancelled & signals worker cancellation. |
| `GET` | `/api/v1/projects/{id}/findings`, `/findings/{id}` | All authenticated (tenant-scoped) | Normalized, redacted findings & evidence. |
| `PATCH` | `/api/v1/findings/{id}/status` | `ENGINEER`, `SECURITY_ADMIN`, `SUPERADMIN` | Workflow triage transition with mandatory rationale & `FindingStatusHistory`. |
| `POST` | `/api/v1/risk/calculate` | `ENGINEER`, `SECURITY_ADMIN`, `SUPERADMIN` | Deterministic risk simulation. |
| `POST` | `/api/v1/risk/findings/{id}/recalculate` | `ENGINEER`, `SECURITY_ADMIN`, `SUPERADMIN` | Recomputes finding score from current asset metadata. |
| `POST` | `/api/v1/ai/findings/{id}/explain` | `ENGINEER`, `SECURITY_ADMIN`, `SUPERADMIN` | Bounded AI advisory proposal (unverified). |
| `POST` | `/api/v1/findings/{id}/remediations` | `ENGINEER`, `SECURITY_ADMIN`, `SUPERADMIN` | Assigns remediation within caller's tenant (`assigned_to_id` verified). |
| `PATCH` | `/api/v1/remediations/{id}/review` | `SECURITY_ADMIN`, `SUPERADMIN` | Approve/reject proposed patch prior to verification/application. |
| `POST` | `/api/v1/findings/{id}/verify` | `ENGINEER`, `SECURITY_ADMIN`, `SUPERADMIN` | Verifies fix against a same-project, same-asset completed verification scan. |
| `GET` | `/api/v1/projects/{id}/sbom` | All authenticated (tenant-scoped) | Exports CycloneDX 1.5 JSON SBOM. |
| `POST` | `/api/v1/projects/{id}/policy/evaluate` | `ENGINEER`, `SECURITY_ADMIN`, `SUPERADMIN` | Evaluates Policy-as-Code build gate. |
| `POST` / `GET` | `/api/v1/projects/{id}/reports`, `/reports/{id}/download` | POST: `ENGINEER`+; GET: All | Generates/downloads JSON or XML-escaped PDF compliance report. |
| `GET` | `/api/v1/audit` | `AUDITOR`, `SECURITY_ADMIN`, `SUPERADMIN` | Immutable tenant audit trail. |
