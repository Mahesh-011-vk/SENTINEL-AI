# SENTINEL AI — Platform Architecture

## 1. Architectural Strategy

SENTINEL AI is structured as a **modular monolith core** paired with **independently scalable, isolated execution workers**. This avoids premature microservice sprawl while maintaining strict domain boundaries, asynchronous scalability, and execution sandboxing for untrusted code and target probes.

### Multi-Platform Deployment Topology

- **Presentation Layer (Vercel / Edge / Docker):** Next.js 16 TypeScript console (`frontend/`). Connects to the backend API over HTTPS (`NEXT_PUBLIC_API_URL`). Defaults to **strict live-API mode**; preview demonstrations without a backend require an explicit `NEXT_PUBLIC_DEMO_MODE=true` opt-in with a persistent banner.
- **Control Plane (Railway / Render / Cloud Run / Kubernetes / Docker):** FastAPI gateway (`backend/`), PostgreSQL 16+ (primary state store with Row-Level Security), and Redis 7+ (task broker, rate limits, token revocation, short-lived cache).
- **Execution Plane (Dual-Mode Sandbox Workers):**
  1. **Hardened Subprocess Sandbox (Default for Railway / Render / Docker Compose):** Celery worker pods running unprivileged non-root users (`sentinel`), stripped environment variables (no DB/JWT/LLM secrets passed to scanner subprocesses), read-only target mounts, `ulimit` CPU/memory/FD caps, and hard timeouts.
  2. **Ephemeral Kubernetes Jobs (Enterprise / High-Isolation Mode):** Per-scan Kubernetes `Job` pods with `NetworkPolicy` egress controls, `readOnlyRootFilesystem`, dropped Linux capabilities (`ALL`), and zero host volume access.

```mermaid
flowchart TD
    subgraph Edge["Presentation & CI/CD Clients"]
        FE["Next.js Console (Vercel / Container)"]
        CLI["Sentinel CLI & CI Gates"]
        WH["GitHub / GitLab / Bitbucket Webhooks"]
    end

    subgraph API["Control Plane (FastAPI Modular Monolith)"]
        GW["API Gateway: Auth, MFA, RBAC, Rate Limit, Tenant Context"]
        ORG["Org, Team, Project & Quota Module"]
        DISC["App & Asset Discovery Module"]
        AUTHZ["Authorization & Scope Gatekeeper (Black/Gray/White/Continuous)"]
        ORCH["Assessment Orchestrator & Scheduler"]
        INTEL["Normalization, Correlation & Threat Intel (OSV/KEV/EPSS)"]
        RISK["Deterministic Risk & Policy-as-Code Engine"]
        AI["Bounded AI Investigation & Approval Workflow"]
        AUDIT["Immutable Audit & Compliance Reporter"]
    end

    subgraph Data["Data & Broker Plane"]
        PG[("PostgreSQL 16+ (RLS Enforced)")]
        RD[("Redis 7+ (Queues, Revocations, Rate Limits)")]
        OBJ[("Encrypted Object Store (Archives, SBOMs, PDFs)")]
    end

    subgraph Workers["Isolated Execution Plane"]
        W1["Code/Artifact Sandbox Workers\n(SAST, Secrets, SCA, IaC, Mobile)"]
        W2["Network/API/AI Probe Workers\n(DAST, TLS, OpenAPI/GraphQL, LLM Probes)"]
        W3["Verification Sandbox\n(Apply Approved Patch -> Test & Re-Scan)"]
    end

    FE --> GW
    CLI --> GW
    WH --> GW
    GW --> ORG & DISC & AUTHZ & ORCH & INTEL & RISK & AI & AUDIT
    ORG & AUTHZ & ORCH & INTEL & RISK & AI & AUDIT --> PG
    GW & ORCH --> RD
    ORCH --> W1 & W2
    AI --> W3
    W1 & W2 & W3 -->|"Redacted Normalized Evidence"| INTEL
    AUDIT --> OBJ
```

---

## 2. Architectural Layers & Service Boundaries

| Layer | Responsibility | Database Ownership / Boundary | Failure Mode & Handling |
| :--- | :--- | :--- | :--- |
| **1. Developer Console** | Multi-route UI across 20 security views; zero fabricated fallback in prod | Stateless client; API-backed | Explicit error states; retry/offline banners; opt-in `NEXT_PUBLIC_DEMO_MODE` only |
| **2. API Gateway & Identity** | JWT (`jti`) + Refresh rotation, OIDC/SSO, MFA, RBAC, rate limiting | `users`, `tenants`, `memberships`, `api_keys`, `token_revocations` | Fail-closed `401`/`403`; fail-fast startup if production `SECRET_KEY` is weak/default |
| **3. Org & Project Mgmt** | Tenants, teams, projects, resource quotas, integrations | `organizations`, `teams`, `projects`, `usage_records` | Strict `tenant_id` scoping + PostgreSQL RLS session GUC |
| **4. App & Asset Discovery** | Tech-stack fingerprinting, manifests, endpoints, attack surface | `applications`, `assets`, `asset_components`, `discovered_endpoints` | Partial discovery persisted with explicit coverage gaps |
| **5. Assessment Orchestration** | Scope enforcement, mode rules (`BLACK`/`GRAY`/`WHITE`/`CONTINUOUS`), dispatching | `asset_authorizations`, `assessment_profiles`, `scan_jobs`, `scanner_executions` | Scanner failure/timeout sets `PARTIAL_SUCCESS` or `FAILED`; never marks clean |
| **6. Distributed Workers** | Celery queues (`scans`, `dast`, `ai`, `intel`, `dlq`), cancellation, quotas | Updates `scanner_executions` via controlled service boundary | Retries with exponential backoff; poison jobs routed to DLQ |
| **7. Security Divisions (01–12)** | Independent adapters conforming to `BaseScannerAdapter` contract | Read-only target access; outputs `NormalizedFindingData` | Missing binary returns `SKIPPED`/`FAILED` (never fake findings in production) |
| **8. Evidence Normalization** | Secret redaction, schema validation, asset-scoped deduplication | `finding_evidence`, `duplicate_groups` | Mandatory `SecretRedactor` pass prior to DB write or AI prompt |
| **9. Correlation & Intelligence** | Cross-scanner root-cause linking, CVE/KEV/EPSS enrichment | `findings`, `finding_relationships`, `vulnerability_intel` | Provenance + timestamp stored; never fabricates exploitability |
| **10. Deterministic Risk & Policy** | Explainable risk scoring, Policy-as-Code evaluation, CycloneDX SBOM | `policy_definitions`, `policy_evaluations`, `sbom_snapshots` | Deterministic math only; AI cannot alter severity/risk scores |
| **11. AI Investigation & Remediation** | Provider-independent LLM routing, patch proposals, human approvals, sandbox tests | `remediation_records`, `patch_approvals`, `verification_records` | Untrusted advisory (`is_unverified_proposal=True`); verified only by re-scan |
| **12. Continuous Monitoring** | Schedules, git/webhook diff triggers, posture history, alerting | `schedules`, `posture_snapshots`, `notifications`, `audit_logs` | Webhook HMAC verification; idempotent event processing |

---

## 3. Assessment Modes & Permission Boundaries

| Mode | Access Level | Permitted Engines | Explicitly Unverified Without Higher Access |
| :--- | :--- | :--- | :--- |
| **`BLACK_BOX`** | Publicly observable URLs/endpoints only (passive or explicitly authorized active) | HTTP/TLS config, passive web/API fingerprinting, authorized ZAP baseline | Internal business logic, source-level injection sinks, SCA/SBOM, hardcoded secrets, DB/cloud IAM |
| **`GRAY_BOX`** | Authenticated test credentials + OpenAPI/GraphQL specs + authorized endpoints | Active DAST, BOLA/BFLA authz probes, session/JWT/MFA checks, AI endpoint probes | Unexposed internal microservices, source-level dead code, IaC/cloud control plane |
| **`WHITE_BOX`** | Source code/archive + manifests + IaC + authorized cloud/DB metadata | SAST, AST/taint, Secrets, SCA/SBOM, IaC, Mobile static, Container, Cloud/DB posture | Runtime WAF/reverse-proxy behavior, live production TLS/headers unless combined |
| **`CONTINUOUS`** | Scheduled + webhook-triggered incremental & regression assessments | Configured profile subset + posture delta + regression verification | New unonboarded assets outside discovery scope |

---

## 4. Trust Boundaries

1. **Untrusted External Client -> FastAPI Gateway:** All inputs validated with strict Pydantic v2 schemas; rate-limited; proxy headers (`X-Forwarded-For`) trusted only from configured proxy CIDRs.
2. **Tenant A <-> Tenant B:** Enforced at API dependency layer (`verify_tenant_isolation`), background job context, storage prefixing, and PostgreSQL Row-Level Security (`app.current_tenant_id`).
3. **Control Plane -> Scanner Sandbox:** Untrusted source repositories, archives, and target HTTP responses run inside isolated workspaces with stripped environment secrets and non-root execution.
4. **Scanner / Target Content -> LLM Context:** All code snippets and findings pass through `SecretRedactor` and structured prompt-delimiters; LLM output is strictly schema-validated and treated as untrusted advisory text.
