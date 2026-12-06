# Changelog

All notable engineering upgrades to **SENTINEL AI** are recorded here.

## [2.0.0] — Universal Application Security Intelligence Platform Upgrade
### Security Hardening & Architecture
- Fail-fast production startup config validation (`SECRET_KEY`, `ALLOW_MOCK_SCANNERS=false`, `AUTO_CREATE_TABLES=false`).
- Closed tenant-join / `SUPERADMIN` self-assignment on `/auth/register`; added `/auth/users`, `/auth/refresh` token rotation, and `/auth/logout` `jti` revocation.
- Enforced PostgreSQL Row-Level Security (`c42d9a1e3b77`) and strict RBAC across all routers (`AUDITOR` read-only).
- Hardened SSRF filter (IPv4-mapped IPv6 unwrap, unspecified IPs, safe HTTP redirect hop re-validation) and ArchiveValidator (symlink blocking, streaming byte limits).
- XML-escaped ReportLab PDF generator inputs and expanded `.env` secret redaction.

### Execution Plane & Divisions 01–12
- Added `SandboxedSubprocessRunner`, `WorkspaceManager`, Celery queues + DLQ, `K8sJobRunner`, `infra/docker/worker.Dockerfile`, and `infra/k8s/sentinelai-stack.yaml`.
- Repaired OSV/pip-audit, Semgrep, Gitleaks, ZAP, Config Audit, and OpenAPI auditors with no silent mock leakage.
- Implemented native security engines: Division 01 (`AppDiscoveryEngine`), Division 02 (`WebSecurityAdapter`), Division 03 (`MobileSecurityAdapter`), Division 04 (`APISecurityAdapter`), Division 05 (`IaCSecurityAdapter`), Division 06 (`CloudInfraSecurityAdapter`), Division 07 (`DatabaseSecurityAdapter`), Division 08 (`IAMSecurityAdapter`), Division 09 (`AISecurityAdapter`), and Division 10 (`ThreatIntelService` KEV/EPSS + `CorrelationService` + Risk Engine v1.1).

### AI Remediation, Governance, Observability & Console
- Implemented multi-provider `LLMClient` (Gemini, OpenAI, Anthropic, mock) with prompt injection boundaries and `PatchVerificationSandbox`.
- Added persisted Governance APIs (`/orgs/*`, `/projects/{id}/policies`, `/schedules`, `/posture/*`, `/notifications`, `/integrations`, HMAC-SHA256 `/webhooks/ci/{id}`) and Prometheus `/metrics`.
- Rebuilt Next.js 16 console (`frontend/`) with strict live-API default (`NEXT_PUBLIC_DEMO_MODE=false`), Sign-In/Register flow, and modular enterprise views covering all 20 security operations areas.
