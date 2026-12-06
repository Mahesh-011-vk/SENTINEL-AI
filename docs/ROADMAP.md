# SENTINEL AI — Engineering Roadmap

## Milestone 1: Technical Audit (Completed)
- Full repository inspection across backend, frontend, models, migrations, scanners, tests, CI, and deployment.
- Verified status classification and security vulnerability inventory (`SEC-01`–`SEC-10`).

## Milestone 2: Stage 2–3 Blueprints & Phase 2 P0 Security/Foundation Hardening (Current)
- **Stage 2–3 Deliverables:** `ARCHITECTURE.md`, `SECURITY_ARCHITECTURE.md`, `THREAT_MODEL.md`, `DATABASE_SCHEMA.md`, `API_REFERENCE.md`, `DEPLOYMENT.md`, `ROADMAP.md`.
- **BL-01:** Close unauthenticated `/auth/register` privilege escalation & cross-tenant join; enforce strict RBAC across all mutating endpoints (`AUDITOR` read-only); close remediation/verification IDORs.
- **BL-02:** Fail-fast `SECRET_KEY` guard; JWT `jti` + refresh/logout revocation; harden SSRF (`::ffff:` IPv4-mapped IPv6, `0.0.0.0`, redirect hop re-validation, `allowed_domains` enforcement); harden `ArchiveSecurityValidator` (streaming byte cap, symlink rejection, `is_relative_to`).
- **BL-03:** Remove silent fake data fallback in `frontend/src/lib/api.ts`; fix Policy/Verify/Report/PDF contracts; add explicit opt-in `NEXT_PUBLIC_DEMO_MODE` banner + real login flow.
- **BL-04:** Add `psycopg[binary]`, fix Alembic `env.py` + `API_SPEC_AUDIT` migration, remove unconditional `create_all()`, escape ReportLab PDF XML, parameterize `docker-compose.yml` secrets.

## Milestone 3: Execution Plane & Real Scanner Integration (Phase 3)
- Wire Celery + Redis task dispatch (`tasks.execute_scan_job.delay`) + cancellation checks.
- Build sandboxed repository cloner + archive upload pipeline (`GIT_TERMINAL_PROMPT=0`, stripped env).
- Enforce `ALLOW_MOCK_SCANNERS=false` in production; fix `OSVScannerSCAAdapter`, `ConfigAuditAdapter` (real TLS cert/cipher + cookie flags), `APISpecAuditAdapter`, and real OWASP ZAP runner.
- Asset-scoped finding deduplication (`DuplicateGroup`), strict `VerificationAgent` scanner-success validation, and PostgreSQL RLS migrations.

## Milestone 4: Divisions 01, 04, 05, 10 & Unified Intelligence (Phase 4)
- Division 01 (Application & Technology Discovery).
- Division 04 (GraphQL + active OWASP API Top 10 BOLA/BFLA probes).
- Division 05 (IaC/Container scanning via Checkov/Trivy).
- Division 10 (CVE/CISA KEV/EPSS threat intelligence enrichment) + Cross-Scanner Correlation + Assessment Modes (`BLACK_BOX`, `GRAY_BOX`, `WHITE_BOX`, `CONTINUOUS`).

## Milestone 5: AI Remediation & Divisions 02, 08, 09 (Phase 5)
- Division 11 (Provider-independent Gemini/OpenAI/Anthropic router + isolated patch verification sandbox).
- Division 09 (AI/LLM/RAG/Agent security engine mapped to OWASP LLM Top 10).
- Division 08 (Identity/Auth/JWT/OIDC/MFA security testing) + expanded Division 02 active web tests.

## Milestone 6: Divisions 03, 06, 07 & Distributed K8s Infrastructure (Phase 6)
- Division 03 (Android/iOS static & dynamic security), Division 06 (AWS/Azure/GCP/K8s posture), Division 07 (Database config/privilege posture).
- Ephemeral Kubernetes Job runners, DLQs, OpenTelemetry, Prometheus, Grafana.

## Milestone 7: Enterprise Console, Continuous Monitoring & Hardening (Phase 7)
- Multi-route Next.js console covering all 20 required enterprise workflows.
- Division 12 (Scheduled scans, GitHub/GitLab webhook triggers, posture history, Slack/Teams/Jira).
- OIDC/SAML SSO, MFA, full deliberately-vulnerable fixture benchmark suite & precision/recall validation.
