# SENTINEL AI — Security Architecture

## 1. Defense-in-Depth Controls

### 1.1 Authentication & Session Security
- **Password Hashing:** `bcrypt` with cost factor >= 12.
- **JWT Signing:** Fail-fast startup check rejects default/weak `SECRET_KEY` (`< 32` chars or committed template key) whenever `ENVIRONMENT` is not `development`/`test`.
- **Token Lifecycle:** Short-lived access tokens (`15–30 min`) with `jti`, `iss`, `aud`, `tenant_id`, and `role` claims; paired with rotating refresh tokens and server-side revocation (`token_revocations` + Redis blacklist).
- **Registration & Provisioning:** Public `/api/v1/auth/register` creates a **new** isolated organization and assigns the founder `SECURITY_ADMIN` (never `SUPERADMIN`, and never allows joining an existing `tenant_id`). Adding members to an existing tenant requires an authenticated `SECURITY_ADMIN` invitation or admin provisioning call.

### 1.2 Role-Based Access Control (RBAC) & Tenant Isolation
- **Strict Role Hierarchy:**
  - `SUPERADMIN`: Platform-wide operations only; audited cross-tenant access.
  - `SECURITY_ADMIN`: Full tenant administration (users, projects, assets, `AssetAuthorization`, patch approvals, policies, audit logs).
  - `ENGINEER`: Trigger/cancel scans, triage findings, recalculate risk, request AI advisories, propose remediations, run verification scans, generate reports.
  - `AUDITOR`: **Strictly read-only** across projects, assets, findings, reports, SBOMs, and audit logs (`403 Forbidden` on all mutating endpoints).
- **Database-Level Isolation:** PostgreSQL Row-Level Security (RLS) policies on tenant-scoped tables enforce `tenant_id = current_setting('app.current_tenant_id', true)` on every query session.
- **Cross-Entity Referential Integrity:** Every cross-resource reference (`assigned_to_id`, `verification_scan_id`, `asset_id`) is explicitly verified to belong to the caller's tenant and matching project/asset.

### 1.3 SSRF & Egress Controls
- **Scheme & Port Allowlist:** `http`/`https` only; strict allowed port list unless `ALLOW_LOCAL_TARGETS=true` in isolated local labs.
- **Complete IP Blocking:** Rejects loopback (`127.0.0.0/8`, `::1`), RFC1918 private, link-local (`169.254.0.0/16`, cloud metadata `169.254.169.254`), multicast, reserved, unspecified (`0.0.0.0`, `::`), and **IPv4-mapped IPv6** (`::ffff:127.0.0.1`, etc. via `ip_obj.ipv4_mapped` unwrapping).
- **Redirect & DNS Rebinding Resistance:** `safe_http_request` disables automatic redirects (`follow_redirects=False`), validates every redirect hop against `TargetSecurityValidator` + `AssetAuthorization.allowed_domains` / `allowed_ip_ranges`, and verifies resolved peer IPs.
- **Mandatory Authorization Gate:** Active/DAST/API assessments against `WEB_APPLICATION` or `API_ENDPOINT` require a non-revoked, unexpired `AssetAuthorization` record whose `allowed_domains` match the target.

### 1.4 Untrusted Archive & Code Ingestion
- **Archive Validation (`ArchiveSecurityValidator`):**
  - Rejects symlinks (`stat.S_ISLNK`), `..` traversal, leading `/` or `\`, and Windows drive prefixes.
  - Verifies destination path using `Path.is_relative_to(extract_dir)` (no string-prefix bypass).
  - Enforces **streaming byte counting** during decompression (64KB chunks) so spoofed ZIP headers cannot trigger Zip Bomb memory/disk exhaustion.
- **Git Cloning:** Uses `git clone --depth 1` with `GIT_TERMINAL_PROMPT=0`, disabled hooks (`-c core.hooksPath=/dev/null`), disabled symlinks (`-c core.symlinks=false`), and URL validation via `TargetSecurityValidator`.

### 1.5 Secret Redaction & Output Encoding
- **Ingress Redaction:** `SecretRedactor.redact()` scrubs private keys, cloud keys, PATs, JWTs, DB URIs, and generic secret assignments before persistence, logging, or LLM prompt construction.
- **Report Safety:** All dynamic strings in PDF generation (`ReportLab`) are XML/HTML-escaped (`html.escape`) before rendering into `Paragraph` elements.
- **AI Containment:** Evidence snippets are wrapped in explicit untrusted-data delimiters; LLM responses are validated via Pydantic schemas and marked `is_unverified_proposal=True`. AI cannot execute tools, modify findings' severity/status, or mark vulnerabilities fixed.
