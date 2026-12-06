# SENTINEL AI — Scanner Engineering & Security Divisions

All scanners inherit from `BaseScannerAdapter` (`backend/app/scanners/base.py`) and return deterministic `ScannerResult` records containing normalized findings (`NormalizedFindingData`), execution duration, exit code, and explicit status (`SUCCESS`, `FAILED`, `TIMEOUT`, or `SKIPPED`). No missing binary or execution failure may silently return an empty clean pass in production (`ALLOW_MOCK_SCANNERS=false`).

## 1. Execution Sandboxing & Workspace Acquisition
- **Sandboxed Subprocesses (`backend/app/core/sandbox.py`)**: `SandboxedSubprocessRunner` strips platform secrets (`SECRET_KEY`, `DATABASE_URL`, `AI_API_KEY`, etc.), sets non-privileged `TMPDIR` / `HOME`, enforces hard wall-clock timeouts, and caps `RLIMIT_AS` and `RLIMIT_FSIZE` on Linux workers.
- **Ephemeral Kubernetes Jobs (`backend/app/worker/k8s_runner.py`)**: `K8sJobRunner` generates isolated `batch/v1` Job specifications with `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `automountServiceAccountToken: false`, `allowPrivilegeEscalation: false`, and `capabilities.drop: ["ALL"]`.
- **Workspace Acquisition (`backend/app/scanners/workspace.py`)**: Clones public/authorized repositories with SSRF-checked URLs, validates uploaded `.zip` archives with `ArchiveSecurityValidator` (blocking Zip Slip, symlinks, and zip bombs), and always deletes temporary workspaces in `finally` blocks.

## 2. Engine Inventory Across Divisions 01–09
| Division | Engine Adapter | Module | Scope & Checks |
| :--- | :--- | :--- | :--- |
| **01 Discovery** | `AppDiscoveryEngine` | `app/engines/discovery.py` | Frameworks, ecosystems, PURL extraction (`requirements.txt`, `package.json`, `go.mod`, Docker), passive HTTP fingerprint headers |
| **02 Web** | `WebSecurityAdapter` & `ConfigAuditAdapter` | `app/engines/web_security.py`, `app/scanners/config_audit.py` | Authorization-gated active probes (reflected XSS, open redirect, `.env`/`.git` exposure), TLS, security headers, cookies, CORS |
| **03 Mobile** | `MobileSecurityAdapter` | `app/engines/mobile_security.py` | Android (`AndroidManifest.xml` debuggable, allowBackup, cleartext traffic, exported components, world-readable storage), iOS (`Info.plist` ATS exceptions), APK/IPA extraction |
| **04 API** | `APISecurityAdapter` & `OpenAPISecAuditor` | `app/engines/api_security.py`, `app/scanners/api_spec_audit.py` | OWASP API Top 10 (API1–API8), BOLA/BFLA heuristics, GraphQL introspection/depth checks, Swagger/OpenAPI spec validation |
| **05 Source & IaC** | `SemgrepAdapter`, `GitleaksAdapter`, `OsvScannerAdapter`, `IaCSecurityAdapter` | `app/scanners/*`, `app/engines/iac_scanner.py` | AST SAST, Shannon-entropy + regex secrets, OSV/pip-audit SCA, Dockerfile/Kubernetes/Terraform misconfigurations |
| **06 Cloud** | `CloudInfraSecurityAdapter` | `app/engines/cloud_security.py` | Wildcard IAM (`Action:*` / `Resource:*`), public principals, privileged containers, host Docker socket mounts |
| **07 Database** | `DatabaseSecurityAdapter` | `app/engines/database_security.py` | `sslmode=disable`, `pg_hba.conf` `trust` auth, Redis `protected-mode no`, public `0.0.0.0` DB ports (never accesses production row data) |
| **08 IAM** | `IAMSecurityAdapter` | `app/engines/iam_security.py` | JWT weak secrets & `alg=none`, permissive session cookies, OAuth `redirect_uri` wildcards, hardcoded admin bypasses |
| **09 AI / Agent** | `AISecurityAdapter` | `app/engines/ai_security.py` | OWASP LLM01–LLM10 (prompt injection, unsafe eval/exec output handling, excessive shell/SQL agent tool scopes, cross-tenant RAG filter absence) |

## 3. Assessment Modes & Honest Coverage Reporting
`backend/app/services/assessment_modes.py` enforces assessment mode boundaries (`BLACK_BOX`, `GRAY_BOX`, `WHITE_BOX`, `CONTINUOUS`) and records explicit `coverage_summary_json` per `ScanJob`, distinguishing **verified** checks vs **unverified gaps** when source code, credentials, or external binaries are absent.
