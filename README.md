# SentinelAI — Universal Application Security Intelligence Platform

<p align="center">
  <img src="frontend/public/hero-shield-art.png" alt="SentinelAI 3D Shield Security Pedestal" width="460" style="border-radius: 20px; box-shadow: 0 16px 40px rgba(0,0,0,0.12);" />
</p>

<p align="center">
  <strong>Evidence-Driven Universal Security Inspection & Multi-Agent Intelligence Platform</strong><br>
  <em>Inspect Any Link, Repository, or Application Package with Verifiable Proof.</em>
</p>

<p align="center">
  <a href="https://sentinel-ai-snowy-eta.vercel.app"><img src="https://img.shields.io/badge/Vercel-Live%20Console-46583E?style=for-the-badge&logo=vercel" alt="Vercel Live Console" /></a>
  <a href="https://github.com/Mahesh-011-vk/SENTINEL-AI/actions"><img src="https://img.shields.io/badge/CI%20Pipeline-GitHub%20Actions-10B981?style=for-the-badge&logo=github-actions&logoColor=white" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Tests-83%20Passed-46583E?style=for-the-badge&logo=pytest&logoColor=white" alt="Pytest Status" />
  <img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python Version" />
  <img src="https://img.shields.io/badge/Next.js-16.4-000000?style=for-the-badge&logo=next.js&logoColor=white" alt="Next.js" />
  <img src="https://img.shields.io/badge/FastAPI-0.115-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/License-MIT-B8392D?style=for-the-badge" alt="MIT License" />
</p>

---

## Live Cloud Deployment

SentinelAI runs live across **Vercel** (Next.js frontend) + **Railway** (FastAPI API & PostgreSQL):

| Service | Endpoint | Description |
| :--- | :--- | :--- |
| **Vercel Production UI** | [https://sentinel-ai-snowy-eta.vercel.app](https://sentinel-ai-snowy-eta.vercel.app) | Editorial bento & frosted-glass security console with 1-click access & custom tenant sign-up |
| **Railway FastAPI Backend** | [https://sentinelai-backend-production-b30a2c17.up.railway.app/docs](https://sentinelai-backend-production-b30a2c17.up.railway.app/docs) | Live production OpenAPI / Swagger control plane backed by PostgreSQL with Alembic + RLS |
| **GitHub Repository** | [https://github.com/Mahesh-011-vk/SENTINEL-AI](https://github.com/Mahesh-011-vk/SENTINEL-AI) | Full source code, Alembic migrations, security engines, and CI/CD workflows |

---

## 1. Executive Overview

**SentinelAI** transforms manual AppSec tooling into a unified, zero-guesswork inspection workflow. Submit a public website URL, GitHub/Git repository link, `.zip` source archive, `.apk`/`.ipa` mobile package, OpenAPI specification, or `Dockerfile`/Terraform artifact—SentinelAI identifies the target automatically, selects appropriate inspection engines, and reports transparent, evidence-backed results.

> ### Core Architectural Principle
> **AI may interpret grounded tool output, but it never fabricates evidence.**  
> Deterministic analyzers, Python AST call verification, live OSV.dev advisory matching, policy gates, and sandbox fix re-verification act as the system of record.

---

## 2. Core Inspection Capabilities

### Universal Inspection Engine (`Inspect Anything`)
- **Automatic Classification & Orchestration (`/api/v1/inspect`):** Accepts Websites, GitHub repositories (with SSRF-validated ZIP archive fallback), `.zip` codebases, Android `.apk`, iOS `.ipa`, OpenAPI/Swagger specs, and `Dockerfile`/`.tf` artifacts.
- **Live OSV.dev CVE Matching (`OsvLiveApiService`):** Queries `https://api.osv.dev/v1/querybatch` for discovered pinned dependencies across `PyPI`, `npm`, `Go`, `crates.io`, and `Maven`—working seamlessly even in containers without local `osv-scanner`.
- **Python AST Precision Filtering (`UniversalArchitectureAnalyzer`):** Uses Python `ast` call ranges to eliminate false positives in comments and docstrings for SQL injection, shell execution, and unsafe deserialization rules.
- **Executive Inspection Telemetry (`InspectionInsightsService`):** Computes:
  - **Overall Security Posture (0–100)** + 8 domain scores (`Frontend`, `Backend`, `API Security`, `Auth & Identity`, `Dependencies`, `Infrastructure`, `Data & Secrets`, `Workflows`, cleanly marked `Not Inspected` when unobservable)
  - **Accuracy Rating (%)** & inspection coverage confidence
  - **Inspection Time Lapse (seconds)**
  - **Hacking Risk (%) & Active Security Alerts** (automatically synced to the Security Alert Inbox)
  - **Tailored Security Test Cases** & **Production Architecture Hardening Blueprint**
  - **7-Part Remediation Action Plan** + JSON and PDF executive report exports
- **Optional Multi-Model Tool-Calling Agent (`/api/v1/inspect/{id}/ai-deep-review`):** Runs deterministic tool cross-checks free at **$0** by default, or accepts a transient write-only **Google Gemini**, **OpenAI**, or **Anthropic** API key (never saved to disk, DB, or logs) for multi-model false-positive cross-verification.

### Universal Website Security Assessment Engine (`/api/v1/websites/*`)
- **Option A — Public Website Assessment (`PASSIVE`):** Evaluates TLS/HTTPS, security headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`), cookie flags, DNS observations (`DMARC`/`SPF`), `robots.txt`/`security.txt`, and public headers without sending exploit payloads.
- **Option B — Authorized Website Assessment (`STANDARD` / `ADVANCED`):** Owner-verified via DNS TXT or `.well-known` HTTP challenge with strict domain scope, rate limits, encrypted credential storage, scoped crawling, CORS/API probes, and kill-switch support.

### Enterprise Security Intelligence & Governance
- **Attack Surface & Discovery Divisions:** Project-wide technology/AI-SDK indexing, attack-path correlation (`FindingRelationship`), OWASP LLM Top 10 checks, and live CISA KEV + FIRST EPSS + OSV.dev CVE lookups.
- **Deterministic Risk Engine (`v1.1.0`):** Reproducible scoring (`0.0` to `100.0`) weighted by CVSS, asset criticality, network exposure, KEV/EPSS, and exploit availability.
- **SSRF & Archive Defenses (`TargetSecurityValidator`, `ArchiveSecurityValidator`):** Dual-stage DNS rebinding checks, IPv4/IPv6 private/metadata CIDR blocking plus NAT64 (`64:ff9b::/96`) & IPv4-mapped (`::ffff:a.b.c.d`) unwrapping, and Zip Slip / Zip Bomb protection.
- **Human-in-the-Loop Remediation & Sandbox Verification:** Draft fixes with AI advisory diffs, approve as Security Admin, and apply patches in an ephemeral sandbox (`PatchVerificationSandbox`) supporting both local directories and GitHub URLs.
- **Policy-as-Code Gates & CycloneDX 1.5 SBOM:** Visual component table, downloadable `.cdx.json` SBOM, release gate checks, recurring scan schedules, and HMAC-SHA256 CI/CD webhooks.

---

## 3. System Architecture & Trust Boundaries

```
[Web Console (Next.js 16)] ──(JWT + RBAC)──> [FastAPI Control Plane]
                                                       │
                      ┌────────────────────────────────┴────────────────────────────────┐
                      ▼                                                                 ▼
      [Orchestrators & Risk Engine]                                     [Isolated Engines & Scanners]
      - Inspect Anything Orchestrator                                   - Architecture & Python AST Analyzer
      - Website Assessment Orchestrator                                 - App Discovery + OSV.dev Live Batch API
      - Deterministic Risk Engine (v1.1)                                - Semgrep, Gitleaks, OSV-CLI, IaC, AI, IAM
      - Correlation, Policy & SBOM                                      - Passive TLS/DNS/Header + Authorized DAST
                      │                                                                 │
                      ▼                                                                 ▼
         [PostgreSQL + RLS / SQLite]                                       [SSRF, Archive & Secret Redactor]
         - Tenant-isolated records                                         - NAT64 / Private IP / Zip Slip Guard
         - Immutable Audit & Alert Inbox                                   - Entropy & Credential Masking
                                                       │
                                                       ▼
                                     [Tool-Calling AI Cross-Verification]
                                     - Built-in Deterministic Tools ($0)
                                     - Optional Transient Gemini / OpenAI / Anthropic Key
```

---

## 4. Quick Start & Deployment

### Prerequisites
- **Python:** 3.11, 3.12, or 3.13
- **Node.js:** 20+
- **Git**

### Method A: Local Development

```bash
# 1. Clone repository
git clone https://github.com/Mahesh-011-vk/SENTINEL-AI.git
cd SENTINEL-AI

# 2. Setup Python virtual environment & install backend dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt

# 3. Apply database migrations & seed demo data
cd backend
alembic upgrade head
cd ..
PYTHONPATH=backend python3 backend/app/seed.py

# 4. Start FastAPI backend (Port 8001)
cd backend
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload
```

In a second terminal:

```bash
# 5. Start Next.js Security Console (Port 3000)
cd frontend
npm install
NEXT_PUBLIC_API_URL=http://127.0.0.1:8001/api/v1 npm run dev
```

- **Web Console UI:** [http://127.0.0.1:3000](http://127.0.0.1:3000)
- **Interactive API Docs:** [http://127.0.0.1:8001/docs](http://127.0.0.1:8001/docs)

---

### Method B: Docker Compose

```bash
docker compose up -d --build
```

Starts `backend` (`http://localhost:8000`), `frontend` (`http://localhost:3000`), `postgres` (`5432`), and `redis` (`6379`).

---

### Method C: Deploying Frontend to Vercel

The `frontend/` Next.js application is configured via [frontend/vercel.json](frontend/vercel.json) and deployed at [https://sentinel-ai-snowy-eta.vercel.app](https://sentinel-ai-snowy-eta.vercel.app):

```bash
cd frontend
npx vercel --prod --yes
```

Configure these environment variables in Vercel Project Settings (**Settings -> Environment Variables**):
- `NEXT_PUBLIC_API_URL`: Your public FastAPI backend URL (e.g. `https://your-backend.up.railway.app/api/v1`)
- `NEXT_PUBLIC_DEMO_MODE`: Set `false` for live scanning against your backend (ensure `BACKEND_CORS_ORIGINS` on FastAPI includes `https://sentinel-ai-snowy-eta.vercel.app`), or `true` for a standalone fixture preview UI.

For full multi-platform backend + database hosting topology (Railway/Render/Supabase/Kubernetes), see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

---

## 5. Pre-Configured Demo Credentials

When seeded via `backend/app/seed.py`:

| Role | Email | Password | Capabilities |
| :--- | :--- | :--- | :--- |
| **Security Admin** | `admin@sentinelai.io` | `AdminPass123!` | Inspect targets, authorize DAST scope, approve patches, configure policies & CI webhooks |
| **Lead Engineer** | `engineer@sentinelai.io` | `DevPass123!` | Run universal/custom inspections, draft fixes, execute fix verification |
| **Compliance Auditor** | `auditor@sentinelai.io` | `AuditPass123!` | Read-only review of findings, reports, SBOMs, and audit logs |

---

## 6. Automated Test Suite & Verification

The test suite contains **83 automated unit, integration, and security regression tests** (`backend/tests/`):

```bash
# Backend lint & test suite
.venv/bin/ruff check backend/ --config ruff.toml
.venv/bin/pytest -v

# Frontend typecheck, lint & production build
./frontend/node_modules/.bin/tsc -p frontend/tsconfig.json --noEmit
npm --prefix frontend run lint
npm --prefix frontend run build

# End-to-end backend smoke verification
PYTHONPATH=backend .venv/bin/python backend/tests/verify_e2e.py
```

---

## 7. Key REST API Endpoints

| Method | Endpoint | Purpose | Auth |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/login` | Authenticate and obtain JWT + refresh token | No |
| `POST` | `/api/v1/inspect/preview` | Preview target classification & planned engines | Yes |
| `POST` | `/api/v1/inspect` | Run Inspect Anything on URL, Git repo, or uploaded package | Yes |
| `POST` | `/api/v1/inspect/{id}/reverify` | Re-run inspection to verify fixes | Yes |
| `POST` | `/api/v1/inspect/{id}/ai-deep-review` | Run $0 deterministic or transient multi-model tool review | Yes |
| `GET` | `/api/v1/inspect/{id}/report` | Download executive inspection report (`pdf` / `json`) | Yes |
| `POST` | `/api/v1/websites/assessments` | Run passive or verified owner-authorized website assessment | Yes |
| `GET` | `/api/v1/projects/{id}/components` | List discovered frameworks, libraries & AI SDKs across project | Yes |
| `GET` | `/api/v1/projects/{id}/relationships` | Fetch correlated attack-path edges across findings | Yes |
| `GET` | `/api/v1/intel/cves/{cve_id}` | Query CISA KEV, FIRST EPSS & OSV.dev threat intelligence | Yes |
| `POST` | `/api/v1/remediations/{id}/apply-and-verify` | Apply approved patch in ephemeral sandbox & re-scan | Yes |
| `POST` | `/api/v1/projects/{id}/policy/evaluate` | Evaluate Policy-as-Code release gate | Yes |
| `GET` | `/api/v1/projects/{id}/sbom` | Export CycloneDX 1.5 SBOM | Yes |

---

## 8. Repository Layout

```
SENTINEL-AI/
├── .github/workflows/ci.yml       # GitHub Actions CI pipeline
├── backend/
│   ├── alembic/                  # Alembic migrations (through PostgreSQL RLS & Universal Inspection)
│   ├── app/
│   │   ├── agents/               # Tool-calling inspection agent, LLM client, patch sandbox, verifier
│   │   ├── api/v1/               # FastAPI endpoints (inspect, websites, intelligence, governance, auth)
│   │   ├── core/                 # SSRF/NAT64 guard, secret redactor, archive validator, crypto, RBAC
│   │   ├── engines/              # Architecture/AST analyzer, discovery, AI, IAM, mobile, cloud, DB
│   │   ├── models/               # SQLAlchemy models (UniversalInspection, WebsiteAssessment, Finding, etc.)
│   │   ├── scanners/             # Semgrep, Gitleaks, OSV, ZAP, Nuclei, TestSSL, OpenAPI, workspace
│   │   ├── schemas/              # Pydantic v2 validation schemas
│   │   ├── services/             # Orchestrators, OSV live batch API, insights, risk, policy, SBOM
│   │   ├── cli.py                # DevSecOps CLI tool
│   │   ├── main.py               # FastAPI entrypoint & CORS/security headers
│   │   └── seed.py               # Demo tenant & baseline seeder
│   ├── tests/                    # 83 automated Pytest unit, API & security tests
│   └── requirements.txt
├── frontend/
│   ├── public/                   # Brand visuals & static assets
│   ├── src/
│   │   ├── app/                  # Next.js App Router (Frosted glass & bento shell)
│   │   ├── components/           # InspectAnythingView, AttackSurfaceView, WebsiteAssessmentView, etc.
│   │   └── lib/api.ts            # Typed API client & interfaces
│   ├── vercel.json               # Vercel framework configuration
│   └── package.json
├── docs/                         # Architecture, threat model, schema & multi-cloud deployment docs
├── docker-compose.yml
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE
├── README.md
└── SECURITY.md
```

---

## 9. Security & License

Please review [SECURITY.md](SECURITY.md) for responsible vulnerability disclosure. Licensed under the [MIT License](LICENSE).
