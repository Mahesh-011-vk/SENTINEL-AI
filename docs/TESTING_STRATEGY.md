# SENTINEL AI — Testing & Quality Verification Strategy

## 1. Test Pyramid
- **Unit & Engine Tests (`backend/tests/`)**: Test deterministic risk scoring, secret redaction, SSRF/DNS validation, archive Zip Slip / symlink / zip-bomb rejection, LLM routing + prompt-injection delimiters, and all Division 01–10 security engines against real vulnerable fixtures (`backend/tests/fixtures/vuln_app`).
- **API & Multi-Tenant RBAC Integration Tests**: Validate FastAPI router contracts, JWT refresh/logout revocation, tenant isolation (`403`), `AUDITOR` read-only enforcement, `AssetAuthorizationRecord` gating, PostgreSQL/SQLite persistence, HMAC-SHA256 CI webhooks, and Prometheus `/metrics`.
- **Database Migration & E2E Smoke Verification**: Run `alembic upgrade head` from clean schema across all revisions, populate seeded demo tenant with `python -m app.seed`, and run `tests/verify_e2e.py`.
- **Frontend Verification**: Strict TypeScript check (`tsc --noEmit`), ESLint (`npm run lint`), and Next.js production build (`npm run build`).
- **CI Pipeline (`.github/workflows/ci.yml`)**: Executes Ruff linting, full Pytest suite against real PostgreSQL 16 + Redis 7 services, Alembic migrations, and Frontend TypeScript/ESLint/Next.js builds.

## 2. Running All Checks Locally
```bash
# Backend Lint + Pytest Suite
.venv/bin/ruff check backend/ --config ruff.toml
.venv/bin/pytest -v

# Database Migration + E2E Smoke Test (Disposable SQLite DB)
cd backend
DATABASE_URL=sqlite:////tmp/sentinel_e2e.db ALLOW_MOCK_SCANNERS=true ../.venv/bin/alembic upgrade head
DATABASE_URL=sqlite:////tmp/sentinel_e2e.db ALLOW_MOCK_SCANNERS=true ../.venv/bin/python -m app.seed
DATABASE_URL=sqlite:////tmp/sentinel_e2e.db ALLOW_MOCK_SCANNERS=true PYTHONPATH=. ../.venv/bin/python tests/verify_e2e.py
rm -f /tmp/sentinel_e2e.db

# Frontend Typecheck, Lint & Production Build
./frontend/node_modules/.bin/tsc -p frontend/tsconfig.json --noEmit
npm --prefix frontend run lint
npm --prefix frontend run build
```
