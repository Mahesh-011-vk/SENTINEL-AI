# SENTINEL AI — Multi-Platform Deployment Guide

SENTINEL AI separates the **Next.js Console** from the **FastAPI Control Plane, Data Plane, and Isolated Scanner Workers** so you can deploy cleanly on **Vercel + Railway**, **Render**, **Fly.io**, **Docker Compose**, or **Kubernetes**.

---

## 1. Platform Topology Matrix

| Component | Vercel | Railway / Render / Fly.io | Docker Compose (Self-Hosted) | Kubernetes (Enterprise) |
| :--- | :--- | :--- | :--- | :--- |
| **Next.js Console (`frontend/`)** | Native (`frontend/vercel.json`) | Node container | Frontend container | Deployment + Ingress |
| **FastAPI Gateway (`backend/`)** | Not supported (stateful workers/CORS backend) | Docker service (`uvicorn`) | `api` service | Deployment + HPA |
| **PostgreSQL 16+ & Redis 7+** | External managed | Managed Postgres + Redis | `postgres` + `redis` services | Managed RDS/CloudSQL + Redis |
| **Celery Scanner Workers** | Not supported | Worker service (hardened subprocess sandbox) | `worker` service | Celery Deployment + Ephemeral K8s `Job` Pods |

---

## 2. Deploying Frontend to Vercel

1. Import repository in Vercel and set **Root Directory** to `frontend` and **Framework Preset** to `Next.js`.
2. Configure Environment Variables:
   - **Live Backend Mode (Production):**
     - `NEXT_PUBLIC_API_URL=https://<your-backend-domain>/api/v1`
     - `NEXT_PUBLIC_DEMO_MODE=false` (default — real errors are surfaced, zero fake fallback data).
   - **Preview-Only Demo Mode (No Backend):**
     - `NEXT_PUBLIC_DEMO_MODE=true` (displays a clear `"DEMO PREVIEW MODE"` banner indicating seeded preview fixtures).
3. Add your Vercel domain(s) (e.g., `https://sentinel-ai.vercel.app`) to the backend's `BACKEND_CORS_ORIGINS` environment variable.

---

## 3. Deploying Backend + Workers (Railway / Render / Docker Compose)

### Mandatory Production Environment Variables
```bash
ENVIRONMENT=production
SECRET_KEY=<generate via: openssl rand -hex 32>   # Startup fails fast if left at dev default
DATABASE_URL=postgresql+psycopg://<user>:<pass>@<host>:5432/sentinelai
REDIS_URL=redis://<host>:6379/0
BACKEND_CORS_ORIGINS=["https://your-vercel-app.vercel.app"]
AUTO_CREATE_TABLES=false                           # Always run `alembic upgrade head`
ALLOW_MOCK_SCANNERS=false                          # Never persist emulated findings in production
ALLOW_LOCAL_TARGETS=false                          # Keep SSRF protections active
TRUST_PROXY_HEADERS=true                           # Enable ONLY behind a trusted TLS reverse proxy
```

### Database Migration Command (Run Before Booting API/Workers)
```bash
cd backend
alembic upgrade head
```

### Local Docker Compose
```bash
cp .env.example .env
# Set strong POSTGRES_PASSWORD and SECRET_KEY in .env
docker compose up -d --build
docker compose exec api alembic upgrade head
```

---

## 4. Cloud-First Zero-Local-Install Architecture (Vercel + Supabase + GitHub Actions / Workers)

To run SENTINEL AI as a cloud-first browser platform with zero local Docker or database setup for end users:

| Layer | Cloud Platform | Purpose & Free-Tier Considerations |
| :--- | :--- | :--- |
| **Web Console** | **Vercel** (`frontend/`) | Serves the static/SSR Next.js 16 console (`NEXT_PUBLIC_DEMO_MODE=false`). Heavy scanners never execute inside Vercel serverless functions (which have tight execution duration & memory caps). |
| **PostgreSQL & Storage** | **Supabase PostgreSQL** | Use Supabase Session/Transaction Pooler URI (`postgresql+psycopg://...` with SSL enabled) and run `alembic upgrade head` against Supabase Postgres (with PostgreSQL RLS policies enabled cleanly). |
| **Edge Proxy / Rate Gate** | **Cloudflare Workers / WAF** | Protects public API routes and website submission forms against abuse/bursts while forwarding client requests safely with TLS termination (`TRUST_PROXY_HEADERS=true`). |
| **API + Isolated Scanning** | **Railway / Render / Fly.io + GitHub Actions / Ephemeral Runners** | FastAPI API gateway triggers website/repository assessments; heavy CLI tools (`zap-baseline.py`, `nuclei`, `testssl.sh`, `nmap`) run in isolated ephemeral runner pods or GitHub Actions workflows. When optional heavy CLI binaries are unavailable in constrained free-tier pods, SENTINEL AI gracefully marks those tools `SKIPPED` in scanner telemetry while completing native Python passive TLS/DNS/Header/Cookie/API checks honestly without fabricating findings. |
