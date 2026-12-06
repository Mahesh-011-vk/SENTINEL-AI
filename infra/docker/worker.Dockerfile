FROM python:3.11-slim

WORKDIR /app

ARG GITLEAKS_VERSION=8.18.4
ARG OSV_SCANNER_VERSION=1.9.1

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    git \
    tar \
    && rm -rf /var/lib/apt/lists/*

# Install Gitleaks and OSV-Scanner binaries (multi-arch safe)
RUN ARCH=$(dpkg --print-architecture) && \
    if [ "$ARCH" = "amd64" ]; then GL_ARCH="x64"; OSV_ARCH="amd64"; else GL_ARCH="arm64"; OSV_ARCH="arm64"; fi && \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz" \
      | tar -xz -C /usr/local/bin gitleaks && \
    curl -fsSL "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${OSV_ARCH}" \
      -o /usr/local/bin/osv-scanner && \
    chmod +x /usr/local/bin/gitleaks /usr/local/bin/osv-scanner

COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt semgrep pip-audit

COPY backend/ .

RUN useradd -u 1000 -m sentinel && chown -R sentinel:sentinel /app
USER sentinel

CMD ["celery", "-A", "app.worker.celery_app", "worker", "-Q", "scans,dast", "--loglevel=info", "--concurrency=2"]
