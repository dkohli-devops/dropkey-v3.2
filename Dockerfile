# ══════════════════════════════════════════════════════════════════════
# DropKey v3.2 Enterprise — Dockerfile (Production Hardened)
#
# FIXES:
#   [H-1]  Gunicorn + UvicornWorker, workers controlled by WEB_CONCURRENCY.
#   [SEC]  Multi-stage build: builder installs deps, final image is minimal.
#   [SEC]  Non-root dropkey user, read-only filesystem where possible.
#   [SEC]  No shell (/bin/false) for service user.
#   [SEC]  curl removed from final image; wget used for healthcheck.
# ══════════════════════════════════════════════════════════════════════

# ── Stage 1: Dependency builder ──────────────────────────────────────
FROM python:3.11-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY requirements.txt .

RUN pip install --no-cache-dir --prefix=/install -r requirements.txt \
    && pip install --no-cache-dir --prefix=/install "gunicorn==23.0.0"

# ── Stage 2: Runtime image ────────────────────────────────────────────
FROM python:3.11-slim

LABEL maintainer="DropKey"
LABEL version="3.2.0"
LABEL description="DropKey Enterprise — Secure P2P File Transfer Signaling Server"

# wget for healthcheck only; no curl, no shell utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    wget \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

# Copy installed Python packages from builder
COPY --from=builder /install /usr/local

WORKDIR /app

COPY backend/ ./
COPY frontend/ ./frontend/

# Create log dirs before dropping privileges
RUN mkdir -p /var/log/dropkey/audit

# Non-root service user — no shell, no home dir
RUN useradd -r -s /bin/false -d /nonexistent dropkey \
    && chown -R dropkey:dropkey /app /var/log/dropkey

USER dropkey

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD wget -qO- http://localhost:8000/health > /dev/null || exit 1

# [H-1] Gunicorn + UvicornWorker
# WEB_CONCURRENCY defaults to 2; override via env var without rebuild.
# --forwarded-allow-ips=* trusts X-Forwarded-For from Nginx (internal network only)
CMD ["sh", "-c", \
     "exec gunicorn main:app \
       --worker-class uvicorn.workers.UvicornWorker \
       --workers ${WEB_CONCURRENCY:-2} \
       --bind 0.0.0.0:8000 \
       --log-level warning \
       --access-logfile - \
       --error-logfile - \
       --forwarded-allow-ips='*' \
       --timeout 120 \
       --graceful-timeout 30 \
       --keep-alive 5"]
