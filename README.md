# ⬡ DropKey v3.2 — Enterprise Secure P2P File Transfer

> WebRTC P2P · ECDH + AES-GCM 256 · SHA-256 integrity · Multi-file queue · QR pairing · TURN fallback · Resume transfers · Redis sessions · Prometheus metrics · Lua rate limiting · ALB + Auto Scaling

---

## Architecture

```
Sender Browser ────────[WebRTC DataChannel, AES-GCM 256]────────► Receiver Browser
        │                           ↕                                      │
        │              FastAPI Signaling Server                             │
        │        (relay only — never sees file bytes)                      │
        │                                                                   │
        └── ECDH P-256 key exchange ──────────────────────────────────────┘
            (shared AES key derived locally; server sees public keys only)
```

### Enterprise AWS Architecture

```
Internet
    │
    ▼
Route 53 → CloudFront (S3 Frontend CDN)
    │
    ▼
AWS ALB (TLS termination, sticky sessions)
    ├─────────────────────────┐
    ▼                         ▼
EC2 Instance #1          EC2 Instance #2
Nginx + uvicorn          Nginx + uvicorn
    │                         │
    └──────────┬──────────────┘
               ▼
    AWS ElastiCache Redis (TLS + auth)
    ← Sessions, Lua rate limiting
               │
               ▼
    CloudWatch Logs + Metrics + Alarms
    ← Auto Scaling on ActiveSessions
```

---

## Project Structure

```
dropkey-v3/
├── backend/
│   ├── main.py            ← FastAPI app, Lua rate limiting, CloudWatch push
│   ├── config.py          ← All settings via env vars, startup validation
│   ├── session_manager.py ← Redis sessions, multi-file queue, resume
│   ├── security.py        ← File screening, path traversal, MIME validation
│   ├── signaling.py       ← WebRTC relay, per-session WS rate limit
│   ├── monitoring.py      ← Metrics, Prometheus, CloudWatch push
│   └── logger.py          ← Structured JSON logging, audit log, X-Request-ID
├── frontend/
│   ├── index.html         ← Single-page UI (multi-file, QR, per-file progress)
│   └── static/
│       ├── crypto.js      ← ECDH P-256 + HKDF (random salt) + AES-GCM + SHA-256
│       ├── app.js         ← UI controller, backend origin validation
│       ├── webrtc.js      ← WebRTC engine (multi-file, resume, TURN, integrity)
│       ├── optimizer.js   ← Network detection, file optimization, magic bytes
│       └── style.css      ← Dark industrial theme
├── nginx/
│   ├── dropkey.conf       ← Single EC2 direct deploy (HTTPS, WS, rate limits)
│   └── dropkey_alb.conf   ← ALB multi-instance deploy (HTTP only, real IP)
├── requirements.txt       ← Pinned dependencies (Python 3.11)
├── deploy.sh              ← Single EC2 deploy (UFW, Redis, systemd, Nginx)
├── deploy_enterprise.sh   ← Enterprise AWS deploy (ALB, ElastiCache, ASG)
├── CHANGES.md             ← Full changelog of all hardening changes
└── DEPLOY_CHECKLIST.md    ← Pre/post deploy verification checklist
```

---

## Quick Start (Local Development)

### 1. Install

```bash
cd dropkey-v3
pip install -r requirements.txt
```

### 2. Start Backend

```bash
cd backend
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

### 3. Start Frontend

```bash
# In a new terminal, from project root
python serve_dev.py
# → http://localhost:3000
```

### 4. Test

Open **two browser tabs** → `http://localhost:3000`

| Tab 1 (Sender) | Tab 2 (Receiver) |
|---|---|
| Click **Send Files** | Click **Receive Files** |
| Click **Generate Key** | Enter the 12-char key (or scan QR) |
| Drop one or multiple files | — |
| Watch per-file progress | Files download automatically |
| SHA-256 ✅ shown per file | SHA-256 ✅ confirmed on receipt |

---

## Features

### Core Transfer
- Drag & drop multiple files at once (up to 10 GB per file)
- Sequential transfer with per-file progress bars
- Per-file SHA-256 integrity verification
- Per-chunk SHA-256 integrity — bad chunk re-sent, no full restart
- Files available for download as each completes

### QR Code Pairing
- Sender generates QR code automatically
- Receiver can scan via camera (no app needed)
- jsQR library for in-browser decoding

### Security Architecture

| Layer | Mechanism |
|---|---|
| Transport | WebRTC DTLS 1.2 (mandatory, built-in) |
| Key exchange | ECDH P-256 → HKDF (random salt) → AES-GCM 256 |
| File encryption | AES-GCM 256, fresh 12-byte IV per chunk |
| File integrity | SHA-256 per chunk + per file, verified after assembly |
| Session key | 12-char, 5×10²¹ combinations, 5-min TTL |
| Server visibility | Only ECDH public keys (server is blind to file content) |
| Path traversal | os.path.basename() + null byte rejection on all filenames |
| File screening | Extension blocklist + MIME cross-check + double-extension detection |

### TURN Fallback
- Starts with STUN-only (`iceTransportPolicy: all`)
- On ICE failure → recreates PeerConnection with `iceTransportPolicy: relay`
- Transparent to users

### Resume Transfers
- Server tracks last ACKed chunk per file in Redis
- On reconnect: sender receives `resume_file_index` + `resume_chunk`
- Session TTL auto-extends to 2 hours when transfer is active

### Network Optimization
- MIME sniffing from magic bytes
- Images → JPEG/WebP compression
- Text/JSON/XML → gzip from 1KB
- Already-compressed formats → skip
- Network-aware chunk size (16KB–256KB based on RTT)

---

## Configuration — Environment Variables

### Core Settings

```bash
# Session
SESSION_TTL_SECONDS=300     # Key expiry (auto-extends to 2h on active transfer)
KEY_LENGTH=12               # Session key length (minimum 8)
NODE_ENV=production         # Enables startup validation in production

# CORS — REQUIRED in production
CORS_ORIGINS=https://yourdomain.com   # Comma-separated. Empty = block all.

# Rate limiting
RATE_LIMIT_KEY_GEN=5        # /generate-key calls per IP per minute
RATE_LIMIT_WS=20            # WebSocket connections per IP per minute
MAX_FILES_PER_SESSION=50
MAX_FILE_SIZE=10737418240   # 10 GB
```

### Redis

```bash
# Single EC2 (local Redis with password)
REDIS_URL=redis://:YOURPASSWORD@127.0.0.1:6379/0

# AWS ElastiCache (TLS + auth token)
REDIS_URL=rediss://:AUTH_TOKEN@your-cluster.cache.amazonaws.com:6380/0

REDIS_PREFIX=dropkey:       # Key namespace (useful for multi-tenant)
```

### Logging

```bash
LOG_LEVEL=INFO              # DEBUG | INFO | WARNING | ERROR
LOG_FORMAT=json             # json (production) | text (development)
LOG_FILE=/var/log/dropkey/dropkey.log   # Rotating file (50MB × 14 backups)
AUDIT_LOG_DIR=/var/log/dropkey/audit    # Daily security audit log files
```

### Monitoring

```bash
METRICS_TOKEN=yourtoken     # Bearer token for /metrics auth (recommended)
METRICS_WINDOW_SECONDS=3600 # Rolling window for rate/latency metrics
METRICS_DETAILED=false      # true = include bytes_transferred in /metrics
AWS_DEFAULT_REGION=ap-south-1  # For CloudWatch ActiveSessions push
```

### Enterprise / Security

```bash
WS_IDLE_TIMEOUT_SECONDS=300   # WebSocket idle disconnect timeout
MAX_BUCKET_IPS=50000          # Hard cap on in-process rate-limit dict
MAX_MEMORY_SESSIONS=10000     # Hard cap on fallback memory session store

# STUN (public, no auth)
STUN_URLS=stun:stun.l.google.com:19302,stun:stun1.l.google.com:19302

# TURN (fill in after setting up coturn or AWS TURN)
TURN_URLS=turn:YOUR_IP:3478,turns:YOUR_IP:5349
TURN_USERNAME=dropkey
TURN_CREDENTIAL=YOUR_SECRET
```

---

## Deployment

### Option A — Single EC2 (Simple)

```bash
# 1. Launch EC2: Ubuntu 22.04 LTS
# 2. Security Group inbound:
#    22  TCP → Your IP
#    80  TCP → 0.0.0.0/0
#    443 TCP → 0.0.0.0/0
#    ❌ Port 8000 — DO NOT OPEN

# 3. Upload project
scp -r dropkey-v3/ ubuntu@<EC2-IP>:~/

# 4. Deploy
ssh ubuntu@<EC2-IP>
cd ~/dropkey-v3
chmod +x deploy.sh
./deploy.sh

# 5. Add HTTPS
sudo certbot --nginx -d yourdomain.com

# 6. Update env
sudo nano /etc/dropkey.env
# Set: NODE_ENV=production, CORS_ORIGINS, METRICS_TOKEN
sudo systemctl restart dropkey
```

### Option B — Enterprise AWS (ALB + Auto Scaling)

```bash
# 1. Fill in required variables in deploy_enterprise.sh:
nano deploy_enterprise.sh
# Set: VPC_ID, SUBNET_IDS, EC2_KEYPAIR, DOMAIN, AMI_ID, PROJECT_REPO

# 2. Run enterprise deploy
chmod +x deploy_enterprise.sh
./deploy_enterprise.sh

# 3. Request ACM certificate (printed in script output):
aws acm request-certificate \
  --domain-name yourdomain.com \
  --validation-method DNS \
  --region ap-south-1

# 4. Create IAM role (required for CloudWatch):
#    Role name: DropKeyInstanceProfile
#    Policy: CloudWatchAgentServerPolicy

# 5. Point DNS to ALB (printed in script output)

# 6. Verify
curl http://ALB_DNS/health   # → {"status":"ok"}
curl http://ALB_DNS/ready    # → {"ready":true,"backend":"redis"}
```

**What deploy_enterprise.sh creates:**
- 3 Security Groups (ALB, App, Redis — least-privilege)
- ElastiCache Redis (engine 7.0, TLS + auth, 1 replica, automated failover)
- EC2 Launch Template (Ubuntu 22.04, auto-installs DropKey)
- ALB + Target Group (sticky sessions, /health check, deregistration delay)
- Auto Scaling Group (min 2, max 6, ELB health checks)
- Scale-out alarm: ActiveSessions > 80 for 2 minutes
- Scale-in alarm: ActiveSessions < 20 for 10 minutes (900s cooldown)
- CloudWatch Log Groups with 30-day retention

### Nginx Config — Which File to Use

| Deployment | Nginx Config |
|---|---|
| Single EC2 (direct) | `nginx/dropkey.conf` — handles SSL termination |
| ALB + Multi-instance | `nginx/dropkey_alb.conf` — HTTP only, ALB handles SSL |

```bash
# For ALB deployment:
sudo cp nginx/dropkey_alb.conf /etc/nginx/sites-available/dropkey
sudo ln -s /etc/nginx/sites-available/dropkey /etc/nginx/sites-enabled/
sudo sed -i "s/YOUR_DOMAIN_HERE/yourdomain.com/" /etc/nginx/sites-available/dropkey
sudo nginx -t && sudo systemctl reload nginx
```

### TURN Server (coturn)

```bash
sudo apt install coturn
sudo tee /etc/turnserver.conf > /dev/null <<EOF
realm=yourdomain.com
server-name=yourdomain.com
listening-port=3478
tls-listening-port=5349
external-ip=YOUR_PUBLIC_IP
user=dropkey:YOUR_CREDENTIAL
lt-cred-mech
fingerprint
no-loopback-peers
no-multicast-peers
EOF
sudo systemctl enable coturn && sudo systemctl start coturn

# Then in /etc/dropkey.env:
TURN_URLS=turn:YOUR_IP:3478,turns:YOUR_IP:5349
TURN_USERNAME=dropkey
TURN_CREDENTIAL=YOUR_CREDENTIAL
sudo systemctl restart dropkey
```

---

## API Reference

| Endpoint | Method | Auth | Description |
|---|---|---|---|
| `/health` | GET | None | Liveness probe |
| `/ready` | GET | None | Readiness probe (503 if store unavailable) |
| `/metrics` | GET | Bearer token | Operational metrics snapshot |
| `/metrics/prometheus` | GET | Bearer token | Prometheus text format |
| `/generate-key` | POST | None | Create session (rate limited: 5/min) |
| `/ws/{key}/{role}` | WS | None | Signaling (`role`: sender \| receiver) |

### `/generate-key` Response

```json
{
  "key": "ABCD1234EFGH",
  "expires_in": 300,
  "expires_at_utc": 1720000000.123,
  "server_time_utc": 1719999700.456,
  "key_length": 12,
  "ice_servers": [
    { "urls": "stun:stun.l.google.com:19302" }
  ]
}
```

### `/metrics` Response

```json
{
  "transfer_success_total": 142,
  "transfer_failure_total": 3,
  "chunk_retry_total": 7,
  "session_created_total": 158,
  "session_expired_total": 13,
  "window_seconds": 3600,
  "transfers_in_window": 45,
  "transfer_success_rate": 0.9556,
  "transfers_per_minute": 0.75,
  "latency_transfer_ms": {"p50": 8234.5, "p95": 45123.2, "p99": 89341.0, "count": 45},
  "latency_connect_ms":  {"p50": 112.3,  "p95": 890.1,   "p99": 2341.0,  "count": 45},
  "active_sessions": 3,
  "uptime_seconds": 3600,
  "backend": "redis"
}
```

### Signaling Message Types

| Type | Direction | Description |
|---|---|---|
| `ecdh-pubkey` | Both | ECDH public key exchange (includes random HKDF salt) |
| `file-manifest` | S→R | Multi-file list (screened server-side) |
| `offer` | S→R | WebRTC SDP offer |
| `answer` | R→S | WebRTC SDP answer |
| `ice-candidate` | Both | ICE candidates |
| `transfer-ack` | R→S | Chunk ACK (resume tracking) |
| `chunk-retry` | R→S | Per-chunk hash mismatch — request re-send |
| `integrity-ok` | R→S | SHA-256 verified ✅ |
| `integrity-fail` | R→S | SHA-256 mismatch ❌ |
| `transfer-pause` | Either | Flow control pause |
| `transfer-resume` | Either | Resume after pause |
| `bye` | Either | Graceful disconnect |

---

## Monitoring

### Prometheus + Grafana

```bash
# Scrape config (prometheus.yml):
scrape_configs:
  - job_name: dropkey
    bearer_token: YOUR_METRICS_TOKEN
    static_configs:
      - targets: ['your-alb-internal-dns:80']
    metrics_path: /metrics/prometheus
```

**Available metrics:**
- `dropkey_transfer_success_total` — counter
- `dropkey_transfer_failure_total` — counter
- `dropkey_chunk_retry_total` — counter
- `dropkey_bytes_transferred_total` — counter
- `dropkey_session_created_total` — counter
- `dropkey_session_expired_total` — counter
- `dropkey_active_sessions` — gauge
- `dropkey_uptime_seconds` — gauge
- `dropkey_transfer_latency_ms{quantile="0.5|0.95|0.99"}` — gauge

### CloudWatch Auto Scaling

The backend automatically pushes `DropKey/ActiveSessions` metric to CloudWatch every 60 seconds (requires EC2 IAM role with `CloudWatchPutMetricData` permission).

Auto Scaling policies (created by `deploy_enterprise.sh`):
- **Scale OUT**: ActiveSessions > 80 for 2 consecutive minutes → add 1 instance
- **Scale IN**: ActiveSessions < 20 for 10 consecutive minutes → remove 1 instance (cooldown 15 min)

### Audit Log

Security events written to daily files in `AUDIT_LOG_DIR`:

```
security-audit-2026-04-09.log
```

Each entry: `audit_id`, `ts`, `event_type`, `ip`, `key_prefix`, `reason`

Event types: `file_name_null_byte`, `path_traversal_attempt`, `invalid_forwarded_ip`, `bucket_cap_eviction`, `redis_reconnected`, `file_blocked`, `message_blocked`

**For compliance (SOC2/ISO27001/DPDP):** Ship audit log files to an immutable sink:
```bash
# AWS S3 with Object Lock:
aws s3 sync $AUDIT_LOG_DIR s3://your-audit-bucket/dropkey/ --sse aws:kms
```

---

## Security Headers

All responses include:

```
Strict-Transport-Security: max-age=63072000; includeSubDomains
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
X-XSS-Protection: 1; mode=block
Referrer-Policy: no-referrer
Content-Security-Policy: default-src 'self'; script-src 'self'; ...
X-Request-ID: <uuid>   ← on every response for distributed tracing
```

---

## Changelog

### v3.2 Final Enterprise (Current)

**Deployment Fixes (v3.2 Final):**
- `requirements.txt`: `boto3`, `botocore`, `s3transfer` now active (were accidentally commented out) — CloudWatch push and Secrets Manager now work correctly
- `deploy_enterprise.sh`: `TRUSTED_PROXIES` auto-populated from ALB subnet CIDRs at boot — prevents IP-based rate limiting bypass in multi-instance ALB deployments
- `docker-compose.yml`: Grafana `changeme` default password removed — `GRAFANA_PASSWORD` must be set explicitly in `.env` or container refuses to start
- `main.py`: `/session-status` enumeration now returns HTTP 429 after 10 lookups/min (previously only logged — no active blocking)

### v3.1 Enterprise Hardened

**Critical Security:**
- Startup validation (`NODE_ENV=production`) — refuses to start with bad config
- CORS default changed to `["null"]` (block-all) — explicit domain required
- X-Forwarded-For validation with `ipaddress.ip_address()` — IP spoofing blocked
- `/metrics` Bearer token auth (`METRICS_TOKEN`)
- Rate-limit bucket memory cap (50,000 IPs max)
- Key collision loop rate-limited + key space exhaustion detection
- Per-session WebSocket message rate limit (100/s warn, 300/s close)
- Path traversal + null byte rejection on all filenames
- Rotating file log handler (`LOG_FILE`)

**Enterprise Features:**
- X-Request-ID distributed tracing on every request
- Structured startup diagnostics on every deploy
- `/ready` readiness probe (separate from `/health` liveness)
- `/metrics/prometheus` Prometheus text exposition endpoint
- Security event audit log (`AUDIT_LOG_DIR`)
- Redis health-check background task (CRITICAL on failure > 5 min)

**Lua Rate Limiting:**
- Atomic Redis Lua script — eliminates INCR+EXPIRE race condition
- Fallback to INCR (if Lua fails) → fallback to in-process (if Redis down)

**Advanced Monitoring:**
- CloudWatch `DropKey/ActiveSessions` push every 60s (Auto Scaling trigger)
- Prometheus quantile labels fixed: `"0.5"`, `"0.95"`, `"0.99"`

**AWS Enterprise Deploy:**
- `deploy_enterprise.sh` — full ALB + ElastiCache + ASG setup
- `nginx/dropkey_alb.conf` — ALB-optimized config (no SSL, real IP from ALB)
- Auto Scaling: min 2, max 6 instances, ELB health checks

### v3.1
- Redis distributed sessions (dual-layer: Redis state + in-process WS handles)
- Per-chunk SHA-256 integrity with chunk-retry (no full-file restart)
- Structured JSON logging with domain-specific loggers
- Prometheus-compatible `/metrics` endpoint with reservoir sampling
- Random HKDF salt for AES key derivation
- Pinned requirements.txt

### v3.0
- Multi-file queue with sequential transfer
- ECDH P-256 key exchange
- TURN fallback (transparent ICE relay)
- Resume transfers (chunk-level)
- QR code pairing

---

## Redis Password Rotation

```bash
# 1. Generate new password
NEW_PASS=$(openssl rand -hex 32)

# 2. Update Redis (no restart needed)
redis-cli -a OLD_PASS CONFIG SET requirepass "$NEW_PASS"

# 3. Update env file
sudo sed -i "s|REDIS_URL=.*|REDIS_URL=redis://:${NEW_PASS}@127.0.0.1:6379/0|" /etc/dropkey.env

# 4. Restart app
sudo systemctl restart dropkey
```

## METRICS_TOKEN Rotation

```bash
NEW_TOKEN=$(openssl rand -hex 32)
sudo sed -i "s|METRICS_TOKEN=.*|METRICS_TOKEN=${NEW_TOKEN}|" /etc/dropkey.env
sudo systemctl restart dropkey
# No downtime — token checked per-request
```

---

## ZIP for Distribution

```bash
zip -r dropkey-v3.2.zip dropkey-v3/ \
  --exclude "*.pyc" \
  --exclude "*/__pycache__/*" \
  --exclude "*/.DS_Store" \
  --exclude "*/venv/*"
```
