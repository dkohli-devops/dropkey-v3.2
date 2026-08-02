# CHANGES.md — DropKey v3.2 Final Enterprise

---

## v3.2 Final — Deployment Readiness Fixes

### [FIX-P0-A] requirements.txt — boto3 / botocore / s3transfer uncommented
**File:** `requirements.txt`

`boto3`, `botocore`, and `s3transfer` were accidentally left commented out in the enterprise release. These are **required** for:
- `push_cloudwatch_metric()` in `monitoring.py` (Auto Scaling trigger)
- `get_secret()` in `config.py` (Secrets Manager integration)
- Audit log S3 shipping in `deploy_enterprise.sh`

Without boto3, CloudWatch push silently failed and Auto Scaling never triggered.

---

### [FIX-P0-B] deploy_enterprise.sh — TRUSTED_PROXIES auto-populated from ALB subnet CIDRs
**File:** `deploy_enterprise.sh` — EC2 user-data env block

In ALB multi-instance deployments, the default `TRUSTED_PROXIES=127.0.0.1` caused all real client IPs to appear as `127.0.0.1` to the application. This meant IP-based rate limiting (`/generate-key`, `/ws/`, `/session-status`) was effectively **bypassed** — all requests from all users shared one rate-limit bucket.

Fix: at EC2 boot time, `aws ec2 describe-subnets` is called for each subnet in `SUBNET_IDS`, and the returned CIDR blocks are appended to `TRUSTED_PROXIES` in `/etc/dropkey.env` automatically. No manual configuration required.

---

### [FIX-P1] docker-compose.yml — Grafana default password removed
**File:** `docker-compose.yml`

`GF_SECURITY_ADMIN_PASSWORD` previously defaulted to `changeme` if `GRAFANA_PASSWORD` was not set. This meant monitoring dashboards with metrics tokens and transfer stats were accessible with a public-knowledge password.

Fix: the default is replaced with a `${GRAFANA_PASSWORD:?ERROR...}` bash error expansion — Docker Compose will **refuse to start** the Grafana container unless `GRAFANA_PASSWORD` is explicitly set in `.env`. `.env.example` updated with instructions.

---

### [FIX-P2-A] main.py — /session-status enumeration now actively blocked with 429
**File:** `backend/main.py` — `session_status()` handler

Previously, `/session-status` enumeration (>5 lookups/min from same IP) was only logged and written to the audit log — no active blocking. An attacker could brute-force session keys by polling this endpoint at high volume.

Fix: after 10 lookups/min from the same IP, the endpoint returns HTTP 429. The audit log entry is still written at the 5-lookup threshold for early-warning visibility.

---

### [FIX-P2-B] tests/test_session_manager.py — OTK reconnect edge case tests added
**File:** `tests/test_session_manager.py`

Two new tests cover the OTK (one-time key) reconnect edge case:
- `test_receiver_reconnect_allowed_after_key_consumed`: verifies that a legitimate receiver reconnect (ws handle still registered) is never blocked by `key_consumed=True`
- `test_receiver_blocked_after_ws_cleared_key_consumed`: verifies that a genuinely new receiver (ws handle cleared) IS blocked after key is consumed

---

## v3.1 Enterprise Hardening

All changes from the enterprise hardening pass. Every issue C1–C10, W1–W12, and E1–E6 is addressed.

---

## 🔴 CRITICAL Fixes

### [C1] config.py — Secret validation at startup
**File:** `backend/config.py` — `Settings.validate()` classmethod (lines 106–151)

Added `validate()` classmethod called at import time from `main.py`. In `NODE_ENV=production`:
- Raises `SystemExit` if `CORS_ORIGINS` is empty or contains placeholder `YOUR_DOMAIN_HERE`
- Raises `SystemExit` if `TURN_URLS` is set but `TURN_CREDENTIAL` is empty
- Raises `SystemExit` if `REDIS_URL` is empty
- Raises `SystemExit` if `KEY_LENGTH < 8`
- Logs WARNING (non-fatal) if `METRICS_TOKEN` is not set

---

### [C2] config.py — CORS_ORIGINS safe default
**File:** `backend/config.py` — `CORS_ORIGINS` property (lines 63–70)

Changed default from `[]` (ambiguous) to `["null"]` (explicit block-all). Added startup WARNING if not set in production.
**File:** `backend/main.py` — startup warning (line ~55)

---

### [C3] main.py — X-Forwarded-For IP validation
**File:** `backend/main.py` — `_ip()` function (lines ~108–125)

Added `ipaddress.ip_address(candidate)` validation. If the extracted value is not a valid IPv4 or IPv6 address, logs WARNING and falls back to `client_host`. Also writes an audit event.

---

### [C4] main.py — /metrics endpoint authentication
**Files:**
- `backend/config.py` — `METRICS_TOKEN` env var (line ~55)
- `backend/main.py` — `_check_metrics_auth()` (lines ~128–140); applied to `/metrics` and `/metrics/prometheus`

If `METRICS_TOKEN` is set, requires `Authorization: Bearer <token>`. Returns HTTP 403 on mismatch. If not set, logs WARNING at startup.

---

### [C5] main.py — Rate-limit bucket memory cap
**Files:**
- `backend/config.py` — `MAX_BUCKET_IPS` env var (line ~85)
- `backend/main.py` — `_bucket_gc()` (lines ~85–107)

Hard cap at `MAX_BUCKET_IPS=50,000`. On breach, immediately evicts the oldest 10% (by `min(timestamp)` per IP). Logs CRITICAL on breach, WARNING after eviction. Also writes audit event.

---

### [C6] session_manager.py — Key collision loop rate limiting
**File:** `backend/session_manager.py` — `create_session()` (lines ~162–195)

Added `await asyncio.sleep(0.05)` between collision retries. Logs WARNING if `collisions > 3`. Logs CRITICAL if `KEY_LENGTH < 8` AND collisions occur (key space exhaustion signal).

---

### [C7] signaling.py — Per-session WebSocket message rate limiting
**File:** `backend/signaling.py` — relay loop inside `handle()` (lines ~90–125)

Added rolling 1-second `deque` of message timestamps per session:
- `> 100 msg/s`: logs WARNING
- `> 300 msg/s`: sends `{"type":"error","code":"RATE_LIMIT"}` to peer, closes WebSocket with code `4008`

---

### [C8] security.py — File name path traversal sanitization
**File:** `backend/security.py` — `screen_file()` (lines ~54–95)

Added in this order:
1. Null-byte check: immediately rejects names containing `\x00`, logs WARNING + audit event
2. `os.path.basename()` extraction: if basename differs from raw name, logs WARNING + audit event
3. Proceeds with sanitized name

---

### [C9] logger.py — Rotating file log handler
**Files:**
- `backend/config.py` — `LOG_FILE` env var (line ~48)
- `backend/logger.py` — `configure_logging(log_file=...)` (lines ~100–125)
- `backend/main.py` — passes `settings.LOG_FILE` to `configure_logging()`

If `LOG_FILE` is set, adds a `RotatingFileHandler` (50MB, 14 backups). File handler uses colorless text (or JSON). Always writes to both stdout AND file simultaneously.

---

### [C10] monitoring.py — METRICS_DETAILED flag
**Files:**
- `backend/config.py` — `METRICS_DETAILED` env var (line ~59, default `false`)
- `backend/monitoring.py` — `snapshot(detailed=False)` (lines ~85–120)
- `backend/main.py` — passes `settings.METRICS_DETAILED` to `snapshot()`

If `METRICS_DETAILED=false` (default), omits `bytes_transferred_total` and `transfers_per_minute` from the public `/metrics` response. Both are always logged at DEBUG level.

---

## 🟡 WARNING Fixes

### [W1] signaling.py — WebSocket idle timeout
**Files:**
- `backend/config.py` — `WS_IDLE_TIMEOUT_SECONDS` env var (line ~89, default `300`)
- `backend/signaling.py` — `handle()` receive loop (lines ~128–145)
- `backend/main.py` — passes `settings` to `SignalingHandler`

`asyncio.wait_for(ws.receive_text(), timeout=WS_IDLE_TIMEOUT_SECONDS)` wraps the receive. On `asyncio.TimeoutError`, sends `{"type":"error","code":"IDLE_TIMEOUT"}` and closes with code `4000`.

---

### [W2] main.py — Explicit CORS allow_headers
**Files:**
- `backend/config.py` — `CORS_ALLOW_HEADERS` list (lines ~72–76)
- `backend/main.py` — `CORSMiddleware(allow_headers=settings.CORS_ALLOW_HEADERS)`

Replaced `allow_headers=["*"]` with `["Content-Type", "Authorization", "X-Request-ID"]`.

---

### [W3] nginx/dropkey.conf — Content-Security-Policy header
**File:** `nginx/dropkey.conf` — lines ~76–83

Added CSP header: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' wss: https:; img-src 'self' data:; worker-src 'self' blob:; frame-ancestors 'none'`

---

### [W4] nginx/dropkey.conf — proxy timeout comment + keepalive_timeout
**File:** `nginx/dropkey.conf` — lines ~97–108 and ~36

Added `keepalive_timeout 75s` to the main server block. Added explanatory comment for 7200s timeouts explaining large file transfer rationale.

---

### [W5] nginx/dropkey.conf — Rate-limit directives active by default
**File:** `nginx/dropkey.conf` — lines ~23–30, ~68, ~88–90

`limit_conn dk_ws 20` and `limit_req zone=dk_api burst=5 nodelay` are now uncommented by default in the respective `location` blocks. `limit_req_log_level warn` and `limit_conn_log_level warn` added. Zones still defined via `deploy.sh`-created `conf.d/dropkey-limits.conf` (to stay in the `http` block).

---

### [W6] deploy.sh — Suppress Redis password in terminal output
**File:** `deploy.sh` — lines ~80–105

- Password generation unchanged (still `openssl rand -hex 32`)
- Password is NOT echoed anywhere in the script
- Prints `"Redis password configured (hidden)"` instead
- `umask 077` applied before creating env file, restored after with `umask "$OLD_UMASK"`

---

### [W7] deploy.sh — Timestamped deployment backup
**File:** `deploy.sh` — lines ~32–50

Before overwriting: `cp -r $PROJ $PROJ.bak.$(date +%Y%m%d_%H%M%S)`. Keeps only the last 3 backups by sorting `.bak.*` dirs and deleting all but the 3 newest.

---

### [W8] session_manager.py — _MemoryStore size cap
**File:** `backend/session_manager.py` — `_MemoryStore.save()` (lines ~148–163), `SessionManager.create_session()` (lines ~190–195)

Added `MAX_MEMORY_SESSIONS = 10,000` constant (configurable via env). `save()` raises `SessionStoreFullError` if at cap (but allows updates to existing keys). `create_session()` catches it and raises HTTP 503.

---

### [W9] signaling.py — _send() exception log level
**File:** `backend/signaling.py` — `_send()` static method (lines ~175–190)

Changed catch to distinguish:
- `WebSocketDisconnect`, `ConnectionResetError` → `log.debug()` (normal disconnect)
- All other exceptions → `log.warning()` (unexpected, needs visibility)

---

### [W10] frontend/static/app.js — Backend URL origin validation
**File:** `frontend/static/app.js` — `_validateBackendOrigin()` (lines ~25–65)

Added `EXPECTED_BACKEND_HOST` constant (set to `""` by default — ops teams set it). On non-localhost:
- If `BACKEND.http` does not start with `https://`: shows permanent fatal error banner, sets `_backendBlocked = true`
- If `EXPECTED_BACKEND_HOST` is set and hostname doesn't match: same fatal banner
- All API calls routed through `_safeFetch()` which checks `_backendBlocked`

---

### [W11] frontend/static/crypto.js — Random HKDF salt
**Files:**
- `frontend/static/crypto.js` — `deriveSharedKey(peerB64, saltB64)`, `setSenderSalt()` (lines ~55–100)
- `frontend/static/app.js` — `_onBothReady()` (generates salt, calls `Crypto.setSenderSalt()`, sends `salt_b64` in ecdh-pubkey message)

Sender generates `crypto.getRandomValues(new Uint8Array(32))` and includes it as `salt_b64` in the `ecdh-pubkey` signaling message. Both peers derive AES key using this salt. `console.warn` printed if `salt_b64` is missing (backward compat: falls back to legacy hardcoded salt).

---

### [W12] requirements.txt — Pinned versions
**File:** `requirements.txt`

All direct and transitive dependencies pinned to exact versions. Comment at top includes Python version and pin date.

---

## 🔵 Enterprise Enhancements

### [E1] Request tracing — X-Request-ID
**Files:**
- `backend/logger.py` — `_request_id_var` context variable, `get_request_id()`, `set_request_id()` (lines ~28–38)
- `backend/main.py` — `request_id_middleware` middleware (lines ~148–160); sets context var on every request; returns `X-Request-ID` header in response; called `set_request_id()` in WS handler too
- `backend/logger.py` — `_JsonFormatter` and `_TextFormatter` inject `rid` from context var automatically

---

### [E2] Structured startup diagnostics
**File:** `backend/main.py` — lifespan startup block (lines ~75–100)

Logs single INFO JSON block at startup containing: Python version, FastAPI version, Redis status, CORS origins, rate limits, session TTL, key length, TURN configured (bool), LOG_FORMAT, LOG_LEVEL, METRICS_TOKEN set (bool), WS idle timeout, METRICS_DETAILED, audit log dir.

---

### [E3] /ready readiness probe
**File:** `backend/main.py` — `/ready` endpoint (lines ~175–195)

Returns HTTP 200 if:
- Session store is initialized
- If using memory store: fill level < 80% of `MAX_MEMORY_SESSIONS`

Returns HTTP 503 with `{"ready":false,"reason":"..."}` otherwise. Also exposed in `nginx/dropkey.conf` under `/ready` location.

---

### [E4] Prometheus /metrics/prometheus endpoint
**File:** `backend/main.py` — `/metrics/prometheus` endpoint (lines ~198–240)

Returns Prometheus text exposition format (content-type `text/plain; version=0.0.4`). Includes all counters/gauges. Applies same `METRICS_TOKEN` Bearer auth from [C4].

---

### [E5] Security event audit log
**Files:**
- `backend/config.py` — `AUDIT_LOG_DIR` env var (line ~97)
- `backend/logger.py` — `_AuditLogger` class, `audit_log` singleton (lines ~175–245)
- `backend/main.py` — `audit_log.configure(settings.AUDIT_LOG_DIR)` at startup
- `backend/security.py` — `SecurityLogger` methods write to `audit_log`; `screen_file()` writes on path traversal/null bytes
- `backend/main.py` — `_bucket_gc()` and `_ip()` write audit events

Each entry includes: `audit_id` (monotonic integer), `ts`, `event_type`, `ip`, `key_prefix`, `reason`. Written to `security-audit-YYYY-MM-DD.log` in `AUDIT_LOG_DIR`.

---

### [E6] Redis failure monitoring + reconnect detection
**File:** `backend/main.py` — `_redis_health_check()` background task (lines ~110–145)

Pings Redis every 30 seconds. On first failure: logs CRITICAL + `_redis_down_since` timestamp. If down >5 minutes: logs CRITICAL every check cycle (every 30s). If Redis reconnects after failure: logs CRITICAL (do NOT auto-switch back — data consistency risk; manual restart required). Also writes audit event on reconnect.

---

## Unfixed / Caveats

None. All C1–C10, W1–W12, E1–E6 issues were addressed.

**Notes:**
- `[W12]` (requirements.txt) was regenerated based on known-good versions as of April 2025. Run `pip-compile` to refresh transitive pins when upgrading.
- `[W11]` (HKDF random salt) is backward compatible: if `salt_b64` is missing from the signaling message, `crypto.js` falls back to the legacy hardcoded salt with a `console.warn`. Both peers must be on v3.1 for the random salt to be used.
- `[E5]` audit log is a file-based append log, not a database. For SOC2/ISO27001 compliance, you should ship these files to an immutable log sink (e.g., AWS CloudWatch, S3 with object lock).
