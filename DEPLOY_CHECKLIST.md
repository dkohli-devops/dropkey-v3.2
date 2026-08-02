# DEPLOY_CHECKLIST.md — DropKey v3.2 Final Enterprise

Ops team checklist for deploying the DropKey v3.2 Final release.

---

## v3.2 Final — New Checks (Added in This Release)

| Item | What to verify |
|---|---|
| `boto3` active in `requirements.txt` | Run `pip show boto3` after install — must not error |
| `TRUSTED_PROXIES` auto-set in enterprise deploy | After `deploy_enterprise.sh`, check `/etc/dropkey.env` for `TRUSTED_PROXIES=127.0.0.1,10.x.x.x/...` |
| `GRAFANA_PASSWORD` set in `.env` | `grep GRAFANA_PASSWORD .env` — must not be empty; `docker compose up` will fail otherwise |
| `/session-status` enumeration blocking | `for i in {1..12}; do curl -s -o /dev/null -w "%{http_code}\n" http://localhost/session-status/AAAAAAAAAAAA; done` — 11th+ must return `429` |

---

## New Environment Variables

All new variables have safe defaults for existing deployments. Set them explicitly in production.

| Variable | Default | Required in Prod | Description |
|---|---|---|---|
| `NODE_ENV` | `development` | ✅ Yes | Set to `production` to enable startup validation [C1] |
| `METRICS_TOKEN` | `""` (disabled) | Recommended | Bearer token for `/metrics` auth [C4] |
| `METRICS_DETAILED` | `false` | Optional | Include bytes_transferred in /metrics response [C10] |
| `MAX_BUCKET_IPS` | `50000` | Optional | Hard cap on in-process rate-limit bucket IPs [C5] |
| `WS_IDLE_TIMEOUT_SECONDS` | `300` | Optional | WebSocket idle disconnect timeout [W1] |
| `LOG_FILE` | `""` (disabled) | Recommended | Path to rotating log file [C9] |
| `AUDIT_LOG_DIR` | `""` (disabled) | Recommended for compliance | Directory for daily audit log files [E5] |
| `MAX_MEMORY_SESSIONS` | `10000` | Optional | Hard cap on in-memory session store size [W8] |

---

## Pre-Deploy Checklist

### Configuration
- [ ] Set `NODE_ENV=production` in `/etc/dropkey.env`
- [ ] Set `CORS_ORIGINS=https://yourdomain.com` (replace placeholder `YOUR_DOMAIN_HERE`)
- [ ] Set `REDIS_URL=redis://:PASSWORD@127.0.0.1:6379/0`
- [ ] Set `KEY_LENGTH=12` (minimum 8; must be ≥ 8 or startup will refuse in production)
- [ ] Confirm `TURN_CREDENTIAL` is set if `TURN_URLS` is configured
- [ ] Set `METRICS_TOKEN` to a strong random string (e.g. `openssl rand -hex 32`)
- [ ] Set `LOG_FILE=/var/log/dropkey/dropkey.log` for persistent log storage
- [ ] Set `AUDIT_LOG_DIR=/var/log/dropkey/audit` for compliance audit trail
- [ ] Set `NODE_ENV=production` — this enables all startup validation guards

### Frontend
- [ ] Set `EXPECTED_BACKEND_HOST` in `frontend/static/app.js` to your production domain
  - Example: `const EXPECTED_BACKEND_HOST = "dropkey.example.com";`
  - Leave `""` to skip hostname validation (less strict, but still enforces HTTPS)

### Nginx
- [ ] Verify `nginx/dropkey.conf` domain placeholder is replaced:
  `grep YOUR_DOMAIN_HERE /etc/nginx/sites-available/dropkey` should return empty
- [ ] Confirm `/etc/nginx/conf.d/dropkey-limits.conf` exists (created by deploy.sh):
  `cat /etc/nginx/conf.d/dropkey-limits.conf`
  Should contain `limit_conn_zone` and `limit_req_zone` lines
- [ ] Run `sudo nginx -t` — must pass before reloading

### Backups
- [ ] Confirm backup was created by deploy.sh (look for `$PROJ.bak.YYYYMMDD_HHMMSS`)
- [ ] Confirm only last 3 backups remain: `ls -d /path/to/dropkey.bak.*`

---

## Deployment Steps

```bash
# 1. Pull latest code
cd /home/ubuntu/dropkey-v3
git pull

# 2. Run deploy script (creates backup, installs deps, reloads services)
bash deploy.sh

# 3. Edit env file and set all required variables
sudo nano /etc/dropkey.env

# 4. Restart service after env changes
sudo systemctl restart dropkey

# 5. Verify
curl http://localhost/health
curl http://localhost/ready
```

---

## Post-Deploy Checklist

### Health and Readiness
- [ ] `/health` returns HTTP 200:
  ```bash
  curl -s http://localhost/health | python3 -m json.tool
  ```
  Expected: `{"status": "ok", ...}`

- [ ] `/ready` returns HTTP 200:
  ```bash
  curl -s http://localhost/ready | python3 -m json.tool
  ```
  Expected: `{"ready": true, "backend": "redis"}`

### Metrics
- [ ] `/metrics` returns HTTP 403 without token (if `METRICS_TOKEN` is set):
  ```bash
  curl -s -o /dev/null -w "%{http_code}" http://localhost/metrics
  # Expected: 403
  ```

- [ ] `/metrics` returns HTTP 200 with valid token:
  ```bash
  curl -s -H "Authorization: Bearer YOUR_TOKEN" http://localhost/metrics | python3 -m json.tool
  ```

- [ ] `/metrics/prometheus` returns Prometheus text format:
  ```bash
  curl -s -H "Authorization: Bearer YOUR_TOKEN" http://localhost/metrics/prometheus
  # Expected: # HELP dropkey_transfer_success_total ...
  ```

### Startup Diagnostics
- [ ] Verify startup diagnostics logged:
  ```bash
  sudo journalctl -u dropkey -n 50 | grep startup_diagnostics
  ```
  Should show JSON with all config values (no secrets).

### Request Tracing
- [ ] Verify `X-Request-ID` header returned on all responses:
  ```bash
  curl -I http://localhost/health
  # Expected: X-Request-ID: <uuid>
  ```

### Audit Log
- [ ] If `AUDIT_LOG_DIR` is set, confirm audit log file created:
  ```bash
  ls -la $AUDIT_LOG_DIR/
  # Expected: security-audit-YYYY-MM-DD.log
  ```

### Security Headers
- [ ] Verify CSP header present:
  ```bash
  curl -s -I https://yourdomain.com/ | grep -i content-security-policy
  # Expected: content-security-policy: default-src 'self'; ...
  ```

### Redis
- [ ] Redis connection confirmed in logs:
  ```bash
  sudo journalctl -u dropkey -n 20 | grep "Redis store connected"
  ```

### Memory Store Readiness (if not using Redis)
- [ ] If running in memory mode, confirm `/ready` returns 503 at 80% capacity:
  - Test by lowering `MAX_MEMORY_SESSIONS` temporarily and creating sessions

---

## Rollback Procedure

If the new deployment fails:

```bash
# 1. Stop the service
sudo systemctl stop dropkey

# 2. Find the latest backup
ls -d /home/ubuntu/dropkey-v3.bak.* | sort | tail -1

# 3. Restore
BACKUP=$(ls -d /home/ubuntu/dropkey-v3.bak.* | sort | tail -1)
sudo cp -r $BACKUP /home/ubuntu/dropkey-v3-broken
sudo rsync -a --delete $BACKUP/ /home/ubuntu/dropkey-v3/

# 4. Restart
sudo systemctl start dropkey
curl http://localhost/health
```

---

## Compliance Notes (SOC2 / ISO27001)

For compliance audit trail requirements:

1. **Audit log shipping**: Set `AUDIT_LOG_DIR` and ship `security-audit-*.log` files to an immutable log sink (AWS S3 with Object Lock, CloudWatch Logs, Splunk, etc.)

2. **Log retention**: Configure `LOG_FILE` with the rotating handler (50MB × 14 files ≈ 700MB max). For longer retention, use a log shipper (Fluentd, Filebeat, Vector).

3. **Metrics baseline**: After deploying, capture an initial `/metrics` snapshot. Set alerts on `transfer_failure_total` spike and `active_sessions` anomalies.

4. **Redis password rotation**: The Redis password is stored only in `/etc/dropkey.env` (permissions 640, owned by root:ubuntu). To rotate:
   ```bash
   NEW_PASS=$(openssl rand -hex 32)
   sudo redis-cli CONFIG SET requirepass "$NEW_PASS"
   # Update /etc/dropkey.env (REDIS_URL line)
   sudo systemctl restart dropkey
   ```

5. **METRICS_TOKEN rotation**: Update `METRICS_TOKEN` in `/etc/dropkey.env` and restart the service. No downtime required.

---

## New Fixes — Additional Checklist Items

### FIX 2: User Status Page
- [ ] `frontend/user.html` is deployed and accessible at `https://yourdomain.com/user`
- [ ] Nginx route `location = /user` is active: `curl -s http://localhost/user | grep DropKey`
- [ ] `/session-status/` route proxies correctly: `curl -s http://localhost/session-status/AAAAAAAAAAAA`
- [ ] "Check server status →" link appears in index.html footer

### FIX 3: Runtime Config Injection
- [ ] `/config.js` returns `window.__DROPKEY_CONFIG__` with correct `backendHost`:
  ```bash
  curl -s http://localhost/config.js
  # Expected: window.__DROPKEY_CONFIG__ = { "backendHost": "yourdomain.com", ... };
  ```
- [ ] `backendHost` matches your domain (not empty string) — if empty, set `CORS_ORIGINS`
- [ ] `cache-control: no-cache` header is present on `/config.js` response
- [ ] `app.js` and `dashboard.html` both read from `window.__DROPKEY_CONFIG__` (no hardcoded host)
- [ ] Alert webhook test: `curl -X POST $ALERT_WEBHOOK_URL -d '{"test":true}'` (if configured)

### FIX 4: Alert System
- [ ] If using webhook: set `ALERT_WEBHOOK_URL` in `/etc/dropkey.env`
- [ ] If using email: set `ALERT_SMTP_HOST`, `ALERT_EMAIL_TO`, `ALERT_EMAIL_FROM`
- [ ] `alert_webhook_configured: true` appears in startup diagnostics log (if webhook set)
- [ ] Confirm `ALERT_COOLDOWN_SECONDS` is set appropriately for your on-call rotation
  (default 300s = 5 min between repeated alerts)
- [ ] Startup log shows `alert_webhook_configured` field in startup_diagnostics event

### FIX 5: Dependency Security Audit
- [ ] `pip-audit` result reviewed: `/tmp/audit_result.json`
- [ ] Zero CRITICAL severity CVEs in dependencies
- [ ] Run manually if needed: `$VENV/bin/pip-audit -r requirements.txt --format=json`

### WARNING FIX 1: Admin Dashboard Auth Hardening
- [ ] Dashboard login form shows lockout after 5 failed attempts (test in browser)
- [ ] Token stored in localStorage with `storedAt` timestamp (check browser DevTools → Application → Local Storage)
- [ ] Token auto-expires after 8 hours (check `tokenStoredAt` in localStorage entry)
- [ ] "Lock dashboard" button in sidebar clears credentials and returns to login
- [ ] `/admin/ping` endpoint returns 200 with valid token, 403 without:
  ```bash
  curl -s http://localhost/admin/ping                                          # → 403 (if token set)
  curl -s -H "Authorization: Bearer $METRICS_TOKEN" http://localhost/admin/ping  # → 200
  ```

### WARNING FIX 2: Trusted Proxy Configuration
- [ ] Set `TRUSTED_PROXIES` in `/etc/dropkey.env` to your ALB/proxy IP(s):
  ```
  TRUSTED_PROXIES=127.0.0.1,10.0.1.5   # Add your ALB IP
  ```
- [ ] Startup log shows `trusted_proxies` field with correct IP list
- [ ] Verify client IPs are correctly extracted from X-Forwarded-For in logs:
  ```bash
  sudo journalctl -u dropkey -n 20 | grep "ip"
  ```

### WARNING FIX 4: TURN Health Check
- [ ] If `TURN_URLS` is configured, confirm `/health` includes `turn_status` field:
  ```bash
  curl -s http://localhost/health | python3 -m json.tool | grep turn
  ```
- [ ] TURN reachability logged every 120s: `sudo journalctl -u dropkey | grep turn`

### WARNING FIX 5: Test Suite
- [ ] All tests pass before deploying:
  ```bash
  cd /home/ubuntu/dropkey-v3
  source venv/bin/activate
  pip install pytest pytest-asyncio httpx
  pytest tests/ -v
  ```
- [ ] Zero test failures on the target Python version

---

## Updated Environment Variables

| Variable | Default | Required in Prod | Description |
|---|---|---|---|
| `TRUSTED_PROXIES` | `127.0.0.1` | Recommended | Comma-separated trusted proxy IPs [WARNING FIX 2] |
| `ALERT_WEBHOOK_URL` | `""` (disabled) | Optional | Slack/Discord/PagerDuty webhook URL [FIX 4] |
| `ALERT_EMAIL_TO` | `""` (disabled) | Optional | Alert recipient email [FIX 4] |
| `ALERT_SMTP_HOST` | `""` | If email set | SMTP server hostname [FIX 4] |
| `ALERT_SMTP_PORT` | `587` | If email set | SMTP port [FIX 4] |
| `ALERT_SMTP_USER` | `""` | If email set | SMTP username [FIX 4] |
| `ALERT_SMTP_PASS` | `""` | If email set | SMTP password [FIX 4] |
| `ALERT_COOLDOWN_SECONDS` | `300` | Optional | Min seconds between same-type alerts [FIX 4] |
| `ALERT_FAILURE_RATE_THRESHOLD` | `10` | Optional | Failures/interval before alert [FIX 4] |
| `ALERT_REDIS_DOWN_SECONDS` | `60` | Optional | Seconds Redis must be down before alert [FIX 4] |
| `ALERT_SESSION_SPIKE_THRESHOLD` | `500` | Optional | Active sessions that trigger spike alert [FIX 4] |
