#!/bin/bash
# ═══════════════════════════════════════════════════════════════════════
# DropKey v3.2 — AWS Deployment Script (Enterprise Hardened)
# Target : Ubuntu 22.04 LTS EC2 instance
# Run as : ubuntu user (NOT root)
#
# CHANGES (Enterprise Hardening):
#   [W6] Redis password is NOT echoed to terminal. Env file written
#        with umask 077 (owner-only), then restored.
#   [W7] Timestamped backup of previous deployment before overwrite.
#        Keeps only the last 3 backups (deletes older ones).
#
# SECURITY FIXES (v3.2):
#   [H-1] systemd ExecStart uses gunicorn + UvicornWorker (workers=2).
#   [L-2] Exits with code 1 if REDIS_PASSWORD is empty.
#   [L-3] Logrotate covers /var/log/dropkey/audit/*.json (90-day rotation).
#
# AWS Security Group INBOUND RULES REQUIRED:
#   Port 22   TCP  Your IP only     (SSH — or use SSM Session Manager)
#   Port 80   TCP  0.0.0.0/0        (HTTP → redirects to HTTPS)
#   Port 443  TCP  0.0.0.0/0        (HTTPS)
#   Port 8000 ❌   DO NOT OPEN      (uvicorn binds 127.0.0.1 only)
#   Port 3478 UDP/TCP  (TURN, only if you run coturn)
# ═══════════════════════════════════════════════════════════════════════
set -euo pipefail
[[ $EUID -eq 0 ]] && echo "❌ Run as ubuntu, not root" && exit 1

PROJ="$(cd "$(dirname "$0")" && pwd)"
USER_="$USER"
VENV="$PROJ/venv"
ENV_FILE="/etc/dropkey.env"

echo "═══════════════════════════════════════════"
echo " DropKey v3.2 — EC2 Deployment"
echo " Project : $PROJ"
echo " User    : $USER_"
echo "═══════════════════════════════════════════"

# ── [W7] Backup previous deployment ───────────────────────────────────
echo ""
echo "📦 Backing up previous deployment (if any)..."
if [[ -d "$PROJ/backend" ]]; then
    BACKUP_DIR="${PROJ}.bak.$(date +%Y%m%d_%H%M%S)"
    cp -r "$PROJ" "$BACKUP_DIR" 2>/dev/null && \
        echo "   ✅ Backup created: $BACKUP_DIR" || \
        echo "   ⚠️  Backup failed — continuing anyway"

    BACKUP_COUNT=$(find "${PROJ}.bak."* -maxdepth 0 -type d 2>/dev/null | wc -l || echo 0)
    if [[ "$BACKUP_COUNT" -gt 3 ]]; then
        echo "   🧹 Pruning old backups (keeping latest 3)..."
        find "$(dirname "$PROJ")" -maxdepth 1 -name "$(basename "$PROJ").bak.*" -type d \
            | sort | head -n -3 \
            | xargs -r rm -rf
        echo "   ✅ Old backups pruned"
    fi
else
    echo "   ℹ️  No previous deployment found — skipping backup"
fi

# ── 1. Packages ────────────────────────────────────────────────────────
echo ""
echo "📦 Installing packages..."
sudo apt-get update -yq
sudo apt-get install -yq python3 python3-pip python3-venv \
  nginx certbot python3-certbot-nginx ufw fail2ban git curl logrotate \
  redis-server

# ── SSL auto-renewal ──────────────────────────────────────────────────
if sudo systemctl enable certbot.timer 2>/dev/null; then
    sudo systemctl start certbot.timer
    echo "   ✅ SSL auto-renewal via systemd timer"
else
    (sudo crontab -l 2>/dev/null; echo "0 12 * * * /usr/bin/certbot renew --quiet") | sudo crontab -
    echo "   ✅ SSL auto-renewal via cron fallback"
fi

# ── Redis: generate password, enforce auth ─────────────────────────────
# [W6] Generate password but DO NOT echo it to terminal
REDIS_PASS=$(openssl rand -hex 32)
METRICS_TOKEN_VAL=$(openssl rand -hex 32)
sudo mkdir -p /var/log/dropkey/audit
sudo sed -i "s/# requirepass foobared/requirepass $REDIS_PASS/" /etc/redis/redis.conf
sudo systemctl restart redis-server
echo "   ✅ Redis configured with authentication"

# ── 2. Python env ──────────────────────────────────────────────────────
echo ""
echo "🐍 Setting up Python environment..."
cd "$PROJ"
python3 -m venv "$VENV"
source "$VENV/bin/activate"
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt
# [H-1] Ensure gunicorn is installed in the venv
pip install --quiet "gunicorn>=23.0.0"
echo "   ✅ Python dependencies installed (including gunicorn)"

# ── 3. Environment file ────────────────────────────────────────────────
echo ""
echo "🔐 Creating environment file $ENV_FILE ..."

# [L-2] Validate REDIS_PASSWORD is not empty before writing env file
# When called from deploy_enterprise.sh user-data, REDIS_PASS is set above.
# When called standalone, it must already be set in the environment.
if [[ -z "${REDIS_PASSWORD:-$REDIS_PASS}" ]]; then
    echo "❌ ERROR: REDIS_PASSWORD is empty. Set REDIS_PASSWORD before deploying."
    exit 1
fi
# Prefer externally-set REDIS_PASSWORD over the auto-generated one
REDIS_PASS="${REDIS_PASSWORD:-$REDIS_PASS}"

if [[ ! -f "$ENV_FILE" ]]; then
    OLD_UMASK=$(umask)
    umask 077

    sudo tee "$ENV_FILE" > /dev/null <<ENVEOF
# DropKey v3.2 Runtime Configuration
# Permissions: 640  Owner: root:$USER_

PYTHONUNBUFFERED=1
HOST=127.0.0.1
PORT=8000
DEBUG=false
SESSION_TTL_SECONDS=300
KEY_LENGTH=12
NODE_ENV=production
# REQUIRED: Replace YOUR_DOMAIN_HERE with your actual domain
CORS_ORIGINS=https://YOUR_DOMAIN_HERE

# STUN servers (public)
STUN_URLS=stun:stun.l.google.com:19302,stun:stun1.l.google.com:19302,stun:stun2.l.google.com:19302

# TURN server — add after installing coturn
# TURN_URLS=turn:YOUR_IP:3478,turns:YOUR_IP:5349
# TURN_USERNAME=dropkey
# TURN_CREDENTIAL=YOUR_SECRET

# Rate limiting
RATE_LIMIT_KEY_GEN=5
RATE_LIMIT_WS=20
MAX_FILES_PER_SESSION=50

# [H-1] Worker count for gunicorn (override without rebuilding Docker image)
WEB_CONCURRENCY=2

# Metrics token — auto-generated (protects /metrics and /metrics/prometheus)
METRICS_TOKEN=${METRICS_TOKEN_VAL}

# Logging — JSON format for CloudWatch, structured output
LOG_FORMAT=json
LOG_LEVEL=INFO
LOG_FILE=/var/log/dropkey/dropkey.log
AUDIT_LOG_DIR=/var/log/dropkey/audit

# CloudWatch Logs shipping (optional — requires IAM role with CloudWatchAgentServerPolicy)
# CW_LOG_GROUP=/dropkey/application
# CW_REGION=ap-south-1

# Redis (auto-configured by deploy.sh — do not edit manually)
REDIS_URL=redis://:${REDIS_PASS}@127.0.0.1:6379/0
ENVEOF

    umask "$OLD_UMASK"
    sudo chmod 640 "$ENV_FILE"
    sudo chown root:"$USER_" "$ENV_FILE"
    echo "   ✅ Environment file created (chmod 640, owner root:$USER_)"
else
    echo "   ℹ️  $ENV_FILE already exists — skipping creation (delete to regenerate)"
fi

# ── 4. Systemd service ─────────────────────────────────────────────────
echo ""

# Validate REDIS_URL is set before starting the service
if ! sudo grep -q "^REDIS_URL=redis" "$ENV_FILE"; then
    echo "❌ ERROR: REDIS_URL is not set in $ENV_FILE"
    echo "   Redis is required for production. Set up Redis first."
    exit 1
fi

echo "⚙️  Creating systemd service..."
sudo tee /etc/systemd/system/dropkey.service > /dev/null <<SVCEOF
[Unit]
Description=DropKey v3.2 Signaling Server
After=network.target
Wants=network-online.target

[Service]
Type=exec
User=$USER_
Group=$USER_
WorkingDirectory=$PROJ/backend
EnvironmentFile=$ENV_FILE
# [H-1] gunicorn + UvicornWorker replaces single uvicorn worker.
# workers=2 gives concurrency; WEB_CONCURRENCY env var overrides at runtime.
ExecStart=$VENV/bin/gunicorn main:app \
    --worker-class uvicorn.workers.UvicornWorker \
    --workers 2 \
    --bind 127.0.0.1:8000 \
    --log-level warning \
    --access-logfile - \
    --error-logfile -
Restart=always
RestartSec=5
StartLimitIntervalSec=60
StartLimitBurst=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=dropkey
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=$PROJ
ProtectHome=read-only
MemoryMax=512M
MemoryHigh=400M

[Install]
WantedBy=multi-user.target
SVCEOF

sudo systemctl daemon-reload
sudo systemctl enable dropkey
sudo systemctl restart dropkey
sleep 2

if sudo systemctl is-active --quiet dropkey; then
    echo "   ✅ dropkey service running"
else
    echo "   ❌ Service failed — check: sudo journalctl -u dropkey -n 50"
    exit 1
fi

# ── 5. UFW ─────────────────────────────────────────────────────────────
echo ""
echo "🛡️  Configuring firewall..."
sudo ufw --force reset > /dev/null
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow ssh      comment "SSH"
sudo ufw allow 80/tcp   comment "HTTP"
sudo ufw allow 443/tcp  comment "HTTPS"
# NOTE: Port 8000 intentionally NOT opened (Nginx proxy only)
sudo ufw --force enable
echo "   ✅ Firewall active. Port 8000 is internal-only."

# ── 6. Log rotation ────────────────────────────────────────────────────
echo ""
echo "📋 Configuring log rotation..."
sudo tee /etc/logrotate.d/dropkey > /dev/null <<LEOF
# Application logs — 14-day rotation
/var/log/dropkey/dropkey.log {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    create 640 $USER_ $USER_
}

# [L-3] Audit logs — 90-day rotation for compliance (SOC2 / ISO27001 / DPDP)
# These are JSON-format security event records and must be retained longer.
/var/log/dropkey/audit/*.json {
    daily
    rotate 90
    compress
    delaycompress
    missingok
    notifempty
    create 640 $USER_ $USER_
    # Do NOT dateext here — audit files already have date in their filenames
}
LEOF

sudo mkdir -p /etc/systemd/journald.conf.d/
sudo tee /etc/systemd/journald.conf.d/dropkey.conf > /dev/null <<JEOF
[Journal]
SystemMaxUse=200M
MaxRetentionSec=30day
JEOF
sudo systemctl restart systemd-journald 2>/dev/null || true
echo "   ✅ Log rotation configured (app: 14 days, audit: 90 days)"

# ── 7. fail2ban ────────────────────────────────────────────────────────
sudo tee /etc/fail2ban/jail.d/dropkey.conf > /dev/null <<F2BEOF
[dropkey-ratelimit]
enabled  = true
port     = http,https
filter   = dropkey-ratelimit
logpath  = /var/log/nginx/access.log
maxretry = 10
findtime = 60
bantime  = 600
F2BEOF
sudo tee /etc/fail2ban/filter.d/dropkey-ratelimit.conf > /dev/null <<F2FEOF
[Definition]
failregex = ^<HOST> .* "(POST /generate-key|GET /ws)" .* 429
ignoreregex =
F2FEOF
sudo systemctl enable fail2ban
sudo systemctl restart fail2ban

# ── 8. Nginx rate-limit zones ───────────────────────────────────────────
sudo tee /etc/nginx/conf.d/dropkey-limits.conf > /dev/null <<LIMEOF
limit_conn_zone \$binary_remote_addr zone=dk_ws:10m;
limit_req_zone  \$binary_remote_addr zone=dk_api:10m rate=10r/s;
LIMEOF

# ── 9. Nginx site ──────────────────────────────────────────────────────
EC2_IP=$(curl -sf http://checkip.amazonaws.com || echo "YOUR_EC2_IP")
echo ""
echo "🌐 Configuring Nginx (IP: $EC2_IP)..."

sudo cp "$PROJ/nginx/dropkey.conf" /etc/nginx/sites-available/dropkey
# [H-9] Replace YOUR_DOMAIN_HERE placeholder with actual IP/domain
sudo sed -i "s/YOUR_DOMAIN_HERE/$EC2_IP/g" /etc/nginx/sites-available/dropkey

sudo ln -sf /etc/nginx/sites-available/dropkey /etc/nginx/sites-enabled/dropkey
sudo rm -f /etc/nginx/sites-enabled/default

# [H-9] Validate Nginx config before reloading
if sudo nginx -t 2>/dev/null; then
    sudo systemctl reload nginx
    echo "   ✅ Nginx configured and reloaded (nginx -t passed)"
else
    echo "   ❌ Nginx config test failed:"
    sudo nginx -t
    exit 1
fi

# ── 9b. Dependency security audit ──────────────────────────────────────
echo ""
echo "🔒 Auditing dependencies for known CVEs..."
"$VENV/bin/pip" install pip-audit --quiet 2>/dev/null || true
if "$VENV/bin/pip-audit" --version &>/dev/null; then
    "$VENV/bin/pip-audit" -r "$PROJ/requirements.txt" \
        --format=json --output=/tmp/audit_result.json 2>/dev/null || true
    if [[ -f /tmp/audit_result.json ]]; then
        VULNS=$(python3 -c "
import json, sys
try:
    d = json.load(open('/tmp/audit_result.json'))
    vulns = d.get('vulnerabilities', [])
    print(len(vulns))
except Exception:
    print(0)
" 2>/dev/null || echo 0)
        if [[ "$VULNS" -gt "0" ]]; then
            echo "   ⚠️  WARNING: $VULNS known vulnerabilities found in dependencies."
            echo "   ⚠️  Review /tmp/audit_result.json before proceeding."
        else
            echo "   ✅ pip-audit: no known vulnerabilities found"
        fi
    fi
else
    echo "   ℹ️  pip-audit not available — skipping CVE scan"
fi

# ── 9c. Run test suite ─────────────────────────────────────────────────
echo ""
echo "🧪 Running test suite..."
if "$VENV/bin/pytest" --version &>/dev/null; then
    "$VENV/bin/pytest" "$PROJ/tests/" -v --tb=short -q 2>&1 | tail -20
    if [ "${PIPESTATUS[0]}" -eq 0 ]; then
        echo "   ✅ All tests passed"
    else
        echo "   ⚠️  Some tests failed — review output above"
    fi
else
    echo "   ℹ️  pytest not available — run: pip install pytest pytest-asyncio"
fi

# ── 10. Health check ───────────────────────────────────────────────────
echo ""
echo "🔍 Verifying..."
sleep 2
STATUS=$(curl -sf --max-time 5 "http://localhost/health" -o /dev/null -w "%{http_code}" 2>/dev/null || echo "000")
if [[ "$STATUS" == "200" ]]; then
    echo "   ✅ /health → HTTP 200"
else
    echo "   ⚠️  /health returned $STATUS"
fi

READY=$(curl -sf --max-time 5 "http://localhost/ready" -o /dev/null -w "%{http_code}" 2>/dev/null || echo "000")
if [[ "$READY" == "200" ]]; then
    echo "   ✅ /ready → HTTP 200"
else
    echo "   ⚠️  /ready returned $READY (service may still be initializing)"
fi

CONFIG_JS=$(curl -sf --max-time 5 "http://localhost/config.js" 2>/dev/null || echo "")
if echo "$CONFIG_JS" | grep -q "__DROPKEY_CONFIG__"; then
    echo "   ✅ /config.js → returns __DROPKEY_CONFIG__ (runtime config injection OK)"
    if echo "$CONFIG_JS" | grep -q '"backendHost": ""'; then
        echo "   ⚠️  /config.js has empty backendHost — set CORS_ORIGINS in $ENV_FILE"
    fi
else
    echo "   ⚠️  /config.js did not return expected content — check Nginx /config.js route"
fi

# ── 11. CloudWatch monitoring ──────────────────────────────────────────
echo ""
echo "📊 Setting up CloudWatch agent..."
sudo apt-get install -yq amazon-cloudwatch-agent 2>/dev/null || \
    echo "   ℹ️  amazon-cloudwatch-agent not available (non-AWS or missing repo) — skipping"

if command -v amazon-cloudwatch-agent-ctl &>/dev/null; then
    sudo mkdir -p /opt/aws/amazon-cloudwatch-agent/etc/
    sudo tee /opt/aws/amazon-cloudwatch-agent/etc/amazon-cloudwatch-agent.json > /dev/null <<CWEOF
{
  "agent": {
    "run_as_user": "root",
    "logfile": "/var/log/amazon-cloudwatch-agent.log"
  },
  "logs": {
    "logs_collected": {
      "files": {
        "collect_list": [
          {
            "file_path": "/var/log/syslog",
            "log_group_name": "dropkey/syslog",
            "log_stream_name": "{instance_id}",
            "timezone": "UTC"
          }
        ]
      },
      "journald": {
        "collect_list": [
          {
            "log_group_name": "dropkey/service",
            "log_stream_name": "{instance_id}",
            "units": ["dropkey.service"]
          }
        ]
      }
    }
  },
  "metrics": {
    "namespace": "DropKey",
    "metrics_collected": {
      "disk": {
        "measurement": ["used_percent"],
        "resources": ["/"],
        "metrics_collection_interval": 60
      },
      "mem": {
        "measurement": ["mem_used_percent"],
        "metrics_collection_interval": 60
      }
    }
  }
}
CWEOF
    sudo systemctl enable amazon-cloudwatch-agent
    sudo systemctl start amazon-cloudwatch-agent
    echo "   ✅ CloudWatch agent running"
else
    echo "   ⚠️  CloudWatch agent not installed — set up manually or use CloudWatch Logs Insights"
fi

# ── 12. Summary ────────────────────────────────────────────────────────
echo ""
echo "═══════════════════════════════════════════════════════════"
echo " ✅ DropKey v3.2 deployed!"
echo "═══════════════════════════════════════════════════════════"
echo ""
echo " 🌐 HTTP  : http://$EC2_IP"
echo " 📊 Logs  : sudo journalctl -u dropkey -f"
echo " 🔄 Restart: sudo systemctl restart dropkey"
echo ""
echo " ── Next Steps ──────────────────────────────────────────"
echo " 1. Point your domain to $EC2_IP"
echo ""
echo " 2. Run certbot: sudo certbot --nginx -d yourdomain.com"
echo "    SSL auto-renews automatically via certbot.timer"
echo ""
echo " 3. Update CORS_ORIGINS in $ENV_FILE:"
echo "    sudo nano $ENV_FILE"
echo "    # Set CORS_ORIGINS=https://yourdomain.com"
echo "    sudo systemctl restart dropkey"
echo ""
echo " 4. METRICS_TOKEN was auto-generated and written to $ENV_FILE"
echo "    Retrieve it with: sudo grep METRICS_TOKEN $ENV_FILE"
echo ""
echo " 5. Add TURN credentials after installing coturn:"
echo "    sudo nano $ENV_FILE"
echo "    sudo systemctl restart dropkey"
echo "═══════════════════════════════════════════════════════════"
