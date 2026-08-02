#!/usr/bin/env bash
# setup_turn.sh — DropKey Enterprise: coturn TURN Server Provisioning
# ═══════════════════════════════════════════════════════════════════════
#
# PURPOSE:
#   Installs and configures a production-grade coturn TURN server on Ubuntu 22.04.
#   Run this on a SEPARATE EC2 instance (not on the DropKey app servers).
#   After this script completes, copy the printed TURN_URLS / TURN_CREDENTIAL
#   values into your .env and deploy_enterprise.sh.
#
# WHY TURN IS REQUIRED:
#   WebRTC STUN-only works for ~80% of users. The remaining ~20% — employees
#   behind strict corporate firewalls, symmetric NAT, or VPNs — need a TURN
#   relay server or their file transfers will silently fail.
#
# INFRASTRUCTURE REQUIREMENTS:
#   - Separate EC2 instance: t3.small or larger (Ubuntu 22.04 LTS)
#   - Security group inbound rules:
#       22   TCP  → your IP only (SSH)
#       3478 UDP  → 0.0.0.0/0   (STUN + TURN)
#       3478 TCP  → 0.0.0.0/0   (TURN TCP)
#       5349 TCP  → 0.0.0.0/0   (TURNS — TLS, for clients that block UDP)
#       49152-65535 UDP → 0.0.0.0/0  (TURN relay port range)
#   - Elastic IP attached (static public IP for TURN_URLS)
#   - Domain or just the Elastic IP is fine (coturn uses IP by default)
#
# USAGE:
#   1. Launch a new EC2 (Ubuntu 22.04), attach Elastic IP, open ports above.
#   2. SSH in, upload this script:
#        scp setup_turn.sh ubuntu@<TURN_EC2_IP>:~/
#   3. Fill in TURN_REALM and TURN_CREDENTIAL below (or pass as env vars).
#   4. Run:
#        chmod +x setup_turn.sh && sudo ./setup_turn.sh
#   5. Copy the printed output into .env and deploy_enterprise.sh.
#
# IDEMPOTENT: safe to re-run (reinstalls config, restarts coturn).
# ═══════════════════════════════════════════════════════════════════════

set -euo pipefail

# ════════════════════════════════════════════════════════════════
# CONFIGURATION — fill in before running
# ════════════════════════════════════════════════════════════════

# Realm: your domain (e.g. dropkey.example.com) or just the server IP.
# Used as the TURN server identifier in credentials.
TURN_REALM="${TURN_REALM:-}"          # e.g. turn.dropkey.example.com

# TURN shared credential (same value goes in .env TURN_CREDENTIAL).
# Generate a strong one: openssl rand -hex 24
TURN_CREDENTIAL="${TURN_CREDENTIAL:-}"

# TURN username (must match TURN_USERNAME in .env — default: dropkey)
TURN_USERNAME="${TURN_USERNAME:-dropkey}"

# TLS certificate paths (optional — required only for TURNS on port 5349).
# If blank, TURNS (TLS) will be disabled; plain TURN on 3478 still works.
# Recommended: use certbot for a real cert on your TURN domain.
TLS_CERT_FILE="${TLS_CERT_FILE:-}"    # e.g. /etc/letsencrypt/live/turn.example.com/fullchain.pem
TLS_KEY_FILE="${TLS_KEY_FILE:-}"      # e.g. /etc/letsencrypt/live/turn.example.com/privkey.pem

# ════════════════════════════════════════════════════════════════
# VALIDATION
# ════════════════════════════════════════════════════════════════

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: This script must be run as root (sudo ./setup_turn.sh)"
    exit 1
fi

if [[ -z "$TURN_REALM" ]]; then
    echo "ERROR: TURN_REALM is not set."
    echo "  Set it to your domain or this server's public IP:"
    echo "    TURN_REALM=turn.dropkey.example.com sudo ./setup_turn.sh"
    exit 1
fi

if [[ -z "$TURN_CREDENTIAL" ]]; then
    echo "ERROR: TURN_CREDENTIAL is not set."
    echo "  Generate one:  openssl rand -hex 24"
    echo "  Then run:      TURN_REALM=... TURN_CREDENTIAL=<generated> sudo ./setup_turn.sh"
    exit 1
fi

# Detect public IP (used if domain not resolved yet)
PUBLIC_IP=$(curl -sf --max-time 5 http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null \
    || curl -sf --max-time 5 https://api.ipify.org 2>/dev/null \
    || echo "")

if [[ -z "$PUBLIC_IP" ]]; then
    echo "ERROR: Could not detect public IP. Set PUBLIC_IP manually:"
    echo "  PUBLIC_IP=1.2.3.4 TURN_REALM=... TURN_CREDENTIAL=... sudo ./setup_turn.sh"
    exit 1
fi

echo ""
echo "════════════════════════════════════════════════════════════════"
echo " DropKey — coturn TURN Server Setup"
echo " Public IP:  $PUBLIC_IP"
echo " Realm:      $TURN_REALM"
echo " Username:   $TURN_USERNAME"
echo "════════════════════════════════════════════════════════════════"
echo ""

# ════════════════════════════════════════════════════════════════
# STEP 1 — Install coturn
# ════════════════════════════════════════════════════════════════
echo "── Step 1: Installing coturn ────────────────────────────────────"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y coturn curl ufw

# Enable coturn daemon (disabled by default on Ubuntu)
sed -i 's/#TURNSERVER_ENABLED=1/TURNSERVER_ENABLED=1/' /etc/default/coturn \
    || echo 'TURNSERVER_ENABLED=1' >> /etc/default/coturn
echo "  [OK] coturn installed and daemon enabled"

# ════════════════════════════════════════════════════════════════
# STEP 2 — Configure coturn
# ════════════════════════════════════════════════════════════════
echo ""
echo "── Step 2: Writing /etc/turnserver.conf ─────────────────────────"

# Build TLS block conditionally
TLS_BLOCK=""
if [[ -n "$TLS_CERT_FILE" && -n "$TLS_KEY_FILE" ]]; then
    if [[ -f "$TLS_CERT_FILE" && -f "$TLS_KEY_FILE" ]]; then
        TLS_BLOCK="cert=$TLS_CERT_FILE
pkey=$TLS_KEY_FILE
tls-listening-port=5349
no-tlsv1
no-tlsv1_1"
        echo "  [OK] TLS certificates found — TURNS (port 5349) will be enabled"
    else
        echo "  [WARN] TLS cert/key files not found — TURNS (port 5349) disabled"
        echo "         Install certbot and re-run to enable TLS:"
        echo "           certbot certonly --standalone -d $TURN_REALM"
    fi
else
    echo "  [INFO] No TLS cert configured — TURNS (port 5349) disabled"
    echo "         To enable: certbot certonly --standalone -d $TURN_REALM"
    echo "         Then re-run: TLS_CERT_FILE=... TLS_KEY_FILE=... sudo ./setup_turn.sh"
fi

# Write main config
cat > /etc/turnserver.conf << CONFEOF
# DropKey coturn configuration
# Generated by setup_turn.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ)

# ── Network ──────────────────────────────────────────────────────────
listening-port=3478
external-ip=$PUBLIC_IP
realm=$TURN_REALM
server-name=$TURN_REALM

# ── Relay port range (must match EC2 security group: 49152-65535 UDP) ─
min-port=49152
max-port=65535

# ── Authentication ────────────────────────────────────────────────────
lt-cred-mech
user=$TURN_USERNAME:$TURN_CREDENTIAL
fingerprint

# ── Security hardening ────────────────────────────────────────────────
# Prevent relay to loopback/private IPs (SSRF / internal network attacks)
no-loopback-peers
no-multicast-peers

# Reject relaying to RFC-1918 private ranges
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=::1
denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff

# ── Logging ───────────────────────────────────────────────────────────
log-file=/var/log/coturn/coturn.log
verbose

# ── TLS (conditional — only if certs provided) ────────────────────────
$TLS_BLOCK
CONFEOF

echo "  [OK] /etc/turnserver.conf written"

# ════════════════════════════════════════════════════════════════
# STEP 3 — Log directory permissions
# ════════════════════════════════════════════════════════════════
echo ""
echo "── Step 3: Log directory ────────────────────────────────────────"
mkdir -p /var/log/coturn
chown turnserver:turnserver /var/log/coturn 2>/dev/null \
    || chown nobody:nogroup /var/log/coturn
echo "  [OK] /var/log/coturn created"

# ════════════════════════════════════════════════════════════════
# STEP 4 — UFW firewall rules
# ════════════════════════════════════════════════════════════════
echo ""
echo "── Step 4: Firewall (UFW) ───────────────────────────────────────"
ufw allow 3478/udp comment "TURN UDP"
ufw allow 3478/tcp comment "TURN TCP"
if [[ -n "$TLS_BLOCK" ]]; then
    ufw allow 5349/tcp comment "TURNS TLS"
fi
ufw allow 49152:65535/udp comment "TURN relay range"
echo "  [OK] UFW rules added"
echo "  [NOTE] Ensure EC2 security group also allows these ports (UFW alone is not enough)"

# ════════════════════════════════════════════════════════════════
# STEP 5 — Enable and start coturn
# ════════════════════════════════════════════════════════════════
echo ""
echo "── Step 5: Enable and start coturn ─────────────────────────────"
systemctl daemon-reload
systemctl enable coturn
systemctl restart coturn
sleep 2

if systemctl is-active --quiet coturn; then
    echo "  [OK] coturn is running"
else
    echo "  [ERROR] coturn failed to start. Check logs:"
    echo "          journalctl -u coturn -n 30"
    journalctl -u coturn -n 20 --no-pager || true
    exit 1
fi

# ════════════════════════════════════════════════════════════════
# STEP 6 — Smoke test
# ════════════════════════════════════════════════════════════════
echo ""
echo "── Step 6: Smoke test ───────────────────────────────────────────"
if command -v turnutils_uclient &>/dev/null; then
    # Quick UDP allocation test (non-fatal — some environments block outbound)
    turnutils_uclient -T -u "$TURN_USERNAME" -w "$TURN_CREDENTIAL" \
        -p 3478 "$PUBLIC_IP" -n 1 2>&1 | tail -3 || true
    echo "  [OK] turnutils_uclient test ran (see output above)"
else
    echo "  [INFO] turnutils_uclient not available — skipping local test"
    echo "         Test from a remote machine:"
    echo "           turnutils_uclient -T -u $TURN_USERNAME -w <CREDENTIAL> -p 3478 $PUBLIC_IP -n 3"
fi

# ════════════════════════════════════════════════════════════════
# DONE — Print values to copy into .env
# ════════════════════════════════════════════════════════════════
if [[ -n "$TLS_BLOCK" ]]; then
    TURN_URLS_VALUE="turn:$PUBLIC_IP:3478,turns:$PUBLIC_IP:5349"
else
    TURN_URLS_VALUE="turn:$PUBLIC_IP:3478"
fi

echo ""
echo "════════════════════════════════════════════════════════════════"
echo " TURN SERVER READY"
echo "════════════════════════════════════════════════════════════════"
echo ""
echo " Copy these values into your .env and deploy_enterprise.sh:"
echo ""
echo "   TURN_URLS=$TURN_URLS_VALUE"
echo "   TURN_USERNAME=$TURN_USERNAME"
echo "   TURN_CREDENTIAL=$TURN_CREDENTIAL"
echo ""
echo " Then on each DropKey app server:"
echo "   sudo bash -c \"echo 'TURN_URLS=$TURN_URLS_VALUE' >> /etc/dropkey.env\""
echo "   sudo bash -c \"echo 'TURN_USERNAME=$TURN_USERNAME' >> /etc/dropkey.env\""
echo "   sudo bash -c \"echo 'TURN_CREDENTIAL=$TURN_CREDENTIAL' >> /etc/dropkey.env\""
echo "   sudo systemctl restart dropkey"
echo ""
if [[ -z "$TLS_BLOCK" ]]; then
echo " OPTIONAL — Enable TURNS (TLS on port 5349) for clients behind HTTPS-only firewalls:"
echo "   certbot certonly --standalone -d $TURN_REALM --agree-tos -m admin@$TURN_REALM"
echo "   TLS_CERT_FILE=/etc/letsencrypt/live/$TURN_REALM/fullchain.pem \\"
echo "   TLS_KEY_FILE=/etc/letsencrypt/live/$TURN_REALM/privkey.pem \\"
echo "   TURN_REALM=$TURN_REALM TURN_CREDENTIAL=$TURN_CREDENTIAL sudo ./setup_turn.sh"
echo ""
fi
echo " Logs:   journalctl -u coturn -f"
echo "         tail -f /var/log/coturn/coturn.log"
echo "════════════════════════════════════════════════════════════════"
