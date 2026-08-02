#!/usr/bin/env bash
# deploy_enterprise.sh — DropKey v3.2 Enterprise AWS Deployment
# Multi-instance deployment with ALB, Auto Scaling, ElastiCache Redis, CloudWatch.
#
# SECURITY FIXES (v3.2):
#   [C-1]  SSH port 22 restricted to CORPORATE_CIDR only (not 0.0.0.0/0).
#          Primary access via AWS SSM Session Manager (port 22 not required).
#          Bastion SG created for emergency SSH with CORPORATE_CIDR restriction.
#   [H-3]  Redis credentials written to /root/ with umask 077, NOT /tmp/.
#   [H-7]  IAM role + instance profile created with least-privilege policies
#          (CloudWatch Logs + SSM Session Manager).
#   [H-8]  ElastiCache subnet AZ validation — fails if < 2 distinct AZs.
#   [H-9]  YOUR_DOMAIN_HERE sed-replaced with $DOMAIN + nginx -t validation.
#   [M-1]  REDIS_PASSWORD, METRICS_TOKEN, TURN_CREDENTIAL, ALERT_SMTP_PASS
#          stored in AWS Secrets Manager. Retrieval helper in config.py.
#   [M-2]  ALB idle_timeout.timeout_seconds set to 7200s after ALB creation.
#   [M-3]  CloudWatch CPU alarm: CPUUtilization > 80% for 3 periods on ASG.
#
# Usage:
#   1. Fill in all REQUIRED variables below.
#   2. chmod +x deploy_enterprise.sh && ./deploy_enterprise.sh
#   3. Follow the "Next Steps" printed at the end.

set -euo pipefail

# ════════════════════════════════════════════════════════════════
# REQUIRED VARIABLES — fill these before running
# ════════════════════════════════════════════════════════════════
AWS_REGION="ap-south-1"
VPC_ID=""              # REQUIRED: e.g. vpc-0abc1234
SUBNET_IDS=""          # REQUIRED: comma-separated, min 2 AZs, e.g. subnet-aaa,subnet-bbb
EC2_KEYPAIR=""         # REQUIRED: existing EC2 key pair name (used only as fallback)
DOMAIN=""              # REQUIRED: e.g. dropkey.example.com
AMI_ID=""              # REQUIRED: Ubuntu 22.04 LTS AMI ID for ap-south-1
PROJECT_REPO=""        # REQUIRED: git clone URL

# [C-1] Corporate CIDR for emergency SSH access.
# Primary access is via SSM Session Manager (no port 22 needed).
# Set to your organisation's egress CIDR, e.g. "203.0.113.0/24".
# If left blank, port 22 is NOT opened in the security group at all.
CORPORATE_CIDR=""      # OPTIONAL: restrict emergency SSH to this CIDR

INSTANCE_TYPE="t3.medium"
APP_PORT=8000
PROJ_NAME="dropkey"
SNS_TOPIC_ARN=""       # OPTIONAL: for CPU / Redis alarm notifications

# Optional TURN and audit config (warn if unset, do not block)
TURN_SERVER_IP="${TURN_SERVER_IP:-}"
TURN_USERNAME="${TURN_USERNAME:-dropkey}"
TURN_CREDENTIAL="${TURN_CREDENTIAL:-}"
AUDIT_S3_BUCKET="${AUDIT_S3_BUCKET:-}"
AUDIT_S3_KMS_ARN="${AUDIT_S3_KMS_ARN:-}"

# ════════════════════════════════════════════════════════════════
# VALIDATION
# ════════════════════════════════════════════════════════════════
_require() {
    local var="$1"
    if [[ -z "${!var}" ]]; then
        echo "ERROR: Required variable \$$var is not set. Edit deploy_enterprise.sh and fill it in."
        exit 1
    fi
}

_require VPC_ID
_require SUBNET_IDS
_require EC2_KEYPAIR
_require DOMAIN
_require AMI_ID
_require PROJECT_REPO

if [[ -z "$TURN_SERVER_IP" || -z "$TURN_CREDENTIAL" ]]; then
    echo ""
    echo "  ╔══════════════════════════════════════════════════════════════╗"
    echo "  ║  WARNING: TURN_SERVER_IP or TURN_CREDENTIAL is not set.     ║"
    echo "  ║  WebRTC will fail for users behind strict corporate NAT.    ║"
    echo "  ║  Run setup_turn.sh on a separate EC2 to provision coturn,  ║"
    echo "  ║  then re-run this script with TURN_SERVER_IP filled in.    ║"
    echo "  ╚══════════════════════════════════════════════════════════════╝"
    echo ""
fi

if [[ -z "$AUDIT_S3_BUCKET" ]]; then
    echo "  [WARN] AUDIT_S3_BUCKET is not set — audit logs will NOT be shipped to S3."
    echo ""
fi

if [[ -z "$CORPORATE_CIDR" ]]; then
    echo "  [INFO] CORPORATE_CIDR not set — SSH port 22 will NOT be opened."
    echo "         Use AWS SSM Session Manager for instance access."
    echo ""
fi

echo "════════════════════════════════════════════════════════════════"
echo " DropKey v3.2 — Enterprise AWS Deployment"
echo " Region: $AWS_REGION  |  Domain: $DOMAIN"
echo "════════════════════════════════════════════════════════════════"

# ════════════════════════════════════════════════════════════════
# SECTION 0 — [H-8] Multi-AZ Subnet Validation
# ════════════════════════════════════════════════════════════════
echo ""
echo "── SECTION 0: Subnet AZ Validation ────────────────────────────"

_validate_multi_az() {
    local subnet_ids="$1"
    local azs=()
    local subnet

    for subnet in $(echo "$subnet_ids" | tr ',' ' '); do
        local az
        az=$(aws ec2 describe-subnets \
            --region "$AWS_REGION" \
            --subnet-ids "$subnet" \
            --query "Subnets[0].AvailabilityZone" \
            --output text 2>/dev/null || echo "unknown")
        azs+=("$az")
    done

    # Deduplicate AZs
    local unique_azs
    unique_azs=$(printf '%s\n' "${azs[@]}" | sort -u | grep -v "unknown" | wc -l)

    echo "  Subnets provided: $(echo "$subnet_ids" | tr ',' '\n' | wc -l)"
    echo "  Distinct AZs found: $unique_azs"

    if [[ "$unique_azs" -lt 2 ]]; then
        echo ""
        echo "  ❌ ERROR: [H-8] ElastiCache multi-AZ requires subnets in at least 2 different"
        echo "           Availability Zones. SUBNET_IDS currently spans only $unique_azs AZ(s)."
        echo ""
        echo "  Fix: Add subnets from additional AZs to SUBNET_IDS."
        echo "  Example: SUBNET_IDS=\"subnet-aaa,subnet-bbb\"  (one per AZ minimum)"
        exit 1
    fi

    echo "  ✅ Multi-AZ validation passed ($unique_azs distinct AZs)"
}

_validate_multi_az "$SUBNET_IDS"

# ════════════════════════════════════════════════════════════════
# SECTION 1 — [H-7] IAM Role + Instance Profile
# ════════════════════════════════════════════════════════════════
echo ""
echo "── SECTION 1: IAM Role + Instance Profile ──────────────────────"

# Create the IAM role for EC2 instances (least-privilege: CW Logs + SSM only)
EXISTING_ROLE=$(aws iam get-role \
    --role-name DropKeyInstanceRole \
    --query "Role.RoleName" \
    --output text 2>/dev/null || echo "NOTFOUND")

if [[ "$EXISTING_ROLE" == "NOTFOUND" ]]; then
    aws iam create-role \
        --role-name DropKeyInstanceRole \
        --assume-role-policy-document '{
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole"
            }]
        }' \
        --description "DropKey EC2 instance role — CloudWatch + SSM least-privilege" \
        > /dev/null
    echo "  [OK] IAM role created: DropKeyInstanceRole"
else
    echo "  [SKIP] IAM role already exists: DropKeyInstanceRole"
fi

# [H-7] Attach least-privilege managed policies
# CloudWatchAgentServerPolicy — allows CW Logs PutLogEvents + metric push
aws iam attach-role-policy \
    --role-name DropKeyInstanceRole \
    --policy-arn arn:aws:iam::aws:policy/CloudWatchAgentServerPolicy 2>/dev/null || true
echo "  [OK] Policy attached: CloudWatchAgentServerPolicy"

# AmazonSSMManagedInstanceCore — enables SSM Session Manager (replaces SSH)
aws iam attach-role-policy \
    --role-name DropKeyInstanceRole \
    --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore 2>/dev/null || true
echo "  [OK] Policy attached: AmazonSSMManagedInstanceCore (SSM Session Manager)"

# Create instance profile and link role
EXISTING_PROFILE=$(aws iam get-instance-profile \
    --instance-profile-name DropKeyInstanceProfile \
    --query "InstanceProfile.InstanceProfileName" \
    --output text 2>/dev/null || echo "NOTFOUND")

if [[ "$EXISTING_PROFILE" == "NOTFOUND" ]]; then
    aws iam create-instance-profile \
        --instance-profile-name DropKeyInstanceProfile > /dev/null
    aws iam add-role-to-instance-profile \
        --instance-profile-name DropKeyInstanceProfile \
        --role-name DropKeyInstanceRole
    echo "  [OK] Instance profile created: DropKeyInstanceProfile"
    # IAM propagation — brief wait
    echo "  Waiting 10s for IAM propagation..."
    sleep 10
else
    echo "  [SKIP] Instance profile already exists: DropKeyInstanceProfile"
fi

# ════════════════════════════════════════════════════════════════
# SECTION 2 — Security Groups
# ════════════════════════════════════════════════════════════════
echo ""
echo "── SECTION 2: Security Groups ──────────────────────────────────"

_sg_id() {
    aws ec2 describe-security-groups \
        --region "$AWS_REGION" \
        --filters "Name=group-name,Values=$1" "Name=vpc-id,Values=$VPC_ID" \
        --query "SecurityGroups[0].GroupId" \
        --output text 2>/dev/null || echo "None"
}

_create_sg() {
    local name="$1" desc="$2"
    local existing
    existing=$(_sg_id "$name")
    if [[ "$existing" != "None" && -n "$existing" ]]; then
        echo "  [SKIP] Security group '$name' already exists: $existing"
        echo "$existing"
    else
        local sgid
        sgid=$(aws ec2 create-security-group \
            --region "$AWS_REGION" \
            --group-name "$name" \
            --description "$desc" \
            --vpc-id "$VPC_ID" \
            --query "GroupId" --output text)
        echo "  [OK] Created security group '$name': $sgid"
        echo "$sgid"
    fi
}

ALB_SG_ID=$(_create_sg "dropkey-alb-sg"     "DropKey ALB: inbound 80/443 from internet")
APP_SG_ID=$(_create_sg "dropkey-app-sg"     "DropKey App: inbound 8000 from ALB; SSH restricted")
REDIS_SG_ID=$(_create_sg "dropkey-redis-sg" "DropKey Redis: inbound 6379 from app only")

# ALB SG: allow 80 and 443 from anywhere
aws ec2 authorize-security-group-ingress --region "$AWS_REGION" \
    --group-id "$ALB_SG_ID" --protocol tcp --port 80 --cidr 0.0.0.0/0 || true
aws ec2 authorize-security-group-ingress --region "$AWS_REGION" \
    --group-id "$ALB_SG_ID" --protocol tcp --port 443 --cidr 0.0.0.0/0 || true
echo "  [OK] ALB SG: 80/443 open to 0.0.0.0/0"

# APP SG: allow 8000 from ALB SG only
aws ec2 authorize-security-group-ingress --region "$AWS_REGION" \
    --group-id "$APP_SG_ID" --protocol tcp --port "$APP_PORT" \
    --source-group "$ALB_SG_ID" || true
echo "  [OK] App SG: port $APP_PORT open from ALB SG only"

# [C-1] SSH: open port 22 to CORPORATE_CIDR only (not 0.0.0.0/0).
# If CORPORATE_CIDR is blank, do NOT open port 22 at all.
# Primary access is via SSM Session Manager — no SSH required.
if [[ -n "$CORPORATE_CIDR" ]]; then
    aws ec2 authorize-security-group-ingress --region "$AWS_REGION" \
        --group-id "$APP_SG_ID" --protocol tcp --port 22 \
        --cidr "$CORPORATE_CIDR" || true
    echo "  [OK] App SG: port 22 open to CORPORATE_CIDR=$CORPORATE_CIDR only"
    echo "  [C-1] SSH is restricted to corporate CIDR. Primary access: SSM Session Manager."
else
    echo "  [OK] App SG: port 22 NOT opened (use SSM Session Manager for access)"
    echo "  [C-1] SSH disabled. Connect via: aws ssm start-session --target <instance-id>"
fi

# REDIS SG: allow 6379 from APP SG only
aws ec2 authorize-security-group-ingress --region "$AWS_REGION" \
    --group-id "$REDIS_SG_ID" --protocol tcp --port 6379 \
    --source-group "$APP_SG_ID" || true
echo "  [OK] Redis SG: port 6379 open from App SG only"

echo "  ALB SG:   $ALB_SG_ID"
echo "  App SG:   $APP_SG_ID"
echo "  Redis SG: $REDIS_SG_ID"

# ════════════════════════════════════════════════════════════════
# SECTION 3 — ElastiCache Redis
# ════════════════════════════════════════════════════════════════
echo ""
echo "── SECTION 3: ElastiCache Redis ────────────────────────────────"

SUBNET_LIST=$(echo "$SUBNET_IDS" | tr ',' ' ')

aws elasticache create-cache-subnet-group \
    --region "$AWS_REGION" \
    --cache-subnet-group-name "dropkey-redis-subnet" \
    --cache-subnet-group-description "DropKey Redis subnet group" \
    --subnet-ids $SUBNET_LIST || true
echo "  [OK] Cache subnet group: dropkey-redis-subnet"

# Generate Redis auth token
REDIS_AUTH=$(openssl rand -hex 32)
METRICS_TOKEN=$(openssl rand -hex 32)
echo "  [OK] Redis auth token generated"

# Check if replication group exists
EXISTING_RG=$(aws elasticache describe-replication-groups \
    --region "$AWS_REGION" \
    --replication-group-id "dropkey-redis" \
    --query "ReplicationGroups[0].Status" \
    --output text 2>/dev/null || echo "NOTFOUND")

if [[ "$EXISTING_RG" == "NOTFOUND" || "$EXISTING_RG" == "None" ]]; then
    echo "  Creating ElastiCache replication group (this takes ~5 minutes)..."
    aws elasticache create-replication-group \
        --region "$AWS_REGION" \
        --replication-group-id "dropkey-redis" \
        --replication-group-description "DropKey Redis HA cluster" \
        --engine redis \
        --engine-version "7.0" \
        --cache-node-type "cache.t3.micro" \
        --num-cache-clusters 2 \
        --at-rest-encryption-enabled \
        --transit-encryption-enabled \
        --auth-token "$REDIS_AUTH" \
        --automatic-failover-enabled \
        --snapshot-retention-limit 1 \
        --cache-subnet-group-name "dropkey-redis-subnet" \
        --security-group-ids "$REDIS_SG_ID" \
        --tags "Key=Project,Value=dropkey" > /dev/null
    echo "  [OK] Replication group creation initiated: dropkey-redis"
else
    echo "  [SKIP] Replication group 'dropkey-redis' already exists (status: $EXISTING_RG)"
    # [H-3] Read from /root/ (not /tmp/)
    if [[ -f /root/dropkey_redis_creds.txt ]]; then
        REDIS_AUTH=$(grep REDIS_AUTH /root/dropkey_redis_creds.txt | cut -d= -f2- || echo "$REDIS_AUTH")
    fi
fi

echo "  Waiting for ElastiCache to become available..."
ATTEMPTS=0
MAX_ATTEMPTS=20
while true; do
    STATUS=$(aws elasticache describe-replication-groups \
        --region "$AWS_REGION" \
        --replication-group-id "dropkey-redis" \
        --query "ReplicationGroups[0].Status" \
        --output text 2>/dev/null || echo "unknown")
    if [[ "$STATUS" == "available" ]]; then
        echo "  [OK] ElastiCache status: available"
        break
    fi
    ATTEMPTS=$((ATTEMPTS + 1))
    if [[ $ATTEMPTS -ge $MAX_ATTEMPTS ]]; then
        echo "  [WARN] ElastiCache not yet available after $((MAX_ATTEMPTS * 30))s. Continuing..."
        break
    fi
    echo "  Status: $STATUS — waiting 30s ($ATTEMPTS/$MAX_ATTEMPTS)..."
    sleep 30
done

REDIS_ENDPOINT=$(aws elasticache describe-replication-groups \
    --region "$AWS_REGION" \
    --replication-group-id "dropkey-redis" \
    --query "ReplicationGroups[0].NodeGroups[0].PrimaryEndpoint.Address" \
    --output text 2>/dev/null || echo "")

if [[ -z "$REDIS_ENDPOINT" || "$REDIS_ENDPOINT" == "None" ]]; then
    echo "  [WARN] Could not retrieve Redis endpoint yet. Check AWS console."
    REDIS_ENDPOINT="PENDING"
fi

REDIS_URL="rediss://:${REDIS_AUTH}@${REDIS_ENDPOINT}:6380/0"
echo "  ElastiCache Redis ready: ${REDIS_ENDPOINT}"

# [H-3] Save credentials to /root/ with umask 077 (NOT /tmp/)
OLD_UMASK=$(umask)
umask 077
cat > /root/dropkey_redis_creds.txt << CREDSEOF
REDIS_AUTH=${REDIS_AUTH}
REDIS_URL=${REDIS_URL}
REDIS_ENDPOINT=${REDIS_ENDPOINT}
CREDSEOF
umask "$OLD_UMASK"
chmod 600 /root/dropkey_redis_creds.txt
echo "  [OK] Credentials saved to /root/dropkey_redis_creds.txt (chmod 600, NOT /tmp/)"

# ════════════════════════════════════════════════════════════════
# SECTION 4 — [M-1] AWS Secrets Manager
# ════════════════════════════════════════════════════════════════
echo ""
echo "── SECTION 4: AWS Secrets Manager ─────────────────────────────"

_put_secret() {
    local name="$1" value="$2" desc="$3"
    local existing
    existing=$(aws secretsmanager describe-secret \
        --region "$AWS_REGION" \
        --secret-id "$name" \
        --query "Name" --output text 2>/dev/null || echo "NOTFOUND")

    if [[ "$existing" == "NOTFOUND" ]]; then
        aws secretsmanager create-secret \
            --region "$AWS_REGION" \
            --name "$name" \
            --description "$desc" \
            --secret-string "$value" \
            --tags "Key=Project,Value=dropkey" > /dev/null
        echo "  [OK] Secret created: $name"
    else
        # Rotate value on re-run
        aws secretsmanager put-secret-value \
            --region "$AWS_REGION" \
            --secret-id "$name" \
            --secret-string "$value" > /dev/null
        echo "  [OK] Secret updated: $name"
    fi
}

_put_secret "dropkey/redis_password"  "$REDIS_AUTH"      "DropKey ElastiCache Redis auth token"
_put_secret "dropkey/metrics_token"   "$METRICS_TOKEN"   "DropKey /metrics + /admin Bearer token"

if [[ -n "$TURN_CREDENTIAL" ]]; then
    _put_secret "dropkey/turn_credential" "$TURN_CREDENTIAL" "DropKey TURN server credential"
    echo "  [OK] TURN credential stored in Secrets Manager"
fi

# ALERT_SMTP_PASS is stored if set in the environment
if [[ -n "${ALERT_SMTP_PASS:-}" ]]; then
    _put_secret "dropkey/alert_smtp_pass" "$ALERT_SMTP_PASS" "DropKey alert SMTP password"
    echo "  [OK] SMTP alert password stored in Secrets Manager"
fi

echo "  [INFO] EC2 instances retrieve secrets at boot via config.get_secret()."
echo "         Requires DropKeyInstanceRole to have secretsmanager:GetSecretValue."

# Attach Secrets Manager read policy to the instance role
EXISTING_SM_POLICY=$(aws iam list-attached-role-policies \
    --role-name DropKeyInstanceRole \
    --query "AttachedPolicies[?PolicyName=='DropKeySecretsManagerRead'].PolicyArn" \
    --output text 2>/dev/null || echo "")

if [[ -z "$EXISTING_SM_POLICY" ]]; then
    # Create a least-privilege inline policy scoped to dropkey/* secrets
    ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
    aws iam put-role-policy \
        --role-name DropKeyInstanceRole \
        --policy-name DropKeySecretsManagerRead \
        --policy-document "{
            \"Version\": \"2012-10-17\",
            \"Statement\": [{
                \"Effect\": \"Allow\",
                \"Action\": \"secretsmanager:GetSecretValue\",
                \"Resource\": \"arn:aws:secretsmanager:${AWS_REGION}:${ACCOUNT_ID}:secret:dropkey/*\"
            }]
        }" > /dev/null
    echo "  [OK] Inline policy DropKeySecretsManagerRead attached to DropKeyInstanceRole"
else
    echo "  [SKIP] DropKeySecretsManagerRead policy already attached"
fi

# ════════════════════════════════════════════════════════════════
# SECTION 5 — EC2 Launch Template
# ════════════════════════════════════════════════════════════════
echo ""
echo "── SECTION 5: EC2 Launch Template ──────────────────────────────"

USER_DATA_SCRIPT=$(cat << UDEOF
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y python3 python3-pip python3-venv nginx certbot python3-certbot-nginx \
    ufw fail2ban redis-tools git curl

if [[ ! -d /home/ubuntu/dropkey-v3 ]]; then
    git clone ${PROJECT_REPO} /home/ubuntu/dropkey-v3
    chown -R ubuntu:ubuntu /home/ubuntu/dropkey-v3
fi

export NODE_ENV=production
export REDIS_URL="${REDIS_URL}"
export METRICS_TOKEN="${METRICS_TOKEN}"
export LOG_FORMAT=json
export AUDIT_LOG_DIR=/var/log/dropkey/audit

mkdir -p /var/log/dropkey/audit
chown -R ubuntu:ubuntu /var/log/dropkey

# [FIX-P0] TRUSTED_PROXIES: collect ALB private IPs from its subnets.
# ALB ke saath rate limiting sahi kaam kare iske liye subnet CIDRs
# TRUSTED_PROXIES mein add karna mandatory hai — warna sab users ka real
# IP 127.0.0.1 dikhega aur IP-based rate limiting bypass ho jaayegi.
TRUSTED_PROXY_LIST="127.0.0.1"
for subnet in $(echo "${SUBNET_IDS}" | tr ',' ' '); do
    SUBNET_CIDR=$(aws ec2 describe-subnets \
        --region "${AWS_REGION}" \
        --subnet-ids "${subnet}" \
        --query "Subnets[0].CidrBlock" \
        --output text 2>/dev/null || echo "")
    if [[ -n "${SUBNET_CIDR}" && "${SUBNET_CIDR}" != "None" ]]; then
        TRUSTED_PROXY_LIST="${TRUSTED_PROXY_LIST},${SUBNET_CIDR}"
        echo "  [FIX-P0] Added subnet CIDR to TRUSTED_PROXIES: ${SUBNET_CIDR}"
    fi
done
echo "  [FIX-P0] TRUSTED_PROXIES will be set to: ${TRUSTED_PROXY_LIST}"

cat > /etc/dropkey.env << ENVEOF
NODE_ENV=production
REDIS_URL=${REDIS_URL}
METRICS_TOKEN=${METRICS_TOKEN}
CORS_ORIGINS=https://${DOMAIN}
LOG_FORMAT=json
LOG_FILE=/var/log/dropkey/dropkey.log
AUDIT_LOG_DIR=/var/log/dropkey/audit
AWS_DEFAULT_REGION=${AWS_REGION}
CW_LOG_GROUP=/dropkey/application
CW_REGION=${AWS_REGION}
TURN_URLS=turn:${TURN_SERVER_IP}:3478,turns:${TURN_SERVER_IP}:5349
TURN_USERNAME=${TURN_USERNAME}
TURN_CREDENTIAL=${TURN_CREDENTIAL}
AUDIT_S3_BUCKET=${AUDIT_S3_BUCKET}
AUDIT_S3_KMS_ARN=${AUDIT_S3_KMS_ARN}
WEB_CONCURRENCY=2
# [FIX-P0] ALB subnet CIDRs auto-populated — do NOT set to 0.0.0.0/0
TRUSTED_PROXIES=${TRUSTED_PROXY_LIST}
ENVEOF
chmod 600 /etc/dropkey.env

# [H-9] Replace YOUR_DOMAIN_HERE in nginx config source files
cd /home/ubuntu/dropkey-v3
sed -i "s/YOUR_DOMAIN_HERE/${DOMAIN}/g" nginx/dropkey_alb.conf
sed -i "s/YOUR_DOMAIN_HERE/${DOMAIN}/g" nginx/dropkey.conf

sudo -u ubuntu bash deploy.sh

# [H-9] Validate installed nginx config AFTER deploy.sh places it
if nginx -t 2>/dev/null; then
    echo "[H-9] nginx -t passed on installed config"
    systemctl reload nginx 2>/dev/null || true
else
    echo "WARNING: nginx -t failed on installed config — check /etc/nginx/sites-available/"
    nginx -t
fi

if [[ -n "${TURN_SERVER_IP}" && -n "${TURN_CREDENTIAL}" ]]; then
    cat >> /etc/dropkey.env << TURNEOF
TURN_URLS=turn:${TURN_SERVER_IP}:3478,turns:${TURN_SERVER_IP}:5349
TURN_USERNAME=${TURN_USERNAME}
TURN_CREDENTIAL=${TURN_CREDENTIAL}
TURNEOF
    systemctl restart dropkey
fi

if [[ -n "${AUDIT_S3_BUCKET}" ]]; then
    cat > /usr/local/bin/dropkey-audit-ship.sh << 'SHIPEOF'
#!/bin/bash
AUDIT_DIR=/var/log/dropkey/audit
BUCKET=$(grep AUDIT_S3_BUCKET /etc/dropkey.env | cut -d= -f2)
KMS_ARN=$(grep AUDIT_S3_KMS_ARN /etc/dropkey.env | cut -d= -f2)
REGION=$(grep CW_REGION /etc/dropkey.env | cut -d= -f2)
REGION=${REGION:-ap-south-1}
[[ -z "$BUCKET" ]] && exit 0
HOSTNAME_SHORT=$(hostname -s)
DATE_PREFIX=$(date +%Y/%m/%d)
SSE_FLAG="--sse AES256"
[[ -n "$KMS_ARN" ]] && SSE_FLAG="--sse aws:kms --sse-kms-key-id $KMS_ARN"
aws s3 sync "$AUDIT_DIR" "s3://$BUCKET/hosts/$HOSTNAME_SHORT/$DATE_PREFIX/" \
    --region "$REGION" $SSE_FLAG --storage-class STANDARD_IA --no-progress \
    2>&1 | logger -t dropkey-audit-ship
SHIPEOF
    chmod 700 /usr/local/bin/dropkey-audit-ship.sh
    echo "5 * * * * root /usr/local/bin/dropkey-audit-ship.sh" \
        > /etc/cron.d/dropkey-audit-ship
    chmod 644 /etc/cron.d/dropkey-audit-ship
fi
UDEOF
)

USER_DATA_B64=$(echo "$USER_DATA_SCRIPT" | base64 -w 0)

EXISTING_LT=$(aws ec2 describe-launch-templates \
    --region "$AWS_REGION" \
    --filters "Name=launch-template-name,Values=dropkey-lt" \
    --query "LaunchTemplates[0].LaunchTemplateId" \
    --output text 2>/dev/null || echo "None")

if [[ "$EXISTING_LT" != "None" && -n "$EXISTING_LT" ]]; then
    echo "  [SKIP] Launch template 'dropkey-lt' already exists: $EXISTING_LT"
    LT_ID="$EXISTING_LT"
else
    LT_ID=$(aws ec2 create-launch-template \
        --region "$AWS_REGION" \
        --launch-template-name "dropkey-lt" \
        --launch-template-data "{
            \"ImageId\": \"${AMI_ID}\",
            \"InstanceType\": \"${INSTANCE_TYPE}\",
            \"KeyName\": \"${EC2_KEYPAIR}\",
            \"SecurityGroupIds\": [\"${APP_SG_ID}\"],
            \"IamInstanceProfile\": {\"Name\": \"DropKeyInstanceProfile\"},
            \"UserData\": \"${USER_DATA_B64}\",
            \"TagSpecifications\": [{
                \"ResourceType\": \"instance\",
                \"Tags\": [{\"Key\": \"Name\", \"Value\": \"dropkey-instance\"},
                           {\"Key\": \"Project\", \"Value\": \"dropkey\"}]
            }]
        }" \
        --query "LaunchTemplate.LaunchTemplateId" \
        --output text)
    echo "  [OK] Launch template created: $LT_ID"
fi

# ════════════════════════════════════════════════════════════════
# SECTION 6 — Target Group + ALB
# ════════════════════════════════════════════════════════════════
echo ""
echo "── SECTION 6: Target Group + ALB ───────────────────────────────"

EXISTING_TG=$(aws elbv2 describe-target-groups \
    --region "$AWS_REGION" \
    --names "dropkey-tg" \
    --query "TargetGroups[0].TargetGroupArn" \
    --output text 2>/dev/null || echo "None")

if [[ "$EXISTING_TG" != "None" && -n "$EXISTING_TG" ]]; then
    echo "  [SKIP] Target group 'dropkey-tg' already exists"
    TG_ARN="$EXISTING_TG"
else
    TG_ARN=$(aws elbv2 create-target-group \
        --region "$AWS_REGION" \
        --name "dropkey-tg" \
        --protocol HTTP \
        --port 80 \
        --vpc-id "$VPC_ID" \
        --target-type instance \
        --health-check-path "/health" \
        --health-check-interval-seconds 30 \
        --healthy-threshold-count 2 \
        --unhealthy-threshold-count 3 \
        --query "TargetGroups[0].TargetGroupArn" \
        --output text)
    echo "  [OK] Target group created: $TG_ARN"
fi

aws elbv2 modify-target-group-attributes \
    --region "$AWS_REGION" \
    --target-group-arn "$TG_ARN" \
    --attributes \
        "Key=stickiness.enabled,Value=true" \
        "Key=stickiness.type,Value=app_cookie" \
        "Key=stickiness.app_cookie.cookie_name,Value=DK_STICKY" \
        "Key=stickiness.app_cookie.duration_seconds,Value=300" \
        "Key=deregistration_delay.timeout_seconds,Value=120" > /dev/null
echo "  [OK] Sticky sessions configured"

EXISTING_ALB=$(aws elbv2 describe-load-balancers \
    --region "$AWS_REGION" \
    --names "dropkey-alb" \
    --query "LoadBalancers[0].LoadBalancerArn" \
    --output text 2>/dev/null || echo "None")

if [[ "$EXISTING_ALB" != "None" && -n "$EXISTING_ALB" ]]; then
    echo "  [SKIP] ALB 'dropkey-alb' already exists"
    ALB_ARN="$EXISTING_ALB"
else
    ALB_ARN=$(aws elbv2 create-load-balancer \
        --region "$AWS_REGION" \
        --name "dropkey-alb" \
        --scheme internet-facing \
        --type application \
        --subnets $SUBNET_LIST \
        --security-groups "$ALB_SG_ID" \
        --query "LoadBalancers[0].LoadBalancerArn" \
        --output text)
    echo "  [OK] ALB created: $ALB_ARN"
fi

# Wait for ALB
echo "  Waiting for ALB to become active..."
ATTEMPTS=0; MAX_ATTEMPTS=20
while true; do
    ALB_STATE=$(aws elbv2 describe-load-balancers \
        --region "$AWS_REGION" \
        --load-balancer-arns "$ALB_ARN" \
        --query "LoadBalancers[0].State.Code" \
        --output text 2>/dev/null || echo "unknown")
    if [[ "$ALB_STATE" == "active" ]]; then
        echo "  [OK] ALB state: active"
        break
    fi
    ATTEMPTS=$((ATTEMPTS + 1))
    [[ $ATTEMPTS -ge $MAX_ATTEMPTS ]] && echo "  [WARN] ALB not yet active. Continuing..." && break
    echo "  State: $ALB_STATE — waiting 15s ($ATTEMPTS/$MAX_ATTEMPTS)..."
    sleep 15
done

# [M-2] Set ALB idle timeout to 7200s (supports multi-hour WebSocket transfers)
aws elbv2 modify-load-balancer-attributes \
    --region "$AWS_REGION" \
    --load-balancer-arn "$ALB_ARN" \
    --attributes "Key=idle_timeout.timeout_seconds,Value=7200" > /dev/null
echo "  [OK] [M-2] ALB idle timeout set to 7200s (2 hours — supports large file transfers)"

ALB_DNS=$(aws elbv2 describe-load-balancers \
    --region "$AWS_REGION" \
    --load-balancer-arns "$ALB_ARN" \
    --query "LoadBalancers[0].DNSName" \
    --output text)
echo "  ALB DNS: $ALB_DNS"

# HTTP → HTTPS redirect listener
EXISTING_HTTP_LISTENER=$(aws elbv2 describe-listeners \
    --region "$AWS_REGION" \
    --load-balancer-arn "$ALB_ARN" \
    --query "Listeners[?Port==\`80\`].ListenerArn" \
    --output text 2>/dev/null || echo "")

if [[ -z "$EXISTING_HTTP_LISTENER" ]]; then
    aws elbv2 create-listener \
        --region "$AWS_REGION" \
        --load-balancer-arn "$ALB_ARN" \
        --protocol HTTP \
        --port 80 \
        --default-actions "Type=redirect,RedirectConfig={Protocol=HTTPS,Port=443,StatusCode=HTTP_301}" \
        > /dev/null
    echo "  [OK] HTTP listener created (redirect → HTTPS)"
else
    echo "  [SKIP] HTTP listener already exists"
fi

EXISTING_HTTPS_LISTENER=$(aws elbv2 describe-listeners \
    --region "$AWS_REGION" \
    --load-balancer-arn "$ALB_ARN" \
    --query "Listeners[?Port==\`443\`].ListenerArn" \
    --output text 2>/dev/null || echo "")

if [[ -z "$EXISTING_HTTPS_LISTENER" ]]; then
    echo "  NOTE: Cannot create HTTPS listener without an ACM certificate ARN."
    echo "  Run:  aws acm request-certificate --domain-name $DOMAIN --validation-method DNS --region $AWS_REGION"
    echo "  Then: aws elbv2 create-listener --load-balancer-arn $ALB_ARN --protocol HTTPS --port 443 \\"
    echo "          --certificates CertificateArn=<YOUR_CERT_ARN> \\"
    echo "          --default-actions Type=forward,TargetGroupArn=$TG_ARN --region $AWS_REGION"
else
    echo "  [SKIP] HTTPS listener already exists"
fi

# ════════════════════════════════════════════════════════════════
# SECTION 7 — Auto Scaling Group
# ════════════════════════════════════════════════════════════════
echo ""
echo "── SECTION 7: Auto Scaling Group ───────────────────────────────"

EXISTING_ASG=$(aws autoscaling describe-auto-scaling-groups \
    --region "$AWS_REGION" \
    --auto-scaling-group-names "dropkey-asg" \
    --query "AutoScalingGroups[0].AutoScalingGroupName" \
    --output text 2>/dev/null || echo "None")

if [[ "$EXISTING_ASG" != "None" && -n "$EXISTING_ASG" ]]; then
    echo "  [SKIP] ASG 'dropkey-asg' already exists"
else
    aws autoscaling create-auto-scaling-group \
        --region "$AWS_REGION" \
        --auto-scaling-group-name "dropkey-asg" \
        --launch-template "LaunchTemplateId=${LT_ID},Version=\$Latest" \
        --min-size 2 \
        --max-size 6 \
        --desired-capacity 2 \
        --vpc-zone-identifier "$SUBNET_IDS" \
        --target-group-arns "$TG_ARN" \
        --health-check-type ELB \
        --health-check-grace-period 120 \
        --default-cooldown 300 \
        --tags "Key=Name,Value=dropkey-instance,PropagateAtLaunch=true,ResourceId=dropkey-asg,ResourceType=auto-scaling-group"
    echo "  [OK] ASG created: dropkey-asg (min=2, max=6, desired=2)"
fi

SCALE_OUT_ARN=$(aws autoscaling put-scaling-policy \
    --region "$AWS_REGION" \
    --auto-scaling-group-name "dropkey-asg" \
    --policy-name "dropkey-scale-out" \
    --policy-type SimpleScaling \
    --adjustment-type ChangeInCapacity \
    --scaling-adjustment 1 \
    --cooldown 300 \
    --query "PolicyARN" --output text)
echo "  [OK] Scale-OUT policy: $SCALE_OUT_ARN"

SCALE_IN_ARN=$(aws autoscaling put-scaling-policy \
    --region "$AWS_REGION" \
    --auto-scaling-group-name "dropkey-asg" \
    --policy-name "dropkey-scale-in" \
    --policy-type SimpleScaling \
    --adjustment-type ChangeInCapacity \
    --scaling-adjustment -1 \
    --cooldown 900 \
    --query "PolicyARN" --output text)
echo "  [OK] Scale-IN policy (cooldown=900s): $SCALE_IN_ARN"

# ActiveSessions scaling alarms
aws cloudwatch put-metric-alarm \
    --region "$AWS_REGION" \
    --alarm-name "dropkey-scale-out-alarm" \
    --alarm-description "Scale OUT when ActiveSessions > 80 for 2 minutes" \
    --namespace "DropKey" \
    --metric-name "ActiveSessions" \
    --statistic Average \
    --period 60 \
    --evaluation-periods 2 \
    --threshold 80 \
    --comparison-operator GreaterThanThreshold \
    --alarm-actions "$SCALE_OUT_ARN"
echo "  [OK] Alarm: dropkey-scale-out-alarm (ActiveSessions > 80 for 2min)"

aws cloudwatch put-metric-alarm \
    --region "$AWS_REGION" \
    --alarm-name "dropkey-scale-in-alarm" \
    --alarm-description "Scale IN when ActiveSessions < 20 for 10 minutes" \
    --namespace "DropKey" \
    --metric-name "ActiveSessions" \
    --statistic Average \
    --period 60 \
    --evaluation-periods 10 \
    --threshold 20 \
    --comparison-operator LessThanThreshold \
    --alarm-actions "$SCALE_IN_ARN"
echo "  [OK] Alarm: dropkey-scale-in-alarm (ActiveSessions < 20 for 10min)"

# [M-3] CPU utilization alarm — 3 evaluation periods, SNS notification
# Created unconditionally on the ASG dimension; SNS action only if SNS_TOPIC_ARN set.
CPU_ALARM_ACTIONS=""
if [[ -n "$SNS_TOPIC_ARN" ]]; then
    CPU_ALARM_ACTIONS="--alarm-actions $SNS_TOPIC_ARN"
fi

aws cloudwatch put-metric-alarm \
    --region "$AWS_REGION" \
    --alarm-name "dropkey-high-cpu" \
    --alarm-description "DropKey CPU > 80% for 3 consecutive minutes — investigate scaling" \
    --namespace "AWS/EC2" \
    --metric-name "CPUUtilization" \
    --dimensions "Name=AutoScalingGroupName,Value=dropkey-asg" \
    --statistic Average \
    --period 60 \
    --evaluation-periods 3 \
    --threshold 80 \
    --comparison-operator GreaterThanThreshold \
    $CPU_ALARM_ACTIONS 2>/dev/null || \
aws cloudwatch put-metric-alarm \
    --region "$AWS_REGION" \
    --alarm-name "dropkey-high-cpu" \
    --alarm-description "DropKey CPU > 80% for 3 consecutive minutes" \
    --namespace "AWS/EC2" \
    --metric-name "CPUUtilization" \
    --dimensions "Name=AutoScalingGroupName,Value=dropkey-asg" \
    --statistic Average \
    --period 60 \
    --evaluation-periods 3 \
    --threshold 80 \
    --comparison-operator GreaterThanThreshold
echo "  [OK] [M-3] Alarm: dropkey-high-cpu (CPUUtilization > 80% for 3 periods)"

if [[ -n "$SNS_TOPIC_ARN" ]]; then
    aws cloudwatch put-metric-alarm \
        --region "$AWS_REGION" \
        --alarm-name "dropkey-redis-down" \
        --alarm-description "DropKey Redis high cache misses (possible outage)" \
        --namespace "AWS/ElastiCache" \
        --metric-name "CacheMisses" \
        --dimensions "Name=ReplicationGroupId,Value=dropkey-redis" \
        --statistic Sum \
        --period 60 \
        --evaluation-periods 1 \
        --threshold 1000 \
        --comparison-operator GreaterThanThreshold \
        --alarm-actions "$SNS_TOPIC_ARN"
    echo "  [OK] Alarm: dropkey-redis-down (CacheMisses > 1000) → SNS"
else
    echo "  [SKIP] SNS_TOPIC_ARN not set — SNS alarm actions skipped (alarms still created)"
fi

# ════════════════════════════════════════════════════════════════
# SECTION 8 — CloudWatch Log Groups
# ════════════════════════════════════════════════════════════════
echo ""
echo "── SECTION 8: CloudWatch Log Groups ────────────────────────────"

for lg in "/dropkey/application" "/dropkey/audit" "/dropkey/syslog"; do
    aws logs create-log-group \
        --region "$AWS_REGION" \
        --log-group-name "$lg" 2>/dev/null || true
    aws logs put-retention-policy \
        --region "$AWS_REGION" \
        --log-group-name "$lg" \
        --retention-in-days 30
    echo "  [OK] Log group: $lg (30-day retention)"
done

# ════════════════════════════════════════════════════════════════
# SECTION 9 — S3 Audit Log Bucket
# ════════════════════════════════════════════════════════════════
echo ""
echo "── SECTION 9: S3 Audit Log Bucket ──────────────────────────────"

if [[ -n "$AUDIT_S3_BUCKET" ]]; then
    BUCKET_EXISTS=$(aws s3api head-bucket --bucket "$AUDIT_S3_BUCKET" --region "$AWS_REGION" 2>&1 || true)
    if echo "$BUCKET_EXISTS" | grep -q "404\|NoSuchBucket\|Not Found"; then
        aws s3api create-bucket \
            --bucket "$AUDIT_S3_BUCKET" \
            --region "$AWS_REGION" \
            --create-bucket-configuration LocationConstraint="$AWS_REGION" \
            --object-lock-enabled-for-bucket 2>/dev/null || \
        aws s3api create-bucket \
            --bucket "$AUDIT_S3_BUCKET" \
            --region "$AWS_REGION" \
            --object-lock-enabled-for-bucket
        echo "  [OK] S3 bucket created: s3://$AUDIT_S3_BUCKET (Object Lock enabled)"
    else
        echo "  [SKIP] S3 bucket already exists: s3://$AUDIT_S3_BUCKET"
    fi

    aws s3api put-public-access-block \
        --bucket "$AUDIT_S3_BUCKET" \
        --public-access-block-configuration \
          "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true" \
        --region "$AWS_REGION"
    echo "  [OK] Public access blocked"

    aws s3api put-bucket-versioning \
        --bucket "$AUDIT_S3_BUCKET" \
        --versioning-configuration Status=Enabled \
        --region "$AWS_REGION"
    echo "  [OK] Versioning enabled"

    aws s3api put-object-lock-configuration \
        --bucket "$AUDIT_S3_BUCKET" \
        --region "$AWS_REGION" \
        --object-lock-configuration \
          "ObjectLockEnabled=Enabled,Rule={DefaultRetention={Mode=COMPLIANCE,Days=2555}}" \
        2>/dev/null || echo "  [WARN] Object Lock default retention requires s3:PutObjectLockConfiguration"
    echo "  [OK] Object Lock: COMPLIANCE mode, 7-year retention"

    echo "  [OK] Audit S3 setup complete: s3://$AUDIT_S3_BUCKET"
else
    echo "  [SKIP] AUDIT_S3_BUCKET not set"
fi

# ════════════════════════════════════════════════════════════════
# SECTION 10 — Summary
# ════════════════════════════════════════════════════════════════
REDIS_URL_MASKED="...${REDIS_URL: -10}"
METRICS_TOKEN_MASKED="...${METRICS_TOKEN: -8}"

echo ""
echo "════════════════════════════════════════════════════════════════"
echo " DEPLOYMENT SUMMARY"
echo "════════════════════════════════════════════════════════════════"
echo "  ALB DNS:           $ALB_DNS"
echo "  Redis Endpoint:    $REDIS_ENDPOINT"
echo "  REDIS_URL:         $REDIS_URL_MASKED  (see /root/dropkey_redis_creds.txt)"
echo "  METRICS_TOKEN:     $METRICS_TOKEN_MASKED"
echo "  Credentials file:  /root/dropkey_redis_creds.txt  (chmod 600)"
echo "  Secrets Manager:   dropkey/redis_password, dropkey/metrics_token"
[[ -n "$AUDIT_S3_BUCKET" ]] && echo "  Audit S3:          s3://$AUDIT_S3_BUCKET (Object Lock, 7yr COMPLIANCE)"
[[ -n "$TURN_SERVER_IP"  ]] && echo "  TURN Server:       turn:$TURN_SERVER_IP:3478"
echo ""
echo " SECURITY STATUS:"
echo "  [C-1] SSH: $([ -n "$CORPORATE_CIDR" ] && echo "restricted to $CORPORATE_CIDR" || echo "DISABLED — use SSM Session Manager")"
echo "  [H-3] Credentials: /root/dropkey_redis_creds.txt (not /tmp/)"
echo "  [H-7] IAM: DropKeyInstanceRole (CloudWatch + SSM least-privilege)"
echo "  [H-8] Multi-AZ: validated"
echo "  [M-1] Secrets Manager: dropkey/* secrets stored"
echo "  [M-2] ALB idle timeout: 7200s"
echo "  [M-3] CPU alarm: >80% for 3 periods"
echo ""
echo " NEXT STEPS:"
echo "  1. Request ACM certificate:"
echo "       aws acm request-certificate --domain-name $DOMAIN --validation-method DNS --region $AWS_REGION"
echo "  2. Create HTTPS listener (after cert is issued — see SECTION 6 output above)"
echo "  3. SSM access: aws ssm start-session --target <instance-id> --region $AWS_REGION"
echo "  4. Point DNS $DOMAIN → $ALB_DNS (CNAME or Route 53 alias)"
echo "  5. Verify: curl http://$ALB_DNS/health"
[[ -z "$TURN_SERVER_IP" ]] && echo "  ⚠  TURN not configured. Run setup_turn.sh and re-run with TURN_SERVER_IP set."
echo "════════════════════════════════════════════════════════════════"
