#!/bin/bash
# DropKey v3 — Deploy Frontend to S3
# Prerequisites: AWS CLI installed and configured (aws configure)
set -euo pipefail

BUCKET="dropkey-frontend-$(date +%s)"
REGION="${AWS_REGION:-us-east-1}"
EC2_IP="${EC2_IP:-YOUR_EC2_IP}"
PROJ="$(cd "$(dirname "$0")" && pwd)"

echo "📦 Creating S3 bucket: $BUCKET in $REGION"
aws s3 mb "s3://$BUCKET" --region "$REGION"

# Static website hosting
aws s3 website "s3://$BUCKET" --index-document index.html --error-document index.html

# Public read policy
aws s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration \
  "BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false"

aws s3api put-bucket-policy --bucket "$BUCKET" --policy "{
  \"Version\": \"2012-10-17\",
  \"Statement\": [{
    \"Sid\": \"PublicRead\",
    \"Effect\": \"Allow\",
    \"Principal\": \"*\",
    \"Action\": \"s3:GetObject\",
    \"Resource\": \"arn:aws:s3:::$BUCKET/*\"
  }]
}"

# Update BACKEND_URL in app.js to point to EC2
TEMP=$(mktemp)
sed "s|const host.*=.*$|const host = '$EC2_IP';|g" \
    "$PROJ/frontend/static/app.js" > "$TEMP" || cp "$PROJ/frontend/static/app.js" "$TEMP"

# Upload
echo "⬆️  Uploading frontend..."
aws s3 sync "$PROJ/frontend/" "s3://$BUCKET/" \
  --exclude ".DS_Store" --exclude "*.pyc"

URL="http://$BUCKET.s3-website-$REGION.amazonaws.com"
echo ""
echo "✅ Frontend deployed!"
echo "   URL     : $URL"
echo "   EC2 API : http://$EC2_IP"
echo ""
echo "⚠️  Update CORS_ORIGINS in /etc/dropkey.env to:"
echo "   CORS_ORIGINS=$URL"
echo "   Then: sudo systemctl restart dropkey"
