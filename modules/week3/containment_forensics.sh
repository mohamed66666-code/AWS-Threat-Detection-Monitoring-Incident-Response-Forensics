
#!/usr/bin/env bash
set -euo pipefail

# Usage:
# ./containment_forensics.sh INSTANCE_ID ISOLATION_SG IAM_USER OLD_KEY_ID DENY_POLICY_ARN S3_BUCKET

INSTANCE_ID="$1"
ISOLATION_SG="$2"
IAM_USER="$3"
OLD_KEY_ID="$4"
DENY_POLICY_ARN="$5"
S3_BUCKET="$6"

echo "================================"
echo " Starting Incident Response"
echo "================================"

# Check required tools
command -v aws >/dev/null 2>&1 || {
    echo "ERROR: AWS CLI is not installed"
    exit 1
}

command -v jq >/dev/null 2>&1 || {
    echo "ERROR: jq is not installed"
    exit 1
}

# =================================
# 1. EC2 SNAPSHOT BEFORE ISOLATION
# =================================

echo "[1] Creating snapshots for EC2 volumes..."

VOLUMES=$(aws ec2 describe-instances \
    --instance-ids "$INSTANCE_ID" \
    --query "Reservations[].Instances[].BlockDeviceMappings[].Ebs.VolumeId" \
    --output text)

if [[ -z "$VOLUMES" ]]; then
    echo "ERROR: No EBS volumes found"
    exit 1
fi

for VOLUME_ID in $VOLUMES; do

    echo "Creating snapshot for $VOLUME_ID"

    SNAPSHOT_ID=$(aws ec2 create-snapshot \
        --volume-id "$VOLUME_ID" \
        --description "Incident Response Snapshot for $INSTANCE_ID" \
        --query "SnapshotId" \
        --output text)

    echo "Waiting for snapshot $SNAPSHOT_ID..."

    aws ec2 wait snapshot-completed \
        --snapshot-ids "$SNAPSHOT_ID"

    echo "Snapshot completed: $SNAPSHOT_ID"

done

# =================================
# 2. EC2 ISOLATION
# =================================

echo "[2] Isolating EC2 instance..."

aws ec2 modify-instance-attribute \
    --instance-id "$INSTANCE_ID" \
    --groups "$ISOLATION_SG"

echo "EC2 isolated successfully"

# =================================
# 3. IAM ACCESS KEY ROTATION
# =================================

echo "[3] Rotating compromised IAM Access Key..."

# Create a new key first
NEW_KEY=$(aws iam create-access-key \
    --user-name "$IAM_USER" \
    --output json)

NEW_KEY_ID=$(echo "$NEW_KEY" | jq -r '.AccessKey.AccessKeyId')
NEW_SECRET=$(echo "$NEW_KEY" | jq -r '.AccessKey.SecretAccessKey')

if [[ -z "$NEW_KEY_ID" || "$NEW_KEY_ID" == "null" ]]; then
    echo "ERROR: New Access Key creation failed"
    exit 1
fi

echo "New Access Key created: $NEW_KEY_ID"

# Deactivate the compromised key
aws iam update-access-key \
    --user-name "$IAM_USER" \
    --access-key-id "$OLD_KEY_ID" \
    --status Inactive

echo "Old Access Key deactivated"

# Attach emergency Deny All policy
aws iam attach-user-policy \
    --user-name "$IAM_USER" \
    --policy-arn "$DENY_POLICY_ARN"

echo "Emergency Deny All policy attached"

# Show new credentials ONCE for secure handling
echo "================================"
echo " NEW CREDENTIALS - STORE SECURELY"
echo "================================"
echo "Access Key ID: $NEW_KEY_ID"
echo "Secret Access Key: $NEW_SECRET"
echo "================================"

# =================================
# 4. S3 BUCKET PROTECTION
# =================================

echo "[4] Blocking public access to S3..."

aws s3api put-public-access-block \
    --bucket "$S3_BUCKET" \
    --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

echo "S3 public access blocked"

# =================================
# FINISHED
# =================================

echo "================================"
echo " Incident Response Completed"
echo "================================"
