#!/bin/bash
# AWS Incident Response Containment & Forensics Script
# Usage: ./containment_forensics.sh <INSTANCE_ID> <ISOLATION_SG_ID> <IAM_USER> <ACCESS_KEY_ID>

INSTANCE_ID=$1
ISOLATION_SG_ID=$2
IAM_USER=$3
ACCESS_KEY_ID=$4
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

echo "[$TIMESTAMP] Starting Incident Response Containment..."

# 1. Forensic Evidence: Create EBS Snapshot before altering instance state
VOLUME_ID=$(aws ec2 describe-instances --instance-ids "$INSTANCE_ID" \
  --query "Reservations[0].Instances[0].BlockDeviceMappings[0].Ebs.VolumeId" --output text)

SNAPSHOT_ID=$(aws ec2 create-snapshot --volume-id "$VOLUME_ID" \
  --description "Forensic snapshot for $INSTANCE_ID at $TIMESTAMP" \
  --query "SnapshotId" --output text)
echo "[+] Forensic EBS Snapshot created: $SNAPSHOT_ID (Volume: $VOLUME_ID)"

# 2. Containment: Isolate EC2 Instance using Zero-Trust Security Group
aws ec2 modify-instance-attribute --instance-id "$INSTANCE_ID" --groups "$ISOLATION_SG_ID"
echo "[+] EC2 Instance $INSTANCE_ID isolated into Security Group $ISOLATION_SG_ID"

# 3. Containment: Disable/Revoke Exposed IAM Access Key & Rotate
if [ -n "$IAM_USER" ] && [ -n "$ACCESS_KEY_ID" ]; then
  aws iam update-access-key --user-name "$IAM_USER" --access-key-id "$ACCESS_KEY_ID" --status Inactive
  echo "[+] Access Key $ACCESS_KEY_ID for user $IAM_USER set to Inactive"
  aws iam create-access-key --user-name "$IAM_USER"
  echo "[+] New rotated Access Key generated for $IAM_USER"
fi

# 4. Capture CloudTrail Events for Forensic Timeline
aws cloudtrail lookup-events --max-results 20 > "forensic_cloudtrail_${INSTANCE_ID}.json"
echo "[+] Captured recent CloudTrail events to forensic_cloudtrail_${INSTANCE_ID}.json"