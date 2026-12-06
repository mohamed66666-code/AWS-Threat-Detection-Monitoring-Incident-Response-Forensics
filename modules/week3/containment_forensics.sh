
#!/usr/bin/env bash
set -e

# ==========================================
# AWS Incident Response and Forensics
# Usage:
# ./containment_forensics.sh INSTANCE_ID ISOLATION_SG IAM_USER OLD_KEY_ID
# ==========================================

INSTANCE_ID="$1"
ISOLATION_SG="$2"
IAM_USER="${3:-}"
OLD_KEY_ID="${4:-}"

REGION="${AWS_REGION:-us-east-1}"
BUCKET="${EVIDENCE_BUCKET:-}"
SSM_DOC="${SSM_ACQUISITION_DOCUMENT:-}"
SSM_ROLE="${SSM_AUTOMATION_ROLE_ARN:-}"
SSM_AUTOMATION_DOC="${SSM_AUTOMATION_DOCUMENT:-SOAR-Forensic-Evidence-Collection}"

INCIDENT_ID="INC-$(date -u +%Y%m%d-%H%M%S)"
DIR="./evidence_${INCIDENT_ID}"

mkdir -p "$DIR"
chmod 700 "$DIR"

log() {
    echo "[$(date -u +%FT%TZ)] $1" | tee -a "$DIR/response.log"
}

# 1. Check AWS connection
command -v aws >/dev/null || exit 1
aws sts get-caller-identity >/dev/null || exit 1

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)

log "Incident started: $INCIDENT_ID"

# 2. Collect EC2 information
aws ec2 describe-instances \
    --region "$REGION" \
    --instance-ids "$INSTANCE_ID" \
    > "$DIR/instance_before.json"

# 3. Collect system information using SSM
SSM_STATUS="not_configured"

if [[ -n "$SSM_DOC" && -n "$BUCKET" ]]; then

    log "Collecting system information"

    COMMAND_ID=$(aws ssm send-command \
        --region "$REGION" \
        --instance-ids "$INSTANCE_ID" \
        --document-name "$SSM_DOC" \
        --parameters "EvidenceBucket=$BUCKET,IncidentId=$INCIDENT_ID" \
        --query 'Command.CommandId' \
        --output text)

    if aws ssm wait command-executed \
        --region "$REGION" \
        --command-id "$COMMAND_ID" \
        --instance-id "$INSTANCE_ID"; then

        SSM_STATUS="success"
    else
        SSM_STATUS="failed"
        log "WARNING: SSM collection failed"
    fi

    aws ssm get-command-invocation \
        --region "$REGION" \
        --command-id "$COMMAND_ID" \
        --instance-id "$INSTANCE_ID" \
        > "$DIR/ssm_result.json" || true
fi

# 4. Create snapshots for all attached EBS volumes
log "Creating EBS snapshots"

VOLUMES=$(aws ec2 describe-volumes \
    --region "$REGION" \
    --filters "Name=attachment.instance-id,Values=$INSTANCE_ID" \
    --query 'Volumes[].VolumeId' \
    --output text)

SNAPSHOTS=()

for VOLUME in $VOLUMES; do

    if [[ -n "$SSM_ROLE" ]]; then

        EXEC_ID=$(aws ssm start-automation-execution \
            --region "$REGION" \
            --document-name "$SSM_AUTOMATION_DOC" \
            --parameters "VolumeId=$VOLUME,IncidentId=$INCIDENT_ID,AutomationAssumeRole=$SSM_ROLE" \
            --query AutomationExecutionId \
            --output text)

        STATUS="InProgress"

        for i in {1..60}; do
            STATUS=$(aws ssm get-automation-execution \
                --region "$REGION" \
                --automation-execution-id "$EXEC_ID" \
                --query AutomationExecution.AutomationExecutionStatus \
                --output text)

            [[ "$STATUS" == "Success" ]] && break
            [[ "$STATUS" == "Failed" || "$STATUS" == "TimedOut" || "$STATUS" == "Cancelled" ]] && break

            sleep 5
        done

        [[ "$STATUS" == "Success" ]] || {
            log "ERROR: Snapshot Automation failed"
            exit 1
        }

        SNAPSHOT=$(aws ssm get-automation-execution \
            --region "$REGION" \
            --automation-execution-id "$EXEC_ID" \
            --query "AutomationExecution.StepExecutions[?StepName=='CreateForensicSnapshot'].Outputs.SnapshotId[0]" \
            --output text)

    else

        SNAPSHOT=$(aws ec2 create-snapshot \
            --region "$REGION" \
            --volume-id "$VOLUME" \
            --description "Forensic snapshot $INCIDENT_ID" \
            --tag-specifications "ResourceType=snapshot,Tags=[{Key=IncidentId,Value=$INCIDENT_ID}]" \
            --query SnapshotId \
            --output text)

    fi

    [[ -n "$SNAPSHOT" && "$SNAPSHOT" != "None" ]] || exit 1

    SNAPSHOTS+=("$SNAPSHOT")

    log "Snapshot created: $SNAPSHOT"

done

# 5. Isolate EC2
log "Isolating EC2"

aws ec2 modify-instance-attribute \
    --region "$REGION" \
    --instance-id "$INSTANCE_ID" \
    --groups "$ISOLATION_SG"

aws ec2 describe-instances \
    --region "$REGION" \
    --instance-ids "$INSTANCE_ID" \
    > "$DIR/instance_after_isolation.json"


# IAM Emergency Containment
KEY_STATUS="not_provided"
NEW_KEY_ID="not_created_during_containment"
ROTATION_STATUS="not_requested"

# Optional 5th argument: Emergency DenyAll Policy ARN
DENY_ALL_POLICY_ARN="${5:-}"

if [[ -n "$IAM_USER" && -n "$OLD_KEY_ID" ]]; then

    log "Starting IAM emergency containment"

    # Verify that the exposed key belongs to the supplied IAM user
    aws iam list-access-keys \
        --user-name "$IAM_USER" \
        --query "AccessKeyMetadata[?AccessKeyId=='$OLD_KEY_ID'].AccessKeyId" \
        --output text > "$DIR/key_verification.txt"

    if [[ ! -s "$DIR/key_verification.txt" ]]; then
        log "ERROR: Access key does not belong to the supplied IAM user"
        exit 1
    fi

    # Deactivate compromised access key
    aws iam update-access-key \
        --user-name "$IAM_USER" \
        --access-key-id "$OLD_KEY_ID" \
        --status Inactive

    KEY_STATUS="inactive"
    ROTATION_STATUS="old_key_deactivated"

    log "Compromised IAM key deactivated"

    # Optionally attach Emergency DenyAll policy
    if [[ -n "$DENY_ALL_POLICY_ARN" ]]; then

        aws iam attach-user-policy \
            --user-name "$IAM_USER" \
            --policy-arn "$DENY_ALL_POLICY_ARN"

        ROTATION_STATUS="key_deactivated_and_deny_all_attached"

        log "Emergency DenyAll policy attached"

    fi

fi


# 7. Save incident results
python3 - "$DIR/action_results.json" \
    "$INCIDENT_ID" "$INSTANCE_ID" "$SSM_STATUS" \
    "$KEY_STATUS" "$NEW_KEY_ID" "$ROTATION_STATUS" \
    "$REGION" "$ACCOUNT" "${SNAPSHOTS[*]}" <<'PY'

import json
import sys

path, incident, instance, ssm, key, new_key, rotation, region, account, snapshots = sys.argv[1:]

data = {
    "incident_id": incident,
    "instance_id": instance,
    "ssm_acquisition": ssm,
    "ec2_isolation": "success",
    "old_access_key_status": key,
    "new_access_key_id": new_key,
    "key_rotation_status": rotation,
    "region": region,
    "account_id": account,
    "ebs_snapshots": snapshots.split()
}

with open(path, "w") as file:
    json.dump(data, file, indent=2)

PY

# 8. Collect CloudTrail events
aws cloudtrail lookup-events \
    --region "$REGION" \
    --max-results 50 \
    > "$DIR/cloudtrail_events.json" || true

# 9. Create SHA256 hashes
find "$DIR" -type f ! -name sha256sums.txt -print0 |
    sort -z |
    xargs -0 sha256sum > "$DIR/sha256sums.txt"

# 10. Upload evidence to S3
if [[ -n "$BUCKET" ]]; then

    aws s3 cp "$DIR/" \
        "s3://$BUCKET/$INCIDENT_ID/" \
        --recursive \
        --region "$REGION"

    log "Evidence uploaded to S3"

fi

# 11. Send completion event to EventBridge
python3 - "$DIR/event_detail.json" "$INCIDENT_ID" "$INSTANCE_ID" \
    "$SSM_STATUS" "$KEY_STATUS" "$NEW_KEY_ID" "$ROTATION_STATUS" \
    "${SNAPSHOTS[*]}" <<'PY'

import json
import sys

path, incident, instance, ssm, key, new_key, rotation, snapshots = sys.argv[1:]

data = {
    "incident_id": incident,
    "scenario": "EC2 and IAM Incident Response",
    "severity": "High",
    "instance_id": instance,
    "action_results": {
        "ssm_acquisition": ssm,
        "ec2_isolation": "success",
        "old_key_status": key,
        "new_access_key_id": new_key,
        "key_rotation_status": rotation,
        "ebs_snapshots": snapshots.split()
    }
}

with open(path, "w") as file:
    json.dump(data, file, indent=2)

PY

DETAIL=$(cat "$DIR/event_detail.json")

aws events put-events \
    --region "$REGION" \
    --entries "$(python3 -c 'import json,sys; print(json.dumps([{"Source":"depi.ir.containment","DetailType":"ContainmentCompleted","Detail":json.loads(sys.argv[1])}]))' "$DETAIL")" \
    > "$DIR/eventbridge_result.json"

log "Incident response completed"
log "Incident ID: $INCIDENT_ID"
log "Evidence folder: $DIR"

echo "IMPORTANT: Test the new key, update the application, then delete the old key only after verification."
