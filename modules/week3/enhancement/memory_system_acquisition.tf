variable "project_name" {
  description = "Project prefix for resource naming"
  type        = string
  default     = "depi-aws-ir"
}

variable "evidence_bucket_name" {
  description = "Existing S3 bucket name for forensic artifacts (leave empty to create one)"
  type        = string
  default     = ""
}

variable "ec2_ssm_role_name" {
  type    = string
  default = ""
}

variable "tags" {
  description = "Common tags for resources"
  type        = map(string)
  default = {
    Project   = "AWS-IR-Forensics"
    Module    = "week3-enhancement"
    ManagedBy = "Terraform"
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

resource "random_id" "forensics_suffix" {
  byte_length = 4
}

locals {
  forensics_bucket = var.evidence_bucket_name != "" ? var.evidence_bucket_name : "${var.project_name}-w3-forensics-${data.aws_caller_identity.current.account_id}-${random_id.forensics_suffix.hex}"
}

# Forensic Evidence S3 Bucket (created only if evidence_bucket_name is not supplied)
resource "aws_s3_bucket" "forensics_artifacts" {
  count         = var.evidence_bucket_name == "" ? 1 : 0
  bucket        = local.forensics_bucket
  force_destroy = false

  tags = merge(var.tags, {
    Name = local.forensics_bucket
  })
}

resource "aws_s3_bucket_versioning" "forensics_artifacts_versioning" {
  count  = var.evidence_bucket_name == "" ? 1 : 0
  bucket = aws_s3_bucket.forensics_artifacts[0].id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "forensics_artifacts_sse" {
  count  = var.evidence_bucket_name == "" ? 1 : 0
  bucket = aws_s3_bucket.forensics_artifacts[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "forensics_artifacts_pab" {
  count  = var.evidence_bucket_name == "" ? 1 : 0
  bucket = aws_s3_bucket.forensics_artifacts[0].id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_iam_role_policy" "ec2_evidence_upload" {
  count = var.ec2_ssm_role_name == "" ? 0 : 1
  name  = "${var.project_name}-evidence-upload"
  role  = var.ec2_ssm_role_name
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Action = ["s3:PutObject", "s3:AbortMultipartUpload"], Resource = "arn:aws:s3:::${local.forensics_bucket}/*" },
    { Effect = "Allow", Action = ["s3:ListBucket"], Resource = "arn:aws:s3:::${local.forensics_bucket}" }
  ] })
}

# SSM Document: Collect Process List, Network Connections, and Logged-in Users
resource "aws_ssm_document" "pre_isolation_system_acquisition" {
  name            = "${var.project_name}-pre-isolation-sys-acq"
  document_type   = "Command"
  document_format = "YAML"
  target_type     = "/AWS::EC2::Instance"

  content = <<DOC
schemaVersion: '2.2'
description: 'Collects Process List, Network Connections, and Logged-in Users prior to EC2 isolation and uploads to S3.'
parameters:
  EvidenceBucket:
    type: String
    description: 'Target S3 bucket name for forensic evidence'
  IncidentId:
    type: String
    default: 'INC-LAB-001'
    description: 'Incident identifier for organizing evidence paths'
mainSteps:
  - action: 'aws:runShellScript'
    name: 'CollectVolatileSystemData'
    inputs:
      runCommand:
        - |
          set -euo pipefail
          TOKEN=$(curl -sS -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60" --max-time 2 || true)
          INSTANCE_ID=$(curl -sS -H "X-aws-ec2-metadata-token: $${TOKEN}" --max-time 2 http://169.254.169.254/latest/meta-data/instance-id || hostname)
          TS=$(date -u +"%Y%m%dT%H%M%SZ")
          WORKDIR="/tmp/forensics_$${INSTANCE_ID}_$${TS}"
          mkdir -p "$WORKDIR"

          {
            echo "=== UTC Timestamp: $(date -u +"%Y-%m-%dT%H:%M:%SZ") ==="
            echo "=== Instance ID: $${INSTANCE_ID} ==="
            echo "=== Hostname: $(hostname) ==="
            echo "=== Uptime & Kernel ==="
            uname -a
            uptime
          } > "$WORKDIR/system_info.txt"

          ps auxww > "$WORKDIR/process_list.txt" || ps -ef > "$WORKDIR/process_list.txt"

          {
            echo "=== Socket / Network Connections ==="
            if command -v ss >/dev/null 2>&1; then
              ss -tulnp
            elif command -v netstat >/dev/null 2>&1; then
              netstat -tulnp
            else
              cat /proc/net/tcp /proc/net/udp || true
            fi
            echo "=== IP Routes & Interfaces ==="
            ip addr 2>/dev/null || ifconfig -a 2>/dev/null || true
            ip route 2>/dev/null || true
          } > "$WORKDIR/network_connections.txt"

          {
            echo "=== Currently Logged-in Users (who / w) ==="
            who -a || true
            echo "=== Last Logins ==="
            last -n 25 || true
          } > "$WORKDIR/logged_in_users.txt"

          sha256sum "$WORKDIR"/*.txt > "$WORKDIR/sha256sums.txt"

          TAR_NAME="$${INSTANCE_ID}_$${TS}_pre_isolation_evidence.tar.gz"
          tar -czf "/tmp/$${TAR_NAME}" -C "$WORKDIR" .

          aws s3 cp "/tmp/$${TAR_NAME}" "s3://{{ EvidenceBucket }}/{{ IncidentId }}/$${INSTANCE_ID}/$${TAR_NAME}"
          aws s3 cp "$WORKDIR/sha256sums.txt" "s3://{{ EvidenceBucket }}/{{ IncidentId }}/$${INSTANCE_ID}/$${TS}_sha256sums.txt"

          rm -rf "$WORKDIR" "/tmp/$${TAR_NAME}"
          echo "Forensic collection completed and uploaded to s3://{{ EvidenceBucket }}/{{ IncidentId }}/$${INSTANCE_ID}/"
DOC

  tags = var.tags
}

# IAM Role & Policy to trigger SSM Run Command for Pre-Isolation Acquisition
resource "aws_iam_role" "ssm_acquisition_orchestrator_role" {
  name = "${var.project_name}-ssm-sys-acq-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "ssm.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = var.tags
}

resource "aws_iam_role_policy" "ssm_acquisition_orchestrator_policy" {
  name = "${var.project_name}-ssm-sys-acq-policy"
  role = aws_iam_role.ssm_acquisition_orchestrator_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "ssm:SendCommand",
          "ssm:GetCommandInvocation",
          "ssm:ListCommandInvocations",
          "ec2:DescribeInstances"
        ]
        Resource = "*"
      },
      {
        Effect = "Allow"
        Action = [
          "s3:PutObject",
          "s3:GetObject",
          "s3:ListBucket"
        ]
        Resource = [
          "arn:aws:s3:::${local.forensics_bucket}",
          "arn:aws:s3:::${local.forensics_bucket}/*"
        ]
      }
    ]
  })
}

# Invoke this document from the containment workflow at incident time, before isolation.

output "forensics_evidence_bucket" {
  description = "S3 bucket storing collected volatile system artifacts"
  value       = local.forensics_bucket
}

output "ssm_pre_isolation_document_name" {
  description = "SSM Command document name for collecting processes, network connections, and logged-in users"
  value       = aws_ssm_document.pre_isolation_system_acquisition.name
}