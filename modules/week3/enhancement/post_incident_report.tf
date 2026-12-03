variable "incident_id" {
  description = "Default Incident ID for generated Markdown reports"
  type        = string
  default     = "INC-2026-001"
}

variable "containment_event_source" {
  description = "EventBridge custom source emitted after containment completes"
  type        = string
  default     = "depi.ir.containment"
}

variable "containment_detail_type" {
  description = "EventBridge detail-type emitted after containment completes"
  type        = string
  default     = "ContainmentCompleted"
}

# IAM Role for Post-Incident Markdown Report Generator Lambda
resource "aws_iam_role" "post_incident_report_lambda_role" {
  name = "${var.project_name}-post-ir-report-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = var.tags
}

resource "aws_iam_role_policy" "post_incident_report_lambda_policy" {
  name = "${var.project_name}-post-ir-report-lambda-policy"
  role = aws_iam_role.post_incident_report_lambda_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:*"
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

# Package Python Lambda inline into ZIP for Terraform deployment
data "archive_file" "post_incident_report_zip" {
  type        = "zip"
  output_path = "${path.module}/post_incident_report_generator.zip"

  source {
    filename = "lambda_function.py"
    content  = <<-EOF
import datetime
import json
import os
import boto3

s3 = boto3.client("s3")


def _list_evidence_keys(bucket: str, prefix: str) -> list:
    keys = []
    try:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                keys.append(obj["Key"])
    except Exception as exc:
        keys.append(f"Error listing objects ({prefix}): {exc}")
    return keys


def lambda_handler(event, context):
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    bucket = os.environ["EVIDENCE_BUCKET"]
    default_incident_id = os.environ.get("DEFAULT_INCIDENT_ID", "INC-2026-001")

    detail = event.get("detail", {}) if isinstance(event, dict) else {}
    incident_id = detail.get("incident_id", default_incident_id)
    scenario = detail.get("scenario", "EC2 / IAM / S3 Lab Simulation")
    severity = detail.get("severity", "High")
    affected_resources = detail.get("affected_resources", ["N/A"])
    containment_actions = detail.get(
        "containment_actions",
        [
            "Collected volatile system data (processes, network connections, logged-in users) prior to isolation",
            "Isolated affected workload / revoked or rotated compromised credentials / enforced S3 access controls",
            "Captured forensic snapshot and preserved evidence artifacts",
        ],
    )
    root_cause = detail.get(
        "root_cause",
        "Misconfiguration or credential exposure simulated in the controlled AWS lab environment.",
    )
    lessons_learned = detail.get(
        "lessons_learned",
        [
            "Capture volatile host state before network isolation to preserve active sockets and sessions.",
            "Standardize post-containment Markdown reporting for rapid audit and handover.",
        ],
    )

    if isinstance(affected_resources, list):
        resources_md = "\n".join(f"- `{r}`" for r in affected_resources)
    else:
        resources_md = f"- `{affected_resources}`"

    if isinstance(containment_actions, list):
        actions_md = "\n".join(f"1. {a}" if idx == 0 else f"{idx + 1}. {a}" for idx, a in enumerate(containment_actions))
    else:
        actions_md = f"1. {containment_actions}"

    if isinstance(lessons_learned, list):
        lessons_md = "\n".join(f"- {item}" for item in lessons_learned)
    else:
        lessons_md = f"- {lessons_learned}"

    evidence_keys = _list_evidence_keys(bucket, f"{incident_id}/")
    evidence_md = (
        "\n".join(f"- `s3://{bucket}/{k}`" for k in evidence_keys if not k.endswith("reports/"))
        if evidence_keys
        else "- No prior evidence objects found under incident prefix."
    )

    report_md = f"""# Post-Incident Report: {incident_id}

- **Generated At (UTC):** {now_utc}
- **Scenario:** {scenario}
- **Severity:** {severity}
- **Evidence Bucket:** `{bucket}`

## 1. Executive Summary
Containment activities for incident **{incident_id}** ({scenario}) have concluded. Affected assets were isolated/remediated and forensic evidence was collected for review and root cause verification.

## 2. Affected Resources
{resources_md}

## 3. Containment Actions Executed
{actions_md}

## 4. Collected Forensic Evidence
{evidence_md}

## 5. Root Cause Analysis (Preliminary)
{root_cause}

## 6. Lessons Learned & Next Steps
{lessons_md}

---
*Auto-generated after containment completion.*
"""

    report_key = f"{incident_id}/reports/post_incident_report_{incident_id}_{stamp}.md"
    s3.put_object(
        Bucket=bucket,
        Key=report_key,
        Body=report_md.encode("utf-8"),
        ContentType="text/markdown; charset=utf-8",
    )

    return {
        "statusCode": 200,
        "report_s3_uri": f"s3://{bucket}/{report_key}",
        "incident_id": incident_id,
    }
EOF
  }
}

resource "aws_lambda_function" "post_incident_report_generator" {
  function_name = "${var.project_name}-post-incident-report-gen"
  role          = aws_iam_role.post_incident_report_lambda_role.arn
  handler       = "lambda_function.lambda_handler"
  runtime       = "python3.11"
  timeout       = 30

  filename         = data.archive_file.post_incident_report_zip.output_path
  source_code_hash = data.archive_file.post_incident_report_zip.output_base64sha256

  environment {
    variables = {
      EVIDENCE_BUCKET     = local.forensics_bucket
      DEFAULT_INCIDENT_ID = var.incident_id
    }
  }

  depends_on = [
    aws_s3_bucket.forensics_artifacts
  ]

  tags = var.tags
}

# EventBridge Rule: Trigger Markdown Report Generator when Containment Finishes
resource "aws_cloudwatch_event_rule" "after_containment_report_rule" {
  name        = "${var.project_name}-after-containment-report"
  description = "Triggers Post-Incident Markdown Report Generator once containment completes"

  event_pattern = jsonencode({
    source      = [var.containment_event_source]
    detail-type = [var.containment_detail_type]
  })

  tags = var.tags
}

resource "aws_cloudwatch_event_target" "invoke_post_incident_report_lambda" {
  rule      = aws_cloudwatch_event_rule.after_containment_report_rule.name
  target_id = "PostIncidentReportGeneratorLambda"
  arn       = aws_lambda_function.post_incident_report_generator.arn
}

resource "aws_lambda_permission" "allow_eventbridge_post_incident_report" {
  statement_id  = "AllowExecutionFromEventBridgeContainment"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.post_incident_report_generator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.after_containment_report_rule.arn
}

output "post_incident_report_lambda_name" {
  description = "Lambda function name that generates the post-incident Markdown report"
  value       = aws_lambda_function.post_incident_report_generator.function_name
}