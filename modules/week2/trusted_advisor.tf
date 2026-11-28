# 1. AWS Config Managed Rule integrating Trusted Advisor Security Checks
resource "aws_config_config_rule" "trusted_advisor_security_checks" {
  name = "${var.project_name}-trusted-advisor-checks"

  source {
    owner             = "AWS"
    source_identifier = "TRUSTED_ADVISOR_CHECK"
  }

  description = "Monitors AWS Trusted Advisor security recommendations via AWS Config"
}

# 2. EventBridge Rule to capture Trusted Advisor Check Item Refresh events
resource "aws_cloudwatch_event_rule" "trusted_advisor_findings" {
  name        = "${var.project_name}-trusted-advisor-findings"
  description = "Captures AWS Trusted Advisor security check status changes"

  event_pattern = jsonencode({
    source      = ["aws.trustedadvisor"]
    detail-type = ["Trusted Advisor Check Item Refresh Notification"]
    detail = {
      status = ["WARN", "ERROR"]
    }
  })
}