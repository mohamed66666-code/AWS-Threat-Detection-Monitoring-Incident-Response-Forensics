# CloudWatch Log Group for Centralized Security & Audit Logs
resource "aws_cloudwatch_log_group" "security_audit_logs" {
  name              = "/aws/security-project/${var.project_name}/audit-logs"
  retention_in_days = 90

  tags = {
    Project     = var.project_name
    Environment = "Security-Audit"
    ManagedBy   = "Terraform"
  }
}

# Metric Filter to detect Unauthorized API Calls
resource "aws_cloudwatch_log_metric_filter" "unauthorized_api_calls" {
  name           = "${var.project_name}-unauthorized-api-calls"
  pattern        = "{ ($.errorCode = \"*UnauthorizedOperation\") || ($.errorCode = \"AccessDenied*\") }"
  log_group_name = aws_cloudwatch_log_group.security_audit_logs.name

  metric_transformation {
    name      = "UnauthorizedAPICallsCount"
    namespace = "SecurityMetrics/${var.project_name}"
    value     = "1"
  }
}

# CloudWatch Alarm for Unauthorized API Calls
resource "aws_cloudwatch_metric_alarm" "unauthorized_api_alarm" {
  alarm_name          = "${var.project_name}-high-unauthorized-api-calls"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "UnauthorizedAPICallsCount"
  namespace           = "SecurityMetrics/${var.project_name}"
  period              = 300
  statistic           = "Sum"
  threshold           = 3
  alarm_description   = "Triggers when 3 or more unauthorized API calls occur within 5 minutes"
}