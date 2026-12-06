resource "aws_cloudwatch_log_metric_filter" "unauthorized_api_calls" {
  name           = "${var.project_name}-unauthorized-api-calls"
  pattern        = "{ ($.errorCode = \"*UnauthorizedOperation\") || ($.errorCode = \"AccessDenied*\") }"
  log_group_name = aws_cloudwatch_log_group.cloudtrail_log_group.name
  metric_transformation {
    name      = "UnauthorizedAPICallsCount"
    namespace = "SecurityMetrics/${var.project_name}"
    value     = "1"
  }
}
resource "aws_cloudwatch_metric_alarm" "unauthorized_api_alarm" {
  alarm_name          = "${var.project_name}-high-unauthorized-api-calls"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = aws_cloudwatch_log_metric_filter.unauthorized_api_calls.metric_transformation[0].name
  namespace           = aws_cloudwatch_log_metric_filter.unauthorized_api_calls.metric_transformation[0].namespace
  period              = 300
  statistic           = "Sum"
  threshold           = 3
  alarm_description   = "Triggers when 3 or more unauthorized API calls occur within 5 minutes"
}
