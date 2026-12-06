# Custom EventBridge Rule to trigger isolation Lambda
# Can be triggered manually or from scripts via:
# aws events put-events --entries '[{"Source":"depi.ir.containment","DetailType":"IsolateEC2","Detail":"{\"instance_id\":\"i-xxxx\"}"}]'

resource "aws_cloudwatch_event_rule" "custom_isolate_ec2" {
  name        = "${var.project_name}-custom-isolate-ec2"
  description = "Triggers EC2 isolation Lambda from custom IR events"

  event_pattern = jsonencode({
    source      = ["depi.ir.containment"]
    detail-type = ["IsolateEC2"]
  })
}

resource "aws_cloudwatch_event_target" "isolate_lambda_target" {
  rule      = aws_cloudwatch_event_rule.custom_isolate_ec2.name
  target_id = "IsolateEC2Lambda"
  arn       = aws_lambda_function.isolate_ec2.arn
}

resource "aws_lambda_permission" "allow_eventbridge_isolate" {
  statement_id  = "AllowExecutionFromEventBridgeCustomIsolate"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.isolate_ec2.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.custom_isolate_ec2.arn
}