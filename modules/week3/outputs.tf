output "target_instance_id" {
  value = aws_instance.target_instance.id
}

output "target_instance_ip" {
  value = aws_instance.target_instance.public_ip
}
output "ec2_ssm_role_name" { value = aws_iam_role.ec2_ssm_role.name }

output "emergency_deny_all_policy_arn" {
  value = try(
    aws_iam_policy.emergency_deny_all[0].arn,
    null
  )
}