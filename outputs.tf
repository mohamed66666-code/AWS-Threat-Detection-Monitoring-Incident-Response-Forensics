output "aws_region" {
  description = "AWS region used by this project"
  value       = var.aws_region
}

output "project_name" {
  description = "Project name"
  value       = var.project_name
}

output "environment" {
  description = "Deployment environment"
  value       = var.environment
}
output "forensics_evidence_bucket" { value = module.week3_enhancement.forensics_evidence_bucket }
output "ssm_pre_isolation_document_name" { value = module.week3_enhancement.ssm_pre_isolation_document_name }
output "ssm_automation_role_arn" { value = module.week4_automation.ssm_automation_role_arn }
output "ssm_forensic_runbook_name" { value = module.week4_automation.ssm_forensic_runbook_name }
output "isolation_sg_id" {
  value = module.week4_automation.isolation_sg_id
}

output "target_instance_id" {
  value = module.week3_incident_response.target_instance_id
}

output "emergency_deny_all_policy_arn" {
  value = module.week3_incident_response.emergency_deny_all_policy_arn
}