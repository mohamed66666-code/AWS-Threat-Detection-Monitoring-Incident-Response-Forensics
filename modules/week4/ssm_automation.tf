resource "aws_iam_role" "ssm_automation_role" {
  name               = "${var.project_name}-ssm-automation-role"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "ssm.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}
resource "aws_iam_role_policy" "ssm_automation_policy" {
  name   = "${var.project_name}-ssm-snapshot-policy"
  role   = aws_iam_role.ssm_automation_role.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["ec2:CreateSnapshot", "ec2:CreateTags", "ec2:DescribeVolumes"], Resource = "*" }] })
}
resource "aws_ssm_document" "forensic_runbook" {
  name            = "SOAR-Forensic-Evidence-Collection"
  document_type   = "Automation"
  document_format = "YAML"
  content         = <<DOC
schemaVersion: '0.3'
description: 'Creates and tags a forensic EBS snapshot.'
assumeRole: '{{ AutomationAssumeRole }}'
parameters:
  VolumeId:
    type: String
  IncidentId:
    type: String
    default: 'INC-LAB-001'
  AutomationAssumeRole:
    type: String
mainSteps:
  - name: CreateForensicSnapshot
    action: 'aws:executeAwsApi'
    inputs:
      Service: ec2
      Api: CreateSnapshot
      VolumeId: '{{ VolumeId }}'
      Description: 'Forensic snapshot for {{ IncidentId }}'
    outputs:
      - Name: SnapshotId
        Selector: '$.SnapshotId'
        Type: String
  - name: TagForensicSnapshot
    action: 'aws:executeAwsApi'
    inputs:
      Service: ec2
      Api: CreateTags
      Resources:
        - '{{ CreateForensicSnapshot.SnapshotId }}'
      Tags:
        - Key: IncidentId
          Value: '{{ IncidentId }}'
        - Key: Purpose
          Value: ForensicEvidence
DOC
}
output "ssm_automation_role_arn" { value = aws_iam_role.ssm_automation_role.arn }
output "ssm_forensic_runbook_name" { value = aws_ssm_document.forensic_runbook.name }
