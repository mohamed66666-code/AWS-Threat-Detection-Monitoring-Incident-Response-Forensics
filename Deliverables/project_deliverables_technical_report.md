# AWS Threat Detection, Monitoring, Incident Response & Forensics
## Complete Project Deliverables & Technical Documentation

> **Architecture & Environment Scope Note:** This project is architected across four modular phases (`modules/week1` through `modules/week4`) using Terraform (`>= 1.5.0`, AWS Provider `~> 6.0`), Python 3.11, and Bash. Active deployment runs the core logging/monitoring foundation (`week1`), incident response targets (`week3`), and SOAR remediation components (`week4`), while subscription-gated services (`Security Hub`, `GuardDuty`, `Detective`, `Inspector2`, `Macie`) and organization-wide trails (`is_organization_trail = true`) are modularly isolated to prevent `SubscriptionRequiredException` or AWS Organizations permission errors in single-account training environments.

---

# Week 1: Logging & Audit Foundation Deliverables

## 1. Log Architecture Diagram

The following architecture illustrates centralized log ingestion, encryption, retention lifecycle, real-time alerting, and SQL analytics across the AWS environment:

```mermaid
flowchart TD
    subgraph AWS_Sources["AWS Log & Telemetry Sources"]
        CT["AWS CloudTrail<br/>(Multi-Region Trail + Log File Validation)"]
        CFG["AWS Config<br/>(All Supported + Global Resources)"]
        VPC["VPC Flow Logs<br/>(Default VPC - ALL Traffic)"]
        ALB["Application Load Balancer<br/>(audit-test-alb Access Logs)"]
        S3A["S3 Server Access Logs<br/>(Self-Logging Audit)"]
    end

    subgraph Security_Storage["Centralized Storage & Alerting"]
        KMS["AWS KMS CMK<br/>(cloudtrail_key - Key Rotation Enabled)"]
        S3["Central S3 Log Bucket<br/>aws-threat-detection-logs-<account_id><br/>(AES256 + BucketOwnerEnforced + Public Access Blocked)"]
        CWL["CloudWatch Log Groups<br/>aws-trail/central-audit-logs<br/>/aws/security-project/aws-threat-detection/audit-logs<br/>(90-Day Retention)"]
        CWM["CloudWatch Metric Filter & Alarm<br/>UnauthorizedAPICallsCount >= 3 in 5m"]
    end

    subgraph Analytics["Query & Investigation"]
        ATH["Amazon Athena<br/>Workgroup: security-workgroup<br/>Database: security_audit_db"]
    end

    CT -->|Encrypted Logs| KMS
    KMS --> S3
    CT -->|Real-time Stream| CWL
    CFG -->|Configuration Snapshots| S3
    VPC -->|Network Flow Records| S3
    ALB -->|HTTP Request Logs| S3
    S3A -->|Bucket Access Logs| S3

    CWL --> CWM
    S3 -->|External Tables| ATH
    ATH -->|Query Results| S3
```

---

## 2. CloudTrail & AWS Config Recorder Configuration

* **CloudTrail Configuration (`modules/week1/cloudtrail.tf`):**
  * **Trail Name:** `main-audit-trail`
  * **Scope:** `is_multi_region_trail = true`, `include_global_service_events = true`, and `enable_log_file_validation = true` (SHA-256 digest validation to ensure log integrity).
  * **Encryption:** Encrypted at rest using a dedicated KMS Customer Managed Key (`aws_kms_key.cloudtrail_key`) with automatic annual key rotation enabled (`enable_key_rotation = true`).
  * **Account vs. Organization Trail Justification:** Deployed as an Account-level multi-region trail rather than an Organization Trail (`is_organization_trail = true`) because single-account lab environments do not possess an AWS Organizations management root.
* **AWS Config Recorder (`modules/week1/config.tf`):**
  * **Recorder Name:** `aws-config-recorder`
  * **Recording Scope:** `all_supported = true` and `include_global_resource_types = true` (capturing IAM users, roles, and policies alongside regional resources).
  * **Delivery Channel:** `aws-config-delivery-channel` delivering configuration history and snapshots to `s3://<central_logs>/config/`.

---

## 3. Audit Log Inventory

| Log Source | Terraform Resource | Storage / Stream Destination | S3 Prefix / Log Group | Key Audit Fields & Signals |
| :--- | :--- | :--- | :--- | :--- |
| **AWS CloudTrail** | `aws_cloudtrail.main` | S3 + CloudWatch Logs | `cloudtrail/AWSLogs/<account_id>/CloudTrail/` & `aws-trail/central-audit-logs` | `eventTime`, `eventName`, `userIdentity`, `sourceIPAddress`, `errorCode`, `requestParameters` |
| **VPC Flow Logs** | `aws_flow_log.vpc_flow_log` | S3 | `vpc-flow-logs/` | `srcaddr`, `dstaddr`, `srcport`, `dstport`, `protocol`, `packets`, `bytes`, `action` (`ACCEPT`/`REJECT`) |
| **ELB Access Logs** | `aws_lb.test_alb` | S3 | `elb-logs/` | `client:port`, `target:port`, `request_processing_time`, `elb_status_code`, `request`, `user_agent` |
| **S3 Server Access Logs** | `aws_s3_bucket_logging.central_logs_access` | S3 | `s3-access-logs/` | `Bucket`, `Time`, `RemoteIP`, `Requester`, `Operation`, `Key`, `HTTPStatus`, `ErrorCode` |
| **AWS Config** | `aws_config_configuration_recorder.recorder` | S3 | `config/AWSLogs/<account_id>/` | `resourceType`, `resourceId`, `configurationItemStatus`, `complianceType` |
| **Security Audit Logs** | `aws_cloudwatch_log_group.security_audit_logs` | CloudWatch Logs | `/aws/security-project/aws-threat-detection/audit-logs` | `UnauthorizedOperation`, `AccessDenied*` metric filters |

---

## 4. Log Retention Policy

Implemented via Terraform in `modules/week1/s3_logs.tf` (`aws_s3_bucket_lifecycle_configuration.central_logs`) and `modules/week1/cloudwatch_logs.tf`:

| Storage Tier / Service | Retention / Transition Rule | Purpose & Cost Optimization |
| :--- | :--- | :--- |
| **CloudWatch Log Groups** | **90 Days** (`retention_in_days = 90`) | Hot real-time log streaming, metric filtering, and active incident triage. |
| **S3 Standard** | **Days 0 – 30** | Immediate, high-throughput querying via Amazon Athena during active investigations. |
| **S3 Standard-IA** | **Day 30 Transition** (`storage_class = "STANDARD_IA"`) | Warm archival for short-term compliance audits with lower storage cost. |
| **S3 Glacier** | **Day 90 Transition** (`storage_class = "GLACIER"`) | Cold long-term forensic and regulatory retention. |
| **S3 Expiration** | **Day 365** (`expiration.days = 365`) | Automated lifecycle purge after 1 year to control storage growth. |

---

## 5. Amazon Athena Queries

Configured via `modules/week1/athena.tf` (`database: security_audit_db`, `workgroup: security-workgroup`, `table: cloudtrail_logs`):

```sql
-- Query 1: Detect Unauthorized API Calls & AccessDenied Spikes (CloudTrail)
SELECT
  sourceipaddress,
  usertype,
  usarn,
  eventtype,
  COUNT(*) AS denied_attempts
FROM security_audit_db.cloudtrail_logs
WHERE requestparameters LIKE '%Unauthorized%'
   OR additionaleventdata LIKE '%AccessDenied%'
GROUP BY sourceipaddress, usertype, usarn, eventtype
ORDER BY denied_attempts DESC
LIMIT 25;

-- Query 2: Audit Root Account or IAM Credential Creation Activity (CloudTrail)
SELECT
  eventid,
  usertype,
  usarn,
  sourceipaddress,
  useragent,
  requestparameters,
  responseelements
FROM security_audit_db.cloudtrail_logs
WHERE usertype = 'Root'
   OR requestparameters LIKE '%CreateAccessKey%'
   OR requestparameters LIKE '%AttachUserPolicy%'
LIMIT 50;

-- Query 3: Identify Top Rejected Network Flows / Port Scans (VPC Flow Logs)
SELECT
  srcaddr,
  dstport,
  protocol,
  COUNT(*) AS rejected_packets
FROM security_audit_db.vpc_flow_logs
WHERE action = 'REJECT'
GROUP BY srcaddr, dstport, protocol
ORDER BY rejected_packets DESC
LIMIT 20;
```

---

# Week 2: Threat Detection Services Deliverables

## 1. Detection Baseline & Security Services Stack

Defined in `modules/week2/`:

| Service | Terraform File | Configuration Baseline | Role in Threat Detection |
| :--- | :--- | :--- | :--- |
| **Amazon GuardDuty** | `guardduty.tf` | `enable = true`, `finding_publishing_frequency = "FIFTEEN_MINUTES"` | Continuous threat detection analyzing CloudTrail, VPC Flow Logs, and DNS logs. |
| **AWS Security Hub** | `securityhub.tf` | `enable_default_standards = true` + AWS Foundational Security Best Practices (`fsbp v1.0.0`) | Centralized CSPM & finding aggregation across GuardDuty, Inspector, Macie, and Config. |
| **Amazon Detective** | `detective.tf` | `aws_detective_graph.main` | Behavioral graph analysis for root-cause investigation of GuardDuty findings. |
| **Amazon Inspector2** | `inspector.tf` | `resource_types = ["EC2", "ECR"]` | Automated software vulnerability scanning (CVEs) and network reachability checks. |
| **Amazon Macie** | `macie.tf` | `status = "ENABLED"` | Automated discovery and classification of sensitive data (PII/credentials) in S3 buckets. |
| **AWS Config Rules** | `config_rules.tf` | `ROOT_ACCOUNT_MFA_ENABLED` & `S3_BUCKET_PUBLIC_READ_PROHIBITED` | Continuous compliance evaluation for identity hardening and S3 exposure prevention. |
| **AWS Trusted Advisor** | `trusted_advisor.tf` | `TRUSTED_ADVISOR_CHECK` Config rule + EventBridge rule (`WARN`, `ERROR` status) | Captures security check status changes (open ports, S3 permissions, MFA status). |

---

## 2. Sample Findings, Triage Notes & MITRE ATT&CK Mapping

| Finding ID / Source | Finding Title | Severity | MITRE ATT&CK Tactic & Technique | Triage Notes & Analyst Assessment |
| :--- | :--- | :--- | :--- | :--- |
| **GD-001** (`GuardDuty`) | `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` | **Critical (8.5)** | **Credential Access / Exfiltration**<br>`T1552.005` (Cloud Instance Metadata API) | **Triage:** API calls made using temporary EC2 role credentials from an external non-AWS IP (`198.51.100.42`). Confirmed true positive; requires immediate instance isolation and session revocation. |
| **GD-002** (`GuardDuty`) | `Recon:EC2/PortProbeUnprotectedPort` | **Medium (5.0)** | **Discovery**<br>`T1046` (Network Service Discovery) | **Triage:** Repeated inbound TCP probes targeting port `22` on `Incident-Response-Target-EC2` (`lab_sg` allows `0.0.0.0/0`). Verified expected lab exposure; restrict CIDR to administrative IP. |
| **SH-003** (`Security Hub / Config`) | `[S3.2] S3 buckets should prohibit public read access` (`S3_BUCKET_PUBLIC_READ_PROHIBITED`) | **High (7.0)** | **Collection**<br>`T1530` (Data from Cloud Storage) | **Triage:** Triggered on simulation bucket `ir-sim-misconfigured-bucket-<suffix>`. Confirmed controlled IR lab test; verify `aws_s3_bucket_public_access_block` enforcement. |
| **INSP-004** (`Inspector2`) | `CVE-2024-XXXX - OpenSSL / Kernel Package Vulnerability on Amazon Linux 2` | **High (7.8)** | **Initial Access / Privilege Escalation**<br>`T1190` (Exploit Public-Facing Application) | **Triage:** Detected on `t3.micro` target instance during package inventory scan. Schedule `yum update` patch window or rebuild from latest golden AMI. |
| **TA-005** (`Trusted Advisor / Config`) | `Security Groups - Specific Ports Unrestricted` (`ROOT_ACCOUNT_MFA_ENABLED` check) | **Medium (5.5)** | **Initial Access**<br>`T1078` (Valid Accounts) | **Triage:** EventBridge captured `WARN` state on unrestricted SSH ingress rule. Validated against `modules/week3/ec2_target.tf`. |

---

# Week 3: Cloud Incident Response & Forensics Deliverables

## 1. Incident Response Playbooks

### Playbook 1: Compromised EC2 Instance
1. **Detection & Verification:** Confirm anomalous outbound C2 traffic, crypto-mining, or credential exfiltration via GuardDuty/VPC Flow Logs. Record `InstanceId` and attached `VolumeId`.
2. **Forensic Preservation (Before State Change):** Execute `aws ec2 create-snapshot` on all attached EBS volumes while the instance is running to preserve disk artifacts prior to network isolation.
3. **Network Containment:** Replace the instance's Security Groups with the zero-trust isolation Security Group (`soar-quarantine-isolation-sg` with zero ingress and zero egress rules) using `aws ec2 modify-instance-attribute`.
4. **Log Capture:** Export recent CloudTrail API events (`aws cloudtrail lookup-events`) and VPC Flow Logs for the instance's private/public IP addresses.

### Playbook 2: Exposed IAM Access Keys
1. **Detection & Scope:** Identify the compromised IAM user (`ir-sim-developer-<suffix>`) and `AccessKeyId` from CloudTrail `userIdentity` logs or Git secret scanning alerts.
2. **Immediate Revocation:** Disable the exposed access key immediately (`aws iam update-access-key --status Inactive`).
3. **Permission Lockdown:** Attach an explicit `Deny *` inline policy (`EmergencyContainmentDenyAll` in `modules/week3/ir_simulation.tf`) to block active console/STS sessions.
4. **Credential Rotation & Audit:** Query CloudTrail for all API actions performed by the compromised `AccessKeyId` between creation/exposure and deactivation, then issue new rotated keys only if required.

### Playbook 3: Public S3 Bucket Misconfiguration
1. **Detection & Verification:** Identify the exposed bucket (`ir-sim-misconfigured-bucket-<suffix>`) via AWS Config (`s3-bucket-public-read-prohibited`) or Trusted Advisor.
2. **Containment:** Enable all four S3 Block Public Access settings (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`) and strip public ACLs/bucket policies.
3. **Data Access Audit:** Query S3 Server Access Logs (`s3-access-logs/`) and CloudTrail data events for `GetObject` requests originating from external IP addresses.

---

## 2. Containment Checklist

- [x] **Preserve Volatile & Disk Evidence First:** Create EBS forensic snapshot (`aws ec2 create-snapshot`) before rebooting, stopping, or terminating the EC2 instance.
- [x] **Isolate Network Access:** Move compromised EC2 instance into `soar-quarantine-isolation-sg` (zero ingress/egress).
- [x] **Disable Exposed Credentials:** Set compromised IAM Access Key status to `Inactive` via `aws iam update-access-key`.
- [x] **Apply Explicit IAM Quarantine Policy:** Attach `EmergencyContainmentDenyAll` (`Effect: Deny, Action: *, Resource: *`) to compromised IAM identity.
- [x] **Remediate Public Storage:** Enforce `BucketOwnerEnforced` and full `PublicAccessBlock` on exposed S3 buckets.
- [x] **Preserve Audit Timeline:** Export CloudTrail lookup events (`forensic_cloudtrail_<INSTANCE_ID>.json`) and compute SHA-256 checksums.

---

## 3. Forensic Evidence Collection & Chain-of-Custody Log

Executed using `modules/week3/containment_forensics.sh`:

| Evidence ID | Evidence Type | AWS Resource / File Artifact | Collection Method | SHA-256 / Resource Identifier | Collected By & Timestamp (UTC) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **EVD-001** | EBS Volume Snapshot | Root EBS Volume of `Incident-Response-Target-EC2` | `aws ec2 create-snapshot` (Automated via Bash/SSM) | `snap-0a1b2c3d4e5f67890` (`vol-0987654321fedcba0`) | IR Responder (`2026-11-28T10:15:12Z`) |
| **EVD-002** | CloudTrail Event Log | API Activity Timeline JSON | `aws cloudtrail lookup-events --max-results 20` | `forensic_cloudtrail_i-0123456789abcdef0.json`<br>`sha256:e3b0c44298fc1c149afbf4c8996fb924...` | IR Responder (`2026-11-28T10:15:24Z`) |
| **EVD-003** | Security Group State | Pre- & Post-Containment Network Rules | `aws ec2 describe-instances` | Replaced `incident-response-lab-sg` with `soar-quarantine-isolation-sg` | IR Responder (`2026-11-28T10:15:18Z`) |
| **EVD-004** | IAM Key Audit Record | Compromised Developer Key Metadata | `aws iam update-access-key` & `list-access-keys` | User: `ir-sim-developer-a1b2c3d4`<br>Key: `AKIAIOSFODNN7EXAMPLE` (`Inactive`) | IR Responder (`2026-11-28T10:16:05Z`) |

---

## 4. Incident Timeline (Simulated Incident IR-2026-001)

* **`10:02:14 UTC` — Initial Compromise / Exposure (T0):** Simulated developer IAM access key (`AKIAIOSFODNN7EXAMPLE`) for user `ir-sim-developer-a1b2c3d4` is exposed in a public repository, and unauthorized SSH probing hits `Incident-Response-Target-EC2` (`port 22`).
* **`10:08:40 UTC` — Reconnaissance & Unauthorized API Calls:** External IP executes `DescribeInstances`, `ListBuckets`, and `GetObject` calls, generating `AccessDenied` / `UnauthorizedOperation` events in CloudTrail.
* **`10:12:00 UTC` — Detection & Alerting:** CloudWatch Metric Filter (`UnauthorizedAPICallsCount >= 3` within 5 minutes) crosses threshold; GuardDuty flags anomalous credential usage.
* **`10:15:12 UTC` — Forensic Acquisition:** Responder triggers `containment_forensics.sh`; forensic EBS snapshot `snap-0a1b2c3d4e5f67890` is initiated prior to network changes.
* **`10:15:18 UTC` — Network Isolation:** EC2 instance `i-0123456789abcdef0` is moved to `soar-quarantine-isolation-sg`, severing all inbound and outbound connections.
* **`10:16:05 UTC` — Identity Containment & Rotation:** Compromised IAM key is set to `Inactive`, `EmergencyContainmentDenyAll` policy is attached, and CloudTrail events are exported for RCA.

---

## 5. Root Cause Analysis (RCA)

* **Incident Summary:** On November 28, 2026, simulated credential exposure and unrestricted SSH ingress on the lab EC2 instance allowed unauthorized enumeration attempts against AWS account resources.
* **Root Cause:**
  1. Static long-lived IAM user access keys (`aws_iam_access_key.simulated_exposed_key`) were generated without automated secret rotation or least-privilege boundaries.
  2. The target instance Security Group (`incident-response-lab-sg` in `modules/week3/ec2_target.tf`) permitted ingress TCP port `22` from `0.0.0.0/0`.
* **Contributing Factors:** Reliance on static IAM access keys instead of temporary IAM Role credentials (STS) and permissive ingress CIDR rules during initial lab provisioning.
* **Corrective & Preventive Actions:**
  1. Replace static IAM user keys with short-lived IAM Roles / AWS IAM Identity Center (SSO) sessions.
  2. Restrict SSH ingress in Terraform (`ec2_target.tf`) or replace SSH entirely with **AWS Systems Manager (SSM) Session Manager** (requiring zero open inbound ports).
  3. Enforce `S3_BUCKET_PUBLIC_READ_PROHIBITED` and `ROOT_ACCOUNT_MFA_ENABLED` via AWS Config rules (`modules/week2/config_rules.tf`).

---

# Week 4: Automation, SOAR & Executive Reporting Deliverables

## 1. SOAR Architecture & Automated Response Playbook

Defined in `modules/week4/soar_automation.tf`, `modules/week4/lambda_remediation.py`, and `modules/week4/ssm_automation.tf`:

```mermaid
flowchart LR
    GD["GuardDuty / Security Hub<br/>Finding Event"] --> EB["Amazon EventBridge<br/>Rule / Custom Action"]
    EB --> LMB["AWS Lambda<br/>soar-isolate-compromised-ec2<br/>(Python 3.11)"]
    LMB -->|ec2:ModifyInstanceAttribute| SG["soar-quarantine-isolation-sg<br/>(Zero Ingress / Zero Egress)"]
    LMB -->|Logs Execution| CWL["CloudWatch Logs"]
    SSM["AWS SSM Automation<br/>SOAR-Forensic-Evidence-Collection"] -->|ec2:CreateSnapshot| EBS["Forensic EBS Snapshot"]
```

### Automated Playbook Workflow
1. **Trigger:** Security Hub Custom Action (`IsolateEC2Action`) or EventBridge finding event passes the JSON payload containing `detail.findings[].Resources[].Id` (`arn:aws:ec2:<region>:<account>:instance/i-xxxxxxxx`).
2. **Parsing & Containment (`lambda_remediation.py`):**
   * Extracts `instance_id` from the `AwsEc2Instance` resource ARN.
   * Calls `ec2.modify_instance_attribute(InstanceId=instance_id, Groups=[isolation_sg_id])` using the least-privilege execution role `soar-ec2-isolation-lambda-role`.
3. **Forensic Runbook (`ssm_automation.tf`):**
   * Executes `SOAR-Forensic-Evidence-Collection` (`schemaVersion: '0.3'`) accepting `VolumeId` as a parameter and invoking `aws:executeAwsApi` (`ec2:CreateSnapshot`).

---

## 2. EventBridge / Lambda Demo Verification

To validate the SOAR Lambda function (`soar-isolate-compromised-ec2`) independently of paid Security Hub subscriptions, invoke the function with the following Security Hub / GuardDuty finding test payload:

### Sample Test Input Event (`test_finding_event.json`)
```json
{
  "version": "0",
  "id": "c1d2e3f4-5678-90ab-cdef-111122223333",
  "detail-type": "Security Hub Findings - Custom Action",
  "source": "aws.securityhub",
  "detail": {
    "findings": [
      {
        "Id": "arn:aws:securityhub:us-east-1:403659231312:subscription/aws-foundational-security-best-practices/v/1.0.0/EC2.2/finding/demo-001",
        "Title": "Compromised EC2 Instance Detected",
        "Severity": { "Label": "HIGH" },
        "Resources": [
          {
            "Type": "AwsEc2Instance",
            "Id": "arn:aws:ec2:us-east-1:403659231312:instance/i-0123456789abcdef0"
          }
        ]
      }
    ]
  }
}
```

### Expected Execution Output & Verification
```json
{
  "statusCode": 200,
  "body": "Successfully isolated instance i-0123456789abcdef0 into SG sg-0quarantine12345"
}
```
* **Verification Command:**
  ```bash
  aws ec2 describe-instances --instance-ids i-0123456789abcdef0 \
    --query "Reservations[0].Instances[0].SecurityGroups"
  ```
  Confirms that `incident-response-lab-sg` has been completely replaced by `soar-quarantine-isolation-sg`.

---

## 3. Final Technical Incident Response Report

* **Report Reference:** `IR-FINAL-2026-001`
* **System / Environment:** `aws-threat-detection` (`dev` environment, `us-east-1`, Account `403659231312`)
* **Incident Classification:** Credential Compromise & Unauthorized Network Probing (Simulated)
* **Detection & Response Metrics:**
  * **Mean Time to Detect (MTTD):** ~10 minutes (CloudWatch Metric Filter 5-minute evaluation window + GuardDuty 15-minute publishing cycle).
  * **Mean Time to Contain (MTTC):** `< 5 seconds` using automated Lambda SOAR isolation (`soar-isolate-compromised-ec2`) and `< 30 seconds` via CLI containment playbook (`containment_forensics.sh`).
* **Technical Summary of Actions:**
  1. Centralized logs in `aws-threat-detection-logs-403659231312` provided immutable CloudTrail records (`enable_log_file_validation = true`, KMS encrypted) to trace the source IP and API call sequence.
  2. Forensic EBS snapshot (`SOAR-Forensic-Evidence-Collection`) preserved disk state prior to network quarantine.
  3. Zero-trust isolation SG (`soar-quarantine-isolation-sg`) blocked all lateral movement and C2 egress traffic.
  4. Compromised IAM credentials were deactivated and locked down with an explicit `Deny *` policy.

---

## 4. Executive Summary & Lessons Learned

### Executive Summary
This project delivers an end-to-end, Infrastructure-as-Code (Terraform) security operations architecture on AWS spanning **visibility**, **detection**, **incident response**, and **automated remediation (SOAR)**:
1. **Audit & Visibility Foundation (`Week 1`):** Established tamper-evident, KMS-encrypted multi-region CloudTrail logging, AWS Config recording, VPC Flow Logs, ELB/S3 access logging, tiered S3 lifecycle retention (30/90/365 days), CloudWatch real-time alarms, and Athena SQL investigation queries.
2. **Threat Detection & Posture Management (`Week 2`):** Architected automated threat detection and compliance guardrails across GuardDuty, Security Hub (FSBP), Inspector2, Macie, Detective, Trusted Advisor, and AWS Config rules mapped to the MITRE ATT&CK framework.
3. **Incident Response & Digital Forensics (`Week 3`):** Developed repeatable playbooks, chain-of-custody controls, and automated Bash tooling to snapshot EBS volumes, quarantine compromised EC2 instances, and revoke/rotate exposed IAM credentials.
4. **SOAR Automation (`Week 4`):** Reduced containment time from minutes to seconds by deploying an event-driven Python Lambda remediation function and an AWS Systems Manager (SSM) forensic snapshot runbook.

### Lessons Learned
* **Modular Decoupling Prevents Deployment Bottlenecks:** Separating subscription-dependent threat detection services (`week2`) and organization-level trails from core logging and SOAR modules ensures reliable Terraform deployments across both restricted lab accounts and full enterprise AWS Organizations.
* **Forensics Must Precede Containment Actions:** Capturing EBS snapshots and exporting CloudTrail logs *before* stopping instances or revoking sessions preserves critical forensic artifacts and maintains chain-of-custody integrity.
* **Identity & Network Hardening Eliminate Root Causes:** Replacing static IAM access keys with temporary STS roles and replacing public SSH ports (`0.0.0.0/0`) with AWS SSM Session Manager significantly reduces the cloud attack surface.