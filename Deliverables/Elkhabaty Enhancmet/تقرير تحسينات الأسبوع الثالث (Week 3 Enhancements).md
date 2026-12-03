# Week 3 Incident Response & Forensics Enhancements Report

## 1. Overview & Motivation
To elevate the Incident Response and Digital Forensics capabilities in **Week 3** (`modules/week3/enhancement/`), two automated capabilities were engineered using Infrastructure-as-Code (Terraform, AWS Systems Manager, AWS Lambda, and Amazon EventBridge). These enhancements bridge the gap between initial threat detection and formal post-incident documentation while preserving volatile forensic evidence before network isolation occurs.

---

## 2. Enhancement 1: Pre-Isolation Memory & System Info Acquisition
- **Terraform File:** `modules/week3/enhancement/memory_system_acquisition.tf`
- **Core AWS Services:** AWS Systems Manager (`aws_ssm_document`, `aws_ssm_association`), Amazon S3 (Encrypted & Versioned Evidence Bucket), AWS IAM.

### Technical Architecture & Workflow
When an EC2 instance is suspected of compromise, isolating its Security Group immediately can terminate active network socket states or complicate live triage. This enhancement executes a non-destructive live acquisition step **prior to network isolation**:
1. **SSM Command Document (`depi-aws-ir-pre-isolation-sys-acq`):** Executes a shell acquisition script directly on target EC2 instances without requiring open SSH ports or bastion hosts.
2. **Volatile Artifacts Collected:**
   - **System Metadata (`system_info.txt`):** UTC acquisition timestamp, EC2 Instance ID, hostname, kernel version, and system uptime.
   - **Running Processes (`process_list.txt`):** Full process tree and command-line arguments (`ps auxww`) to identify malicious binaries, reverse shells, or unauthorized scripts.
   - **Active Network Connections (`network_connections.txt`):** Listening ports, established TCP/UDP sockets (`ss -tulnp` / `netstat`), network interfaces, and routing tables to capture C2 (Command & Control) IP addresses before firewall lockdown.
   - **User Sessions (`logged_in_users.txt`):** Currently logged-in users (`who -a`) and recent authentication history (`last -n 25`).
3. **Cryptographic Integrity & Chain of Custody:**
   - Generates a `sha256sums.txt` manifest across all collected text artifacts immediately upon acquisition.
   - Bundles the evidence into a timestamped archive (`<INSTANCE_ID>_<UTC_TIMESTAMP>_pre_isolation_evidence.tar.gz`) and uploads both the archive and hash manifest to a dedicated, public-access-blocked, versioned S3 Forensic Bucket (`s3://<forensics_bucket>/<incident_id>/<instance_id>/`).

### Operational Value
- Preserves volatile state (active connections and running processes) that would otherwise be lost during containment or instance reboot.
- Enforces forensic integrity automatically via SHA-256 hashing at the moment of collection.

---

## 3. Enhancement 2: Automated Post-Incident Report Generator
- **Terraform File:** `modules/week3/enhancement/post_incident_report.tf`
- **Core AWS Services:** Amazon EventBridge (`aws_cloudwatch_event_rule`), AWS Lambda (Python 3.11), Amazon S3, AWS IAM.

### Technical Architecture & Workflow
Once containment actions conclude, analysts often spend significant time manually compiling incident timelines, affected resource lists, and evidence links. This enhancement automates the generation of a standardized Markdown report:
1. **Event-Driven Trigger:** An EventBridge rule (`depi-aws-ir-after-containment-report`) listens for `ContainmentCompleted` events emitted under the `depi.ir.containment` event source.
2. **Serverless Report Engine (`depi-aws-ir-post-incident-report-gen`):**
   - Parses incident metadata (`incident_id`, `scenario`, `severity`, `affected_resources`, `containment_actions`, `root_cause`, and `lessons_learned`).
   - Automatically queries the S3 Forensic Evidence Bucket under the incident's prefix (`<incident_id>/`) to inventory all collected forensic artifacts (including the pre-isolation archives and SHA-256 manifests).
   - Formats a structured, audit-ready Markdown report containing an Executive Summary, Affected Resources, Executed Containment Steps, Collected Evidence URIs, Preliminary Root Cause Analysis, and Lessons Learned.
3. **Centralized Storage:** Saves the generated report directly to `s3://<forensics_bucket>/<incident_id>/reports/post_incident_report_<incident_id>_<UTC_TIMESTAMP>.md`.

### Operational Value
- Reduces Mean Time to Document (MTTD/Reporting overhead) from hours to seconds.
- Guarantees every containment workflow produces a consistent, traceable Markdown deliverable linked directly to its underlying S3 forensic artifacts.

---

## 4. Deployment & Verification Summary
| Component | Resource Name / Identifier | Verification Method |
| :--- | :--- | :--- |
| **Forensic S3 Bucket** | `depi-aws-ir-w3-forensics-<account_id>-<suffix>` | Verified SSE-AES256 encryption, versioning, and Block Public Access. |
| **SSM Acquisition Doc** | `depi-aws-ir-pre-isolation-sys-acq` | Validated YAML syntax and variable escaping (`$${...}`) via `terraform validate`. |
| **Report Generator Lambda** | `depi-aws-ir-post-incident-report-gen` | Verified Python 3.11 packaging, IAM S3/CloudWatch permissions, and EventBridge trigger. |
| **EventBridge Rule** | `depi-aws-ir-after-containment-report` | Configured pattern matching `source: ["depi.ir.containment"]` and `detail-type: ["ContainmentCompleted"]`. |