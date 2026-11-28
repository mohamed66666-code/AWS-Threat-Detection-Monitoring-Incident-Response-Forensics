variable "enable_ir_simulation" {
  description = "Toggle to deploy controlled incident simulation resources"
  type        = bool
  default     = false
}

resource "random_id" "sim_suffix" {
  byte_length = 4
}

# Simulation Scenario 2: Exposed IAM User & Access Key
resource "aws_iam_user" "simulated_compromised_user" {
  count = var.enable_ir_simulation ? 1 : 0
  name  = "ir-sim-developer-${random_id.sim_suffix.hex}"

  tags = {
    Purpose = "IncidentResponseSimulation"
  }
}

resource "aws_iam_access_key" "simulated_exposed_key" {
  count = var.enable_ir_simulation ? 1 : 0
  user  = aws_iam_user.simulated_compromised_user[0].name
}

# Containment Policy: Explicit Deny All (Revoke IAM Permissions)
resource "aws_iam_user_policy" "containment_deny_all" {
  count = var.enable_ir_simulation ? 1 : 0
  name  = "EmergencyContainmentDenyAll"
  user  = aws_iam_user.simulated_compromised_user[0].name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Deny"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

# Simulation Scenario 3: Misconfigured / Public-Read S3 Bucket (Lab Test)
resource "aws_s3_bucket" "simulated_public_bucket" {
  count         = var.enable_ir_simulation ? 1 : 0
  bucket        = "ir-sim-misconfigured-bucket-${random_id.sim_suffix.hex}"
  force_destroy = true

  tags = {
    Purpose = "IncidentResponseSimulation"
  }
}