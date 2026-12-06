variable "enable_ir_simulation" {
  description = "Toggle to deploy controlled incident simulation resources"
  type        = bool
  default     = true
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


# Simulation Scenario 3: Misconfigured / Public-Read S3 Bucket (Lab Test)
resource "aws_s3_bucket" "simulated_public_bucket" {
  count         = var.enable_ir_simulation ? 1 : 0
  bucket        = "ir-sim-misconfigured-bucket-${random_id.sim_suffix.hex}"
  force_destroy = true

  tags = {
    Purpose = "IncidentResponseSimulation"
  }
}
resource "aws_s3_bucket_public_access_block" "simulated_public_bucket" {
  count                   = var.enable_ir_simulation ? 1 : 0
  bucket                  = aws_s3_bucket.simulated_public_bucket[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_iam_user_policy" "emergency_deny_all" {
  count = var.enable_ir_simulation ? 1 : 0

  name = "EmergencyContainmentDenyAll"
  user = aws_iam_user.simulated_compromised_user[0].name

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

resource "aws_iam_policy" "emergency_deny_all" {
  count = var.enable_ir_simulation ? 1 : 0

  name        = "EmergencyContainmentDenyAll"
  description = "Emergency deny-all policy for compromised lab IAM user"

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = [{
      Effect   = "Deny"
      Action   = "*"
      Resource = "*"
    }]
  })
}

