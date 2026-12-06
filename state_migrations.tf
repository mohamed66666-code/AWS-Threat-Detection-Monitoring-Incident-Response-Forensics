# The old Config bucket policy and CloudTrail bucket policy both managed the same
# S3 bucket policy. The consolidated policy keeps the original CloudTrail resource
# address; forget the duplicate Config state address without deleting the remote policy.
removed {
  from = module.week1_logging.aws_s3_bucket_policy.config_bucket_policy
  lifecycle {
    destroy = false
  }
}
