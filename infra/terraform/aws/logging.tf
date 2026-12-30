# The evidence trail: CloudTrail records every AWS API call in every region (who changed a security group, who read a
# secret, who disabled a key), into a bucket nobody can quietly edit. GuardDuty watches those calls, DNS and flow logs
# for known-bad behaviour (stolen keys used from odd places, crypto mining...).

resource "aws_cloudtrail" "main" {
  #checkov:skip=CKV_AWS_252:alerts come from the CloudWatch copy and GuardDuty, not from a per-file SNS message
  name                          = var.name
  s3_bucket_name                = aws_s3_bucket.trail.id
  is_multi_region_trail         = true # an attacker's favourite trick is working in a region nobody watches
  include_global_service_events = true # IAM changes are "global" events
  enable_log_file_validation    = true # signed digest files prove later that no log file was changed or deleted
  kms_key_id                    = aws_kms_key.logs.arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.trail_to_cloudwatch.arn

  event_selector {
    read_write_type           = "All"
    include_management_events = true
    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.trail.arn}/"] # who read or deleted the trail's own files
    }
  }

  depends_on = [aws_s3_bucket_policy.trail]
}

resource "aws_cloudwatch_log_group" "trail" {
  name              = "/${var.name}/cloudtrail"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.logs.arn
}

resource "aws_guardduty_detector" "main" {
  #checkov:skip=CKV2_AWS_3:one account, one region; an AWS Organization would turn it on for every account
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

# ---------------------------------------------------------------- the two log buckets
# trail    : CloudTrail files, encrypted with the logs key, versioned, kept 400 days, deletes need MFA (set by the
#            root user outside Terraform: `aws s3api put-bucket-versioning ... MFADelete=Enabled`).
# alb_logs : load balancer access logs. ALB can only write with S3-managed keys (SSE-S3), not KMS: an AWS limit.

resource "aws_s3_bucket" "trail" {
  bucket_prefix = "${var.name}-trail-"
  #checkov:skip=CKV_AWS_144:one region by design (data stays in India); backups of the trail are a later item
  #checkov:skip=CKV2_AWS_62:nothing needs to react to new trail files; GuardDuty reads the trail itself
}

# trivy:ignore:AWS-0089 this IS the access-log bucket; logging it into itself would loop
resource "aws_s3_bucket" "alb_logs" {
  bucket_prefix = "${var.name}-alb-logs-"
  #checkov:skip=CKV_AWS_144:one region by design (data stays in India)
  #checkov:skip=CKV2_AWS_62:nothing needs to react to new access-log files
  #checkov:skip=CKV_AWS_145:ALB access logs only support SSE-S3, not KMS (AWS limit)
  #checkov:skip=CKV_AWS_18:this IS the access-log bucket; logging it into itself would loop
}

resource "aws_s3_bucket_logging" "trail" {
  bucket        = aws_s3_bucket.trail.id
  target_bucket = aws_s3_bucket.alb_logs.id
  target_prefix = "s3-access/trail/"
}

# One block per bucket, written out (not a loop), so scanners can tie each block to its bucket.
resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_public_access_block" "alb_logs" {
  bucket                  = aws_s3_bucket.alb_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "logs" {
  for_each = { trail = aws_s3_bucket.trail.id, alb_logs = aws_s3_bucket.alb_logs.id }
  bucket   = each.value
  rule {
    object_ownership = "BucketOwnerEnforced" # ACLs off: only bucket policies decide access
  }
}

resource "aws_s3_bucket_versioning" "logs" {
  for_each = { trail = aws_s3_bucket.trail.id, alb_logs = aws_s3_bucket.alb_logs.id }
  bucket   = each.value
  versioning_configuration {
    status = "Enabled" # an overwritten or deleted log file can still be recovered
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.logs.arn
    }
    bucket_key_enabled = true
  }
}

# trivy:ignore:AWS-0132 ALB access logs only support SSE-S3, not KMS (AWS limit)
resource "aws_s3_bucket_server_side_encryption_configuration" "alb_logs" {
  bucket = aws_s3_bucket.alb_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  for_each = { trail = aws_s3_bucket.trail.id, alb_logs = aws_s3_bucket.alb_logs.id }
  bucket   = each.value
  rule {
    id     = "keep-400-days"
    status = "Enabled"
    filter {}
    transition {
      days          = 90
      storage_class = "GLACIER_IR" # cheaper after 3 months, still readable in milliseconds for an investigation
    }
    expiration {
      days = 400 # PCI DSS 10.5.1: a year of audit history, plus a margin
    }
    noncurrent_version_expiration {
      noncurrent_days = 400
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

locals {
  # Every bucket policy refuses plain-HTTP requests, even correctly signed ones.
  deny_insecure_transport = {
    Sid       = "DenyPlainHttp"
    Effect    = "Deny"
    Principal = "*"
    Action    = "s3:*"
    Condition = { Bool = { "aws:SecureTransport" = "false" } }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      merge(local.deny_insecure_transport, { Resource = [aws_s3_bucket.trail.arn, "${aws_s3_bucket.trail.arn}/*"] }),
      {
        Sid       = "CloudTrailChecksTheBucket"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail.arn
        Condition = { StringEquals = { "aws:SourceArn" = "arn:${data.aws_partition.current.partition}:cloudtrail:${data.aws_region.current.region}:${local.account_id}:trail/${var.name}" } }
      },
      {
        Sid       = "CloudTrailWritesOnlyItsOwnFolder"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail.arn}/AWSLogs/${local.account_id}/*"
        Condition = { StringEquals = {
          "s3:x-amz-acl"  = "bucket-owner-full-control"
          "aws:SourceArn" = "arn:${data.aws_partition.current.partition}:cloudtrail:${data.aws_region.current.region}:${local.account_id}:trail/${var.name}"
        } }
      },
    ]
  })
}

resource "aws_s3_bucket_policy" "alb_logs" {
  bucket = aws_s3_bucket.alb_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      merge(local.deny_insecure_transport, { Resource = [aws_s3_bucket.alb_logs.arn, "${aws_s3_bucket.alb_logs.arn}/*"] }),
      {
        Sid       = "LoadBalancerWritesAccessLogs"
        Effect    = "Allow"
        Principal = { Service = "logdelivery.elasticloadbalancing.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.alb_logs.arn}/AWSLogs/${local.account_id}/*"
      },
      {
        Sid       = "S3WritesTrailBucketAccessLogs"
        Effect    = "Allow"
        Principal = { Service = "logging.s3.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.alb_logs.arn}/s3-access/*"
        Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
      },
    ]
  })
}
