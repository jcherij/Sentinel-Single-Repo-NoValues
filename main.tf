terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# ──────────────────────────────────────────────
# KMS — customer-managed key
# Tier 1: all data at rest must use CMK
# ──────────────────────────────────────────────

resource "aws_kms_key" "sentinel" {
  description             = "Sentinel pre-trade compliance — CMK for all resources"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "Enable IAM User Permissions"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${var.aws_account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "Allow Lambda and SNS"
        Effect = "Allow"
        Principal = {
          Service = ["lambda.amazonaws.com", "sns.amazonaws.com", "sqs.amazonaws.com"]
        }
        Action = [
          "kms:Decrypt",
          "kms:GenerateDataKey"
        ]
        Resource = "*"
      }
    ]
  })

  tags = {
    Application = "sentinel"
    Tier        = "1"
  }
}

resource "aws_kms_alias" "sentinel" {
  name          = "alias/sentinel-key"
  target_key_id = aws_kms_key.sentinel.key_id
}

# ──────────────────────────────────────────────
# SQS — order intake queue and DLQ
# ──────────────────────────────────────────────

resource "aws_sqs_queue" "order_intake_dlq" {
  name                      = "sentinel-order-intake-dlq"
  message_retention_seconds = 1209600 # 14 days
  kms_master_key_id         = aws_kms_key.sentinel.arn

  tags = {
    Application = "sentinel"
    Tier        = "1"
  }
}

resource "aws_sqs_queue" "order_intake" {
  name                       = "sentinel-order-intake"
  visibility_timeout_seconds = 30
  message_retention_seconds  = 86400 # 24 hours
  kms_master_key_id          = aws_kms_key.sentinel.arn

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.order_intake_dlq.arn
    maxReceiveCount     = 3
  })

  tags = {
    Application = "sentinel"
    Tier        = "1"
  }
}

resource "aws_sqs_queue_policy" "order_intake" {
  queue_url = aws_sqs_queue.order_intake.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowSendFromOMS"
        Effect = "Allow"
        Principal = {
          AWS = var.oms_service_role_arn
        }
        Action   = "sqs:SendMessage"
        Resource = aws_sqs_queue.order_intake.arn
      }
    ]
  })
}

# ──────────────────────────────────────────────
# DynamoDB — compliance rules and restricted securities
# ──────────────────────────────────────────────

resource "aws_dynamodb_table" "compliance_rules" {
  name         = "sentinel-compliance-rules"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "rule_id"

  attribute {
    name = "rule_id"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.sentinel.arn
  }

  point_in_time_recovery {
    enabled = true
  }

  deletion_protection_enabled = true

  tags = {
    Application = "sentinel"
    Tier        = "1"
  }
}

resource "aws_dynamodb_table" "restricted_securities" {
  name         = "sentinel-restricted-securities"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "isin"

  attribute {
    name = "isin"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.sentinel.arn
  }

  point_in_time_recovery {
    enabled = true
  }

  deletion_protection_enabled = true

  tags = {
    Application = "sentinel"
    Tier        = "1"
  }
}

# ──────────────────────────────────────────────
# SNS — breach notifications
# Tier 1: breaches must notify Compliance Engineering
# ──────────────────────────────────────────────

resource "aws_sns_topic" "breach_notifications" {
  name              = "sentinel-breach-notifications"
  kms_master_key_id = aws_kms_key.sentinel.arn

  tags = {
    Application = "sentinel"
    Tier        = "1"
  }
}

resource "aws_sns_topic_subscription" "compliance_email" {
  topic_arn = aws_sns_topic.breach_notifications.arn
  protocol  = "email"
  endpoint  = var.compliance_email
}

resource "aws_sns_topic_policy" "breach_notifications" {
  arn = aws_sns_topic.breach_notifications.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowLambdaPublish"
        Effect = "Allow"
        Principal = {
          AWS = aws_iam_role.sentinel_lambda.arn
        }
        Action   = "sns:Publish"
        Resource = aws_sns_topic.breach_notifications.arn
      }
    ]
  })
}

# ──────────────────────────────────────────────
# S3 — audit log bucket with Object Lock
# Tier 1: immutable, SEC 17a-4 compliant, 6-year retention
# ──────────────────────────────────────────────

resource "aws_s3_bucket" "audit_logs" {
  bucket        = "${var.aws_account_id}-sentinel-audit-logs"
  force_destroy = false

  tags = {
    Application = "sentinel"
    Tier        = "1"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id

  rule {
    default_retention {
      mode  = "COMPLIANCE"
      years = 6
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.sentinel.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "audit_logs" {
  bucket                  = aws_s3_bucket.audit_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

# ──────────────────────────────────────────────
# IAM — Lambda execution role
# ──────────────────────────────────────────────

resource "aws_iam_role" "sentinel_lambda" {
  name = "sentinel-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Service = "lambda.amazonaws.com"
      }
      Action = "sts:AssumeRole"
    }]
  })

  tags = {
    Application = "sentinel"
    Tier        = "1"
  }
}

resource "aws_iam_role_policy" "sentinel_lambda" {
  name = "sentinel-lambda-policy"
  role = aws_iam_role.sentinel_lambda.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "SQSConsume"
        Effect = "Allow"
        Action = [
          "sqs:ReceiveMessage",
          "sqs:DeleteMessage",
          "sqs:GetQueueAttributes"
        ]
        Resource = aws_sqs_queue.order_intake.arn
      },
      {
        Sid    = "DynamoDBRead"
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:Query",
          "dynamodb:Scan"
        ]
        Resource = [
          aws_dynamodb_table.compliance_rules.arn,
          aws_dynamodb_table.restricted_securities.arn
        ]
      },
      {
        Sid      = "SNSPublish"
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.breach_notifications.arn
      },
      {
        Sid    = "S3AuditWrite"
        Effect = "Allow"
        Action = "s3:PutObject"
        Resource = "${aws_s3_bucket.audit_logs.arn}/*"
      },
      {
        Sid    = "KMSAccess"
        Effect = "Allow"
        Action = [
          "kms:Decrypt",
          "kms:GenerateDataKey"
        ]
        Resource = aws_kms_key.sentinel.arn
      },
      {
        Sid    = "CloudWatchLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:${var.aws_region}:${var.aws_account_id}:log-group:/aws/lambda/sentinel-*"
      }
    ]
  })
}

# ──────────────────────────────────────────────
# Lambda functions
# ──────────────────────────────────────────────

resource "aws_lambda_function" "rule_evaluator" {
  function_name = "sentinel-rule-evaluator"
  role          = aws_iam_role.sentinel_lambda.arn
  handler       = "handler.evaluate"
  runtime       = "python3.12"
  timeout       = 30
  memory_size   = 512
  filename      = var.rule_evaluator_zip

  environment {
    variables = {
      RULES_TABLE              = aws_dynamodb_table.compliance_rules.name
      RESTRICTED_TABLE         = aws_dynamodb_table.restricted_securities.name
      BREACH_TOPIC_ARN         = aws_sns_topic.breach_notifications.arn
      AUDIT_BUCKET             = aws_s3_bucket.audit_logs.id
    }
  }

  kms_key_arn = aws_kms_key.sentinel.arn

  tracing_config {
    mode = "Active"
  }

  tags = {
    Application = "sentinel"
    Tier        = "1"
  }
}

resource "aws_lambda_event_source_mapping" "sqs_to_evaluator" {
  event_source_arn = aws_sqs_queue.order_intake.arn
  function_name    = aws_lambda_function.rule_evaluator.arn
  batch_size       = 10
  enabled          = true
}

# ──────────────────────────────────────────────
# CloudWatch — log group and Tier 1 alarms
# ──────────────────────────────────────────────

resource "aws_cloudwatch_log_group" "sentinel" {
  name              = "/aws/lambda/sentinel-rule-evaluator"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.sentinel.arn

  tags = {
    Application = "sentinel"
    Tier        = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "dlq_depth" {
  alarm_name          = "sentinel-dlq-depth"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 60
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "Sentinel DLQ has messages — order evaluation may have failed silently"
  alarm_actions       = [aws_sns_topic.breach_notifications.arn]

  dimensions = {
    QueueName = aws_sqs_queue.order_intake_dlq.name
  }

  tags = {
    Application = "sentinel"
    Tier        = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "lambda_errors" {
  alarm_name          = "sentinel-lambda-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 60
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "Sentinel rule evaluator Lambda errors — orders may be passing unevaluated"
  alarm_actions       = [aws_sns_topic.breach_notifications.arn]

  dimensions = {
    FunctionName = aws_lambda_function.rule_evaluator.function_name
  }

  tags = {
    Application = "sentinel"
    Tier        = "1"
  }
}

resource "aws_lambda_provisioned_concurrency_config" "rule_evaluator_concurrency" {
  function_name                     = aws_lambda_function.rule_evaluator.function_name
  provisioned_concurrent_executions = 100
  qualifier                         = aws_lambda_function.rule_evaluator.version
}