output "order_intake_queue_url" {
  description = "SQS queue URL for order intake — consumed by OMS"
  value       = aws_sqs_queue.order_intake.url
}

output "order_intake_dlq_arn" {
  description = "Dead-letter queue ARN for unprocessed orders"
  value       = aws_sqs_queue.order_intake_dlq.arn
}

output "audit_log_bucket" {
  description = "S3 bucket name for immutable audit logs (Object Lock COMPLIANCE, 6-year retention)"
  value       = aws_s3_bucket.audit_logs.id
}

output "breach_topic_arn" {
  description = "SNS topic ARN for breach notifications to Compliance Engineering"
  value       = aws_sns_topic.breach_notifications.arn
}

output "kms_key_arn" {
  description = "KMS key ARN used for all Sentinel encryption at rest"
  value       = aws_kms_key.sentinel.arn
}
