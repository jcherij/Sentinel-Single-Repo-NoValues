variable "aws_region" {
  description = "AWS region for Sentinel deployment"
  type        = string
  default     = "us-east-1"
}

variable "aws_account_id" {
  description = "AWS account ID — used in bucket naming and KMS policy principals"
  type        = string
}

variable "oms_service_role_arn" {
  description = "IAM role ARN of the Order Management System — permitted to send messages to the order intake queue"
  type        = string
}

variable "compliance_email" {
  description = "Email address for Compliance Engineering breach notification subscription (Tier 1 requirement)"
  type        = string
}

variable "rule_evaluator_zip" {
  description = "Local path to the zipped Lambda deployment package for the rule evaluator function"
  type        = string
}

# ── Kennari engine precedence test fixtures ───────────────────
# Not used by any Sentinel resource. Validate resolution order only.
# Full chain for this app: default → tfvars → baseline → config → env

variable "test_precedence_tag" {
  description = "Kennari test fixture. Set at all five layers. Expected resolved value: 'env'."
  type        = string
  default     = "default"
}

variable "test_config_vs_env" {
  description = "Kennari test fixture. Set in config and env layers only. Expected resolved value: 'from-env'."
  type        = string
}
