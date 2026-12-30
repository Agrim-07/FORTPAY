variable "region" {
  description = "AWS region. ap-south-1 (Mumbai) keeps Indian payment data in India (RBI's data localisation rule)."
  type        = string
  default     = "ap-south-1"
}

variable "name" {
  description = "Prefix for every resource name."
  type        = string
  default     = "fortpay"
}

variable "owner" {
  description = "Team or person responsible, used in tags."
  type        = string
  default     = "fortpay-platform"
}

variable "vpc_cidr" {
  description = "Private address range of the VPC."
  type        = string
  default     = "10.40.0.0/16"
}

variable "certificate_arn" {
  description = "ACM certificate for the public HTTPS listener (issued for the API's domain name)."
  type        = string
}

variable "app_image" {
  description = "FortPay app image in ECR, pinned by digest (repo@sha256:...), never a moving tag."
  type        = string

  validation {
    condition     = can(regex("@sha256:[a-f0-9]{64}$", var.app_image))
    error_message = "Pin the app image by digest (…@sha256:<64 hex>), so what runs is exactly what was scanned."
  }
}

variable "model_image" {
  description = "Risk-model image in ECR, pinned by digest."
  type        = string

  validation {
    condition     = can(regex("@sha256:[a-f0-9]{64}$", var.model_image))
    error_message = "Pin the risk-model image by digest."
  }
}

variable "app_count" {
  description = "How many app tasks run. Two or more need the Redis rate-limit store (ISSUE-010), which this sets up."
  type        = number
  default     = 2

  validation {
    condition     = var.app_count >= 2
    error_message = "Run at least 2 tasks: one per availability zone, so losing a zone doesn't stop payments."
  }
}

variable "db_instance_class" {
  description = "RDS PostgreSQL size."
  type        = string
  default     = "db.t4g.medium"
}

variable "log_retention_days" {
  description = "How long CloudWatch keeps app, WAF and VPC flow logs. PCI DSS 10.5.1 asks for 12 months."
  type        = number
  default     = 400
}

variable "auth_requests_per_5_minutes" {
  description = "WAF rate rule: requests to /api/auth/* per IP per 5 minutes, before the app's own limit is even asked."
  type        = number
  default     = 300
}
