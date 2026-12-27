variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "AWS region for deployment"
}

variable "environment" {
  type        = string
  default     = "prod"
  description = "Deployment environment"
}

variable "prefix" {
  type        = string
  default     = "firmware-security"
  description = "Prefix for globally unique resource names"
}
