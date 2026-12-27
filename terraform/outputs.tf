output "firmware_vault_bucket_name" {
  value       = aws_s3_bucket.firmware_vault.id
  description = "Name of the encrypted S3 firmware vault bucket"
}

output "firmware_vault_bucket_arn" {
  value       = aws_s3_bucket.firmware_vault.arn
  description = "ARN of the encrypted S3 firmware vault bucket"
}

output "kms_key_arn" {
  value       = aws_kms_key.firmware_kms.arn
  description = "ARN of the KMS customer-managed key used for firmware image encryption"
}

output "kms_key_alias" {
  value       = aws_kms_alias.firmware_kms_alias.name
  description = "Alias of the KMS key used for firmware encryption"
}
