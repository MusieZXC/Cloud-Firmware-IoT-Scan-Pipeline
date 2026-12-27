resource "aws_s3_bucket" "firmware_vault" {
  bucket              = "${var.prefix}-vault-${data.aws_caller_identity.current.account_id}"
  force_destroy       = false
  object_lock_enabled = true
}

resource "aws_s3_bucket_public_access_block" "vault_pab" {
  bucket = aws_s3_bucket.firmware_vault.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_object_lock_configuration" "vault_lock" {
  bucket = aws_s3_bucket.firmware_vault.id

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 90
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "vault_sse" {
  bucket = aws_s3_bucket.firmware_vault.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.firmware_kms.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_policy" "vault_policy" {
  bucket = aws_s3_bucket.firmware_vault.id
  policy = data.aws_iam_policy_document.s3_tls_policy.json
}

data "aws_iam_policy_document" "s3_tls_policy" {
  statement {
    sid    = "EnforceTLSRequestsOnly"
    effect = "Deny"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions = ["s3:*"]

    resources = [
      aws_s3_bucket.firmware_vault.arn,
      "${aws_s3_bucket.firmware_vault.arn}/*",
    ]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}
