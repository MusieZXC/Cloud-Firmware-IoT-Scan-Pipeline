data "aws_caller_identity" "current" {}

resource "aws_kms_key" "firmware_kms" {
  description             = "KMS Key for Firmware Binary Images & Scan Report Encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.kms_firmware_policy.json
}

resource "aws_kms_alias" "firmware_kms_alias" {
  name          = "alias/${var.prefix}-kms"
  target_key_id = aws_kms_key.firmware_kms.key_id
}

data "aws_iam_policy_document" "kms_firmware_policy" {
  statement {
    sid    = "EnableRootOwnerAccess"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }

    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowScannerServiceKMS"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com", "lambda.amazonaws.com"]
    }

    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey*",
      "kms:DescribeKey",
    ]
    resources = ["*"]
  }
}
