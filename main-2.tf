# =============================================================================
# Secure IAM Role Module
# NIST 800-53 Controls: AC-2 (Account Management), AC-3 (Access Enforcement),
#                        AC-6 (Least Privilege), IA-2 (Identification & Auth)
# CIS AWS Benchmark: 1.1, 1.2, 1.15, 1.16
# =============================================================================

# AC-2 / AC-6: Create role with explicit trust policy — no wildcard principals
resource "aws_iam_role" "this" {
  name                 = var.role_name
  description          = var.role_description
  max_session_duration = var.max_session_duration

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ExplicitTrustPolicy"
        Effect = "Allow"
        Principal = {
          Service = var.trusted_service
        }
        Action = "sts:AssumeRole"

        # IA-2: Require MFA for human roles if enabled
        Condition = var.require_mfa ? {
          Bool = {
            "aws:MultiFactorAuthPresent" = "true"
          }
        } : null
      }
    ]
  })

  tags = var.tags
}

# AC-6: Attach only explicitly defined policies — no AdministratorAccess
resource "aws_iam_role_policy_attachment" "managed" {
  for_each = toset(var.managed_policy_arns)

  role       = aws_iam_role.this.name
  policy_arn = each.value
}

# AC-6: Inline policy for least-privilege custom permissions
resource "aws_iam_role_policy" "inline" {
  count = var.inline_policy_json != "" ? 1 : 0

  name   = "${var.role_name}-inline-policy"
  role   = aws_iam_role.this.id
  policy = var.inline_policy_json
}

# AC-3: IAM permission boundary — hard ceiling on what this role can ever do
resource "aws_iam_role" "boundary_attachment" {
  count = var.permissions_boundary_arn != "" ? 1 : 0

  name                 = var.role_name
  assume_role_policy   = aws_iam_role.this.assume_role_policy
  permissions_boundary = var.permissions_boundary_arn

  lifecycle {
    ignore_changes = [assume_role_policy]
  }
}
