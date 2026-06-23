# Secure AWS Infrastructure Library — Terraform Modules

**Author:** Brian Haley  
**Platform:** AWS  
**Purpose:** Cloud Security Engineering Portfolio — Project 3  
**Compliance Frameworks:** NIST 800-53 Rev 5, CIS AWS Foundations Benchmark v1.4

---

## Overview

This library provides secure-by-default Terraform modules for AWS infrastructure.
Every module enforces security controls at the infrastructure layer, eliminating
reliance on manual configuration and reducing human error.

Each module is mapped to specific NIST 800-53 and CIS controls so that infrastructure
deployments are auditable and compliance-ready out of the box.

---

## Modules

| Module | Resources | Key Controls |
|--------|-----------|--------------|
| `s3_secure` | S3 bucket | SC-28, AC-3, AU-9, SC-8 |
| `iam_secure` | IAM role + policies | AC-2, AC-3, AC-6, IA-2 |
| `vpc_secure` | VPC, subnets, flow logs | SC-7, AU-2, SC-5, AC-4 |

---

## Module: s3_secure

Creates an S3 bucket with all security controls enforced by default.

### Security Controls Applied

| Control | Implementation |
|---------|---------------|
| SC-28 (Encryption at Rest) | AES-256 SSE-S3 by default; SSE-KMS if KMS ARN provided |
| AC-3 (Access Enforcement) | Public access blocked on all 4 settings |
| SC-8 (Transmission Confidentiality) | Bucket policy denies all non-TLS requests |
| SI-12 (Information Retention) | Versioning enabled; lifecycle rules for version expiry |
| AU-9 (Audit Log Protection) | Access logging forwarded to designated logging bucket |

### Usage

```hcl
module "my_secure_bucket" {
  source = "./modules/s3_secure"

  bucket_name    = "my-app-data-prod"
  kms_key_arn    = "arn:aws:kms:us-east-1:123456789:key/abc-123"  # optional
  logging_bucket = "my-access-logs-bucket"

  tags = {
    Environment = "production"
    Owner       = "security-team"
    Compliance  = "NIST-800-53"
  }
}
```

---

## Module: iam_secure

Creates IAM roles following least-privilege and zero-trust principles.

### Security Controls Applied

| Control | Implementation |
|---------|---------------|
| AC-6 (Least Privilege) | No wildcard actions; explicit allow only |
| AC-2 (Account Management) | Explicit trust policy; no wildcard principals |
| IA-2 (MFA) | Optional MFA condition on role assumption |
| AC-3 (Access Enforcement) | Permission boundary as hard ceiling |

### Usage

```hcl
module "app_role" {
  source = "./modules/iam_secure"

  role_name        = "my-app-ec2-role"
  role_description = "EC2 role for app — read S3 and write CloudWatch Logs only"
  trusted_service  = "ec2.amazonaws.com"
  require_mfa      = false

  managed_policy_arns = [
    "arn:aws:iam::aws:policy/CloudWatchLogsFullAccess"
  ]

  inline_policy_json = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = ["arn:aws:s3:::my-app-data-prod/*"]
    }]
  })

  permissions_boundary_arn = "arn:aws:iam::123456789:policy/DevBoundary"
}
```

---

## Module: vpc_secure

Creates a VPC with secure networking defaults and VPC Flow Logs enabled.

### Security Controls Applied

| Control | Implementation |
|---------|---------------|
| SC-7 (Boundary Protection) | Separate public/private subnets; workloads in private only |
| AU-2 / CIS 3.9 (Audit Events) | VPC Flow Logs → CloudWatch Logs (ALL traffic) |
| AC-4 (Info Flow Enforcement) | No auto-assign public IPs on any subnet |
| SC-5 (DoS Protection) | NAT Gateway for outbound-only private subnet access |
| CIS 5.3 (Default VPC) | Default VPC tagged as do-not-use |

### Usage

```hcl
module "secure_vpc" {
  source = "./modules/vpc_secure"

  vpc_name = "production-vpc"
  vpc_cidr = "10.0.0.0/16"

  public_subnet_cidrs  = ["10.0.1.0/24", "10.0.2.0/24"]
  private_subnet_cidrs = ["10.0.10.0/24", "10.0.11.0/24"]
  availability_zones   = ["us-east-1a", "us-east-1b"]

  enable_nat_gateway      = true
  flow_log_retention_days = 90
  remove_default_vpc      = true

  tags = {
    Environment = "production"
    Compliance  = "NIST-800-53"
  }
}
```

---

## Security Design Principles

1. **Secure by default** — every module enforces security controls without requiring extra configuration
2. **Deny by default** — public access, wildcard permissions, and insecure transport are blocked unless explicitly overridden
3. **Audit everything** — logging and flow capture are enabled on all modules by default
4. **Least privilege** — IAM roles require explicit resource ARNs; no `*` resources or actions
5. **Compliance-mapped** — every control ties back to NIST 800-53 or CIS to satisfy audit requirements

---

## NIST 800-53 Control Coverage Summary

| Control Family | Controls Covered | Modules |
|---------------|-----------------|---------|
| Access Control (AC) | AC-2, AC-3, AC-4, AC-6 | iam_secure, vpc_secure |
| Audit & Accountability (AU) | AU-2, AU-9 | s3_secure, vpc_secure |
| Identification & Auth (IA) | IA-2 | iam_secure |
| System Communications (SC) | SC-5, SC-7, SC-8, SC-28 | s3_secure, vpc_secure |
| System Integrity (SI) | SI-12 | s3_secure |

---

## Repository Structure

```
terraform-secure-library/
├── README.md
└── modules/
    ├── s3_secure/
    │   ├── main.tf        # Encryption, public access block, TLS policy, versioning
    │   ├── variables.tf
    │   └── outputs.tf
    ├── iam_secure/
    │   ├── main.tf        # Least-privilege role, MFA condition, boundary
    │   └── variables.tf
    └── vpc_secure/
        ├── main.tf        # VPC, flow logs, public/private subnets, NAT
        └── variables.tf
```
