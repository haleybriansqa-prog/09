#!/usr/bin/env python3
"""
=============================================================================
AWS Encryption Evidence Auditor
Cloud Security Engineering Portfolio — Project 5
Author: Brian Haley | haleybriansqa@gmail.com

Audits encryption posture across:
  - S3 Buckets      (SSE enabled, public access blocked, TLS enforced)
  - EBS Volumes     (encrypted at rest, encryption by default enabled)
  - RDS Instances   (storage encrypted, in-transit SSL enforced)

NIST 800-53 Controls: SC-28 (Encryption at Rest), SC-8 (Transmission Confidentiality)
CIS AWS Benchmark:    2.1.1 (S3 SSE), 2.2.1 (EBS encryption), 2.3.1 (RDS encryption)

Usage:
  pip install boto3
  python3 encryption_audit.py
  python3 encryption_audit.py --output report.json
  python3 encryption_audit.py --region us-west-2
=============================================================================
"""

import boto3
import json
import argparse
import sys
from datetime import datetime


# ── ANSI colors for terminal output ──────────────────────────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
BLUE   = "\033[94m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

PASS = f"{GREEN}PASS{RESET}"
FAIL = f"{RED}FAIL{RESET}"
WARN = f"{YELLOW}WARN{RESET}"


def print_header(title):
    print(f"\n{BOLD}{BLUE}{'='*60}{RESET}")
    print(f"{BOLD}{BLUE}  {title}{RESET}")
    print(f"{BOLD}{BLUE}{'='*60}{RESET}")


def print_finding(resource, check, status, detail=""):
    status_str = PASS if status == "PASS" else (WARN if status == "WARN" else FAIL)
    detail_str = f"  → {detail}" if detail else ""
    print(f"  [{status_str}] {resource} | {check}{detail_str}")


# ── S3 AUDIT ─────────────────────────────────────────────────────────────────
def audit_s3(session, findings):
    print_header("S3 Bucket Encryption Audit")
    s3 = session.client('s3')

    try:
        buckets = s3.list_buckets().get('Buckets', [])
    except Exception as e:
        print(f"  {RED}ERROR: Could not list S3 buckets: {e}{RESET}")
        return

    if not buckets:
        print("  No S3 buckets found in this account.")
        return

    for bucket in buckets:
        name = bucket['Name']
        result = {"resource": name, "type": "S3", "checks": []}

        # Check 1: Server-side encryption
        try:
            enc = s3.get_bucket_encryption(Bucket=name)
            rules = enc['ServerSideEncryptionConfiguration']['Rules']
            algo = rules[0]['ApplyServerSideEncryptionByDefault']['SSEAlgorithm']
            status = "PASS"
            detail = f"SSE enabled ({algo})"
            print_finding(name, "SSE Encryption", status, detail)
            result["checks"].append({"check": "SSE Encryption", "status": status, "detail": detail})
        except s3.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'ServerSideEncryptionConfigurationNotFoundError':
                status = "FAIL"
                detail = "No server-side encryption configured"
                print_finding(name, "SSE Encryption", status, detail)
                result["checks"].append({"check": "SSE Encryption", "status": status, "detail": detail})
            else:
                status = "WARN"
                detail = f"Could not retrieve: {e}"
                print_finding(name, "SSE Encryption", status, detail)
                result["checks"].append({"check": "SSE Encryption", "status": status, "detail": detail})

        # Check 2: Public access block
        try:
            pab = s3.get_public_access_block(Bucket=name)['PublicAccessBlockConfiguration']
            all_blocked = all([
                pab.get('BlockPublicAcls', False),
                pab.get('BlockPublicPolicy', False),
                pab.get('IgnorePublicAcls', False),
                pab.get('RestrictPublicBuckets', False)
            ])
            status = "PASS" if all_blocked else "FAIL"
            detail = "All 4 public access settings blocked" if all_blocked else f"Gaps: {pab}"
            print_finding(name, "Public Access Block", status, detail)
            result["checks"].append({"check": "Public Access Block", "status": status, "detail": detail})
        except Exception as e:
            status = "WARN"
            detail = f"Could not retrieve: {e}"
            print_finding(name, "Public Access Block", status, detail)
            result["checks"].append({"check": "Public Access Block", "status": status, "detail": detail})

        # Check 3: TLS enforcement via bucket policy
        try:
            policy_str = s3.get_bucket_policy(Bucket=name)['Policy']
            policy = json.loads(policy_str)
            tls_enforced = False
            for stmt in policy.get('Statement', []):
                cond = stmt.get('Condition', {})
                if cond.get('Bool', {}).get('aws:SecureTransport') == 'false' and stmt.get('Effect') == 'Deny':
                    tls_enforced = True
                    break
            status = "PASS" if tls_enforced else "FAIL"
            detail = "Bucket policy denies non-TLS requests" if tls_enforced else "No TLS-enforce Deny policy found"
            print_finding(name, "TLS Enforcement", status, detail)
            result["checks"].append({"check": "TLS Enforcement", "status": status, "detail": detail})
        except s3.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchBucketPolicy':
                status = "FAIL"
                detail = "No bucket policy — TLS not enforced"
                print_finding(name, "TLS Enforcement", status, detail)
                result["checks"].append({"check": "TLS Enforcement", "status": status, "detail": detail})
            else:
                status = "WARN"
                detail = f"Could not retrieve policy: {e}"
                print_finding(name, "TLS Enforcement", status, detail)
                result["checks"].append({"check": "TLS Enforcement", "status": status, "detail": detail})

        findings.append(result)


# ── EBS AUDIT ─────────────────────────────────────────────────────────────────
def audit_ebs(session, findings):
    print_header("EBS Volume Encryption Audit")
    ec2 = session.client('ec2')

    # Check 1: Account-level encryption by default (CIS 2.2.1)
    try:
        default_enc = ec2.get_ebs_encryption_by_default()
        enabled = default_enc['EbsEncryptionByDefault']
        status = "PASS" if enabled else "FAIL"
        detail = "EBS encryption by default is ENABLED" if enabled else "EBS encryption by default is DISABLED — new volumes may be unencrypted"
        print_finding("Account Default", "EBS Encryption By Default", status, detail)
        findings.append({
            "resource": "Account Default",
            "type": "EBS_DEFAULT",
            "checks": [{"check": "EBS Encryption By Default", "status": status, "detail": detail}]
        })
    except Exception as e:
        print(f"  {WARN} Could not check EBS default encryption: {e}")

    # Check 2: Per-volume encryption
    try:
        paginator = ec2.get_paginator('describe_volumes')
        volumes = []
        for page in paginator.paginate():
            volumes.extend(page['Volumes'])
    except Exception as e:
        print(f"  {RED}ERROR: Could not list EBS volumes: {e}{RESET}")
        return

    if not volumes:
        print("  No EBS volumes found.")
        return

    for vol in volumes:
        vol_id = vol['VolumeId']
        encrypted = vol.get('Encrypted', False)
        vol_type = vol.get('VolumeType', 'unknown')
        size_gb = vol.get('Size', '?')
        kms_key = vol.get('KmsKeyId', 'SSE-S3 (AWS managed)')
        state = vol.get('State', 'unknown')

        # Tag name if available
        tags = {t['Key']: t['Value'] for t in vol.get('Tags', [])}
        display_name = tags.get('Name', vol_id)

        status = "PASS" if encrypted else "FAIL"
        detail = f"Encrypted | Type: {vol_type} | Size: {size_gb}GB | Key: {kms_key}" if encrypted else f"NOT encrypted | Type: {vol_type} | Size: {size_gb}GB | State: {state}"
        print_finding(display_name, "Volume Encryption", status, detail)

        findings.append({
            "resource": vol_id,
            "name": display_name,
            "type": "EBS",
            "checks": [{"check": "Volume Encryption", "status": status, "detail": detail}]
        })


# ── RDS AUDIT ─────────────────────────────────────────────────────────────────
def audit_rds(session, findings):
    print_header("RDS Instance Encryption Audit")
    rds = session.client('rds')

    try:
        paginator = rds.get_paginator('describe_db_instances')
        instances = []
        for page in paginator.paginate():
            instances.extend(page['DBInstances'])
    except Exception as e:
        print(f"  {RED}ERROR: Could not list RDS instances: {e}{RESET}")
        return

    if not instances:
        print("  No RDS instances found.")
        return

    for db in instances:
        db_id = db['DBInstanceIdentifier']
        engine = db.get('Engine', 'unknown')
        result = {"resource": db_id, "type": "RDS", "engine": engine, "checks": []}

        # Check 1: Storage encryption
        encrypted = db.get('StorageEncrypted', False)
        kms_key = db.get('KmsKeyId', 'AWS managed')
        status = "PASS" if encrypted else "FAIL"
        detail = f"Storage encrypted | Engine: {engine} | Key: {kms_key}" if encrypted else f"Storage NOT encrypted | Engine: {engine}"
        print_finding(db_id, "Storage Encryption", status, detail)
        result["checks"].append({"check": "Storage Encryption", "status": status, "detail": detail})

        # Check 2: In-transit SSL (parameter group check)
        try:
            pg_name = db.get('DBParameterGroups', [{}])[0].get('DBParameterGroupName', '')
            params = rds.describe_db_parameters(DBParameterGroupName=pg_name, Source='user')
            ssl_params = {p['ParameterName']: p.get('ParameterValue') for p in params['Parameters']
                         if 'ssl' in p['ParameterName'].lower() or 'tls' in p['ParameterName'].lower()}

            # Engine-specific SSL check
            if engine in ('mysql', 'mariadb'):
                ssl_val = ssl_params.get('require_secure_transport', 'OFF')
                ssl_on = ssl_val == 'ON'
            elif engine == 'postgres':
                ssl_val = ssl_params.get('ssl', '0')
                ssl_on = ssl_val == '1'
            else:
                ssl_on = None

            if ssl_on is None:
                status = "WARN"
                detail = f"SSL check not implemented for engine: {engine}"
            else:
                status = "PASS" if ssl_on else "FAIL"
                detail = f"SSL/TLS in transit ENABLED" if ssl_on else "SSL/TLS in transit NOT enforced — require_secure_transport=OFF"

            print_finding(db_id, "In-Transit SSL", status, detail)
            result["checks"].append({"check": "In-Transit SSL", "status": status, "detail": detail})

        except Exception as e:
            status = "WARN"
            detail = f"Could not check SSL parameter: {e}"
            print_finding(db_id, "In-Transit SSL", status, detail)
            result["checks"].append({"check": "In-Transit SSL", "status": status, "detail": detail})

        findings.append(result)


# ── SUMMARY ───────────────────────────────────────────────────────────────────
def print_summary(findings):
    print_header("Encryption Audit Summary")

    total = 0
    passed = 0
    failed = 0
    warned = 0

    fail_list = []

    for f in findings:
        for check in f.get('checks', []):
            total += 1
            s = check['status']
            if s == "PASS":
                passed += 1
            elif s == "FAIL":
                failed += 1
                fail_list.append(f"  {RED}✗{RESET} [{f['type']}] {f['resource']} — {check['check']}: {check['detail']}")
            else:
                warned += 1

    score = int((passed / total) * 100) if total > 0 else 0
    color = GREEN if score >= 80 else (YELLOW if score >= 50 else RED)

    print(f"\n  {BOLD}Encryption Compliance Score: {color}{score}%{RESET}")
    print(f"  Total Checks : {total}")
    print(f"  {GREEN}Passed{RESET}       : {passed}")
    print(f"  {RED}Failed{RESET}       : {failed}")
    print(f"  {YELLOW}Warnings{RESET}     : {warned}")

    if fail_list:
        print(f"\n  {BOLD}Failing Controls:{RESET}")
        for item in fail_list:
            print(item)

    print(f"\n  NIST Controls: SC-28 (Encryption at Rest), SC-8 (Transmission Confidentiality)")
    print(f"  CIS Controls : 2.1.1 (S3), 2.2.1 (EBS), 2.3.1 (RDS)")
    print()


# ── MAIN ──────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="AWS Encryption Evidence Auditor")
    parser.add_argument('--region', default=None, help="AWS region (default: uses ~/.aws/config)")
    parser.add_argument('--output', default=None, help="Save findings to JSON file")
    parser.add_argument('--profile', default=None, help="AWS profile name")
    args = parser.parse_args()

    print(f"\n{BOLD}AWS Encryption Evidence Auditor{RESET}")
    print(f"Run Date : {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"Region   : {args.region or 'default (from AWS config)'}")
    print(f"Profile  : {args.profile or 'default'}")

    try:
        session = boto3.Session(region_name=args.region, profile_name=args.profile)
        # Quick credential check
        sts = session.client('sts')
        identity = sts.get_caller_identity()
        print(f"Account  : {identity['Account']}")
        print(f"Identity : {identity['Arn']}")
    except Exception as e:
        print(f"\n{RED}ERROR: Could not authenticate to AWS: {e}{RESET}")
        print("Make sure AWS credentials are configured (aws configure or IAM role).")
        sys.exit(1)

    findings = []
    audit_s3(session, findings)
    audit_ebs(session, findings)
    audit_rds(session, findings)
    print_summary(findings)

    if args.output:
        report = {
            "run_date": datetime.utcnow().isoformat(),
            "account": identity['Account'],
            "identity": identity['Arn'],
            "region": args.region or "default",
            "findings": findings
        }
        with open(args.output, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"  Report saved to: {args.output}\n")


if __name__ == '__main__':
    main()
