"""Shared settings for all scripts. Override with environment variables:
   AWS_REGION (default us-east-1), CLINIC_PREFIX (default 'clinic'), ALERT_EMAIL."""
import json
import os

import boto3

REGION = os.environ.get("AWS_REGION", os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
PREFIX = os.environ.get("CLINIC_PREFIX", "clinic")
ALERT_EMAIL = os.environ.get("ALERT_EMAIL", "")

SAMPLE_FILES = {
    "patients/p001_lab_result.txt": "FAKE DATA - Patient P001 - blood test results (demo only)\n",
    "patients/p002_prescription.txt": "FAKE DATA - Patient P002 - prescription (demo only)\n",
    "patients/p003_scan_report.txt": "FAKE DATA - Patient P003 - scan report (demo only)\n",
}


def client(name, region=None):
    return boto3.client(name, region_name=region or REGION)


def account_id():
    return client("sts").get_caller_identity()["Account"]


def names():
    a = account_id()
    return {
        "account": a,
        "docs_bucket": f"{PREFIX}-docs-{a}",
        "backup_bucket": f"{PREFIX}-backup-{a}",
        "trail_bucket": f"{PREFIX}-trail-{a}",
        "trail": f"{PREFIX}-trail",
        "topic": f"{PREFIX}-alerts",
        "trail_log_group": f"/aws/cloudtrail/{PREFIX}",
        "app_log_group": f"/{PREFIX}/app-auth",
        "kms_alias": f"alias/{PREFIX}-key",
    }


def tls_only_policy(bucket, extra_statements=None):
    """Bucket policy that refuses any non-HTTPS request (encryption in transit).
    A Deny statement is not 'public', so Block Public Access accepts it."""
    stmts = [{
        "Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*",
        "Action": "s3:*",
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }]
    stmts += extra_statements or []
    return json.dumps({"Version": "2012-10-17", "Statement": stmts})


BPA_ALL = {k: True for k in ("BlockPublicAcls", "IgnorePublicAcls",
                             "BlockPublicPolicy", "RestrictPublicBuckets")}
