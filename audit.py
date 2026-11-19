#!/usr/bin/env python3
"""Compliance + misconfiguration audit (our substitute for AWS Config / Security Hub).
Checks S3, Security Groups, EBS, CloudTrail, root MFA. Prints a report, writes audit_report.json,
optionally sends an SNS alert. Exit code 1 if anything HIGH is found.

Usage:  python audit.py            # only resources with our prefix
        python audit.py --all      # every bucket / SG in the account
        python audit.py --alert    # also publish findings to the SNS topic
"""
import argparse
import datetime
import json
import sys

from botocore.exceptions import ClientError

from config import PREFIX, REGION, client, names

findings = []


def add(sev, resource, issue, fix):
    findings.append({"severity": sev, "resource": resource, "issue": issue, "fix": fix})


def code(e):
    return e.response["Error"]["Code"]


def check_s3(only_prefix):
    s3 = client("s3")
    for b in s3.list_buckets()["Buckets"]:
        name = b["Name"]
        if only_prefix and not name.startswith(PREFIX + "-"):
            continue
        try:
            cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if not all(cfg.values()):
                add("HIGH", f"s3://{name}", "Block Public Access is only partly enabled",
                    "Enable all four Block Public Access settings")
        except ClientError as e:
            if code(e) == "NoSuchPublicAccessBlockConfiguration":
                add("HIGH", f"s3://{name}", "Block Public Access is OFF", "Enable all four Block Public Access settings")
        try:
            if s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]:
                add("HIGH", f"s3://{name}", "Bucket policy makes the bucket PUBLIC", "Remove the public statement")
        except ClientError:
            pass
        if s3.get_bucket_versioning(Bucket=name).get("Status") != "Enabled":
            add("MEDIUM", f"s3://{name}", "Versioning is off", "Enable versioning")
        try:
            s3.get_bucket_encryption(Bucket=name)
        except ClientError:
            add("MEDIUM", f"s3://{name}", "No default encryption", "Enable SSE-KMS or SSE-S3")


def check_security_groups(only_prefix):
    ec2 = client("ec2")
    risky = {22: "SSH", 3389: "RDP", 5432: "PostgreSQL", 3306: "MySQL", 1433: "MSSQL"}
    for sg in ec2.describe_security_groups()["SecurityGroups"]:
        if only_prefix and not sg["GroupName"].startswith(PREFIX + "-"):
            continue
        for perm in sg["IpPermissions"]:
            world = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
            if not world:
                continue
            lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
            if perm["IpProtocol"] == "-1":
                add("HIGH", sg["GroupId"], f"{sg['GroupName']}: ALL traffic open to the internet", "Restrict the rule")
            for port, label in risky.items():
                if lo <= port <= hi:
                    add("HIGH", sg["GroupId"], f"{sg['GroupName']}: {label} ({port}) open to 0.0.0.0/0",
                        "Allow only the VPN / web security group")


def check_ebs(only_prefix):
    ec2 = client("ec2")
    flt = [{"Name": "tag:Project", "Values": [PREFIX]}] if only_prefix else []
    for v in ec2.describe_volumes(Filters=flt)["Volumes"]:
        if not v["Encrypted"]:
            add("MEDIUM", v["VolumeId"], "EBS volume is not encrypted", "Recreate it encrypted")


def check_trail():
    ct = client("cloudtrail")
    trails = ct.describe_trails()["trailList"]
    if not trails:
        add("HIGH", "cloudtrail", "No CloudTrail trail exists", "Create a trail")
    for t in trails:
        if not ct.get_trail_status(Name=t["TrailARN"]).get("IsLogging"):
            add("HIGH", t["Name"], "Trail is not logging", "Start logging")
        if not t.get("LogFileValidationEnabled"):
            add("LOW", t["Name"], "Log file validation is off", "Enable log file validation")


def check_root_mfa():
    try:
        if not client("iam").get_account_summary()["SummaryMap"].get("AccountMFAEnabled"):
            add("MEDIUM", "root account", "Root account has no MFA", "Enable MFA on the root user")
    except ClientError:
        pass   # not allowed in Learner Lab: mention it in the report instead


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--alert", action="store_true")
    a = ap.parse_args()
    only = not a.all
    for fn in (lambda: check_s3(only), lambda: check_security_groups(only), lambda: check_ebs(only),
               check_trail, check_root_mfa):
        try:
            fn()
        except ClientError as e:
            print(f"(skipped one check: {code(e)})")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"\nClinic audit - {stamp} - region {REGION}\n" + "-" * 78)
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    for f in sorted(findings, key=lambda x: order[x["severity"]]):
        print(f"[{f['severity']:<6}] {f['resource']}: {f['issue']}\n          fix: {f['fix']}")
    if not findings:
        print("No findings. All checked controls are in place.")
    print("-" * 78 + f"\n{len(findings)} finding(s), {sum(f['severity'] == 'HIGH' for f in findings)} HIGH")
    json.dump({"time": stamp, "region": REGION, "findings": findings}, open("audit_report.json", "w"), indent=2)
    if a.alert and findings:
        n = names()
        sns = client("sns")
        arn = sns.create_topic(Name=n["topic"])["TopicArn"]
        body = "\n".join(f"[{f['severity']}] {f['resource']}: {f['issue']}" for f in findings)
        sns.publish(TopicArn=arn, Subject=f"[{PREFIX}] audit: {len(findings)} finding(s)", Message=body[:200000])
        print("Alert sent to SNS.")
    sys.exit(1 if any(f["severity"] == "HIGH" for f in findings) else 0)


if __name__ == "__main__":
    main()
