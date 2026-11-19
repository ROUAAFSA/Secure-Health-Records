#!/usr/bin/env python3
"""Step 1 - data protection + detection. Safe to re-run.

Creates: KMS key (falls back to SSE-S3 if KMS is blocked), hardened S3 buckets (docs, backup, trail),
sample FAKE patient files, SNS alert topic + email subscription, CloudTrail -> CloudWatch Logs,
metric filters, alarms and a dashboard. If CloudTrail->CloudWatch wiring is blocked in the Lab,
an EventBridge rule is created instead so the alert chain still works.

Usage:  python setup_security.py --email you@school.tn
"""
import argparse
import json

from botocore.exceptions import ClientError

from config import (BPA_ALL, PREFIX, REGION, SAMPLE_FILES, client, names,
                    tls_only_policy)

S3_EVENTS = ["PutBucketAcl", "PutBucketPolicy", "DeleteBucketPolicy",
             "PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"]


def step(m): print(f"\n== {m}")
def ok(m): print(f"   [ok] {m}")
def warn(m): print(f"   [!!] {m}")


def create_kms(n):
    kms = client("kms")
    try:
        for a in kms.list_aliases()["Aliases"]:
            if a["AliasName"] == n["kms_alias"] and a.get("TargetKeyId"):
                ok(f"KMS key already exists ({n['kms_alias']})")
                return a["TargetKeyId"]
        key = kms.create_key(Description="Clinic data encryption key",
                             Tags=[{"TagKey": "Project", "TagValue": PREFIX}])["KeyMetadata"]["KeyId"]
        kms.create_alias(AliasName=n["kms_alias"], TargetKeyId=key)
        kms.enable_key_rotation(KeyId=key)
        ok(f"KMS key created with rotation enabled ({n['kms_alias']})")
        return key
    except ClientError as e:
        warn(f"KMS blocked ({e.response['Error']['Code']}). Falling back to SSE-S3 (AES-256).")
        return None


def harden_bucket(name, key_id, policy=None):
    s3 = client("s3")
    try:
        if REGION == "us-east-1":
            s3.create_bucket(Bucket=name)
        else:
            s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": REGION})
    except ClientError as e:
        if e.response["Error"]["Code"] != "BucketAlreadyOwnedByYou":
            raise
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration=BPA_ALL)
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    sse = {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_id} if key_id else {"SSEAlgorithm": "AES256"}
    s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": sse, "BucketKeyEnabled": bool(key_id)}]})
    s3.put_bucket_policy(Bucket=name, Policy=policy or tls_only_policy(name))
    ok(f"{name}: Block Public Access ON, versioning ON, encryption "
       f"{'SSE-KMS' if key_id else 'SSE-S3'}, HTTPS-only policy")


def create_topic(n, email):
    sns = client("sns")
    arn = sns.create_topic(Name=n["topic"])["TopicArn"]
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "OwnerPublish", "Effect": "Allow", "Principal": {"AWS": "*"},
         "Action": ["SNS:Publish", "SNS:Subscribe", "SNS:GetTopicAttributes"], "Resource": arn,
         "Condition": {"StringEquals": {"AWS:SourceOwner": n["account"]}}},
        {"Sid": "EventsPublish", "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
         "Action": "SNS:Publish", "Resource": arn}]}
    sns.set_topic_attributes(TopicArn=arn, AttributeName="Policy", AttributeValue=json.dumps(policy))
    ok(f"SNS topic {n['topic']}")
    if email:
        sns.subscribe(TopicArn=arn, Protocol="email", Endpoint=email)
        ok(f"subscription sent to {email}  --> OPEN THE EMAIL AND CLICK 'Confirm subscription'")
    else:
        warn("no --email given: subscribe manually in the SNS console")
    return arn


def create_trail(n):
    """Returns True if CloudTrail -> CloudWatch Logs is wired, False if only S3 delivery works."""
    ct, logs = client("cloudtrail"), client("logs")
    acct, tb = n["account"], n["trail_bucket"]
    trail_stmts = [
        {"Sid": "AclCheck", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{tb}"},
        {"Sid": "Write", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{tb}/AWSLogs/{acct}/*",
         "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}}]
    client("s3").put_bucket_policy(Bucket=tb, Policy=tls_only_policy(tb, trail_stmts))
    try:
        logs.create_log_group(logGroupName=n["trail_log_group"])
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise
    logs.put_retention_policy(logGroupName=n["trail_log_group"], retentionInDays=30)
    lg_arn = f"arn:aws:logs:{REGION}:{acct}:log-group:{n['trail_log_group']}:*"
    role_arn = f"arn:aws:iam::{acct}:role/LabRole"   # Learner Lab: you cannot create roles, use LabRole
    args = dict(Name=n["trail"], S3BucketName=tb, IncludeGlobalServiceEvents=True,
                IsMultiRegionTrail=False, EnableLogFileValidation=True)
    wired = True
    try:
        try:
            ct.create_trail(**args, CloudWatchLogsLogGroupArn=lg_arn, CloudWatchLogsRoleArn=role_arn)
        except ClientError as e:
            if e.response["Error"]["Code"] == "TrailAlreadyExistsException":
                ct.update_trail(**args, CloudWatchLogsLogGroupArn=lg_arn, CloudWatchLogsRoleArn=role_arn)
            else:
                raise
        ok("CloudTrail -> CloudWatch Logs wired")
    except ClientError as e:
        wired = False
        warn(f"CloudTrail->CloudWatch blocked ({e.response['Error']['Code']}). "
             "Creating an S3-only trail and using an EventBridge rule for alerts instead.")
        try:
            ct.create_trail(**args)
        except ClientError as e2:
            if e2.response["Error"]["Code"] != "TrailAlreadyExistsException":
                raise
    ct.start_logging(Name=n["trail"])
    ok(f"trail '{n['trail']}' is logging (log file validation ON)")
    return wired


def metric_alarm(group, flt, pattern, metric, alarm, desc, threshold, period, topic_arn):
    logs, cw = client("logs"), client("cloudwatch")
    logs.put_metric_filter(logGroupName=group, filterName=flt, filterPattern=pattern,
                           metricTransformations=[{"metricName": metric, "metricNamespace": "ClinicSecurity",
                                                   "metricValue": "1"}])
    cw.put_metric_alarm(AlarmName=alarm, AlarmDescription=desc, Namespace="ClinicSecurity",
                        MetricName=metric, Statistic="Sum", Period=period, EvaluationPeriods=1,
                        Threshold=threshold, ComparisonOperator="GreaterThanOrEqualToThreshold",
                        TreatMissingData="notBreaching", AlarmActions=[topic_arn])
    ok(f"alarm '{alarm}' (filter '{flt}')")


def create_alarms(n, topic_arn, trail_wired):
    logs = client("logs")
    if trail_wired:
        step("CloudWatch metric filters and alarms (CloudTrail events)")
        events = " || ".join(f"($.eventName = {e})" for e in S3_EVENTS)
        metric_alarm(n["trail_log_group"], f"{PREFIX}-s3-policy-changes",
                     "{ ($.eventSource = s3.amazonaws.com) && (" + events + ") }",
                     "S3PolicyChanges", f"{PREFIX}-s3-policy-change",
                     "S3 bucket policy / public access setting changed", 1, 60, topic_arn)
        metric_alarm(n["trail_log_group"], f"{PREFIX}-failed-console-logins",
                     '{ ($.eventName = ConsoleLogin) && ($.errorMessage = "Failed authentication") }',
                     "FailedConsoleLogins", f"{PREFIX}-failed-console-logins",
                     "3+ failed AWS console logins in 5 minutes", 3, 300, topic_arn)
    else:
        ev = client("events")
        rule = f"{PREFIX}-s3-policy-change"
        ev.put_rule(Name=rule, State="ENABLED", Description="S3 public-access / policy change",
                    EventPattern=json.dumps({"source": ["aws.s3"],
                                             "detail-type": ["AWS API Call via CloudTrail"],
                                             "detail": {"eventSource": ["s3.amazonaws.com"],
                                                        "eventName": S3_EVENTS}}))
        ev.put_targets(Rule=rule, Targets=[{"Id": "sns", "Arn": topic_arn}])
        ok(f"EventBridge rule '{rule}' -> SNS (fallback detection)")
    step("Application log group (failed staff logins) + alarm")
    try:
        logs.create_log_group(logGroupName=n["app_log_group"])
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise
    logs.put_retention_policy(logGroupName=n["app_log_group"], retentionInDays=30)
    metric_alarm(n["app_log_group"], f"{PREFIX}-app-login-failures", "LOGIN_FAILED",
                 "AppLoginFailures", f"{PREFIX}-app-login-failures",
                 "5+ failed portal logins in 5 minutes (possible brute force)", 5, 300, topic_arn)


def create_dashboard():
    try:
        body = {"widgets": [{"type": "metric", "x": 0, "y": 0, "width": 12, "height": 6, "properties": {
            "metrics": [["ClinicSecurity", "S3PolicyChanges"], ["ClinicSecurity", "FailedConsoleLogins"],
                        ["ClinicSecurity", "AppLoginFailures"]],
            "period": 60, "stat": "Sum", "region": REGION, "title": "Clinic security events"}}]}
        client("cloudwatch").put_dashboard(DashboardName=f"{PREFIX}-security", DashboardBody=json.dumps(body))
        ok(f"dashboard '{PREFIX}-security'")
    except ClientError as e:
        warn(f"dashboard blocked ({e.response['Error']['Code']}) - the alarms are enough for the demo")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--email", default="", help="address for SNS alert emails")
    args = p.parse_args()
    n = names()
    print(f"Account {n['account']}  region {REGION}")
    step("KMS"); key_id = create_kms(n)
    step("S3 buckets")
    for b in (n["docs_bucket"], n["backup_bucket"], n["trail_bucket"]):
        harden_bucket(b, key_id)
    s3 = client("s3")
    for k, v in SAMPLE_FILES.items():
        s3.put_object(Bucket=n["docs_bucket"], Key=k, Body=v.encode())
    ok(f"uploaded {len(SAMPLE_FILES)} FAKE sample files to {n['docs_bucket']}")
    step("SNS"); topic = create_topic(n, args.email)
    step("CloudTrail"); wired = create_trail(n)
    create_alarms(n, topic, wired)
    step("Dashboard"); create_dashboard()
    print("\nDone. Next: confirm the SNS email, then run  python audit.py  and  python demo_incident.py attempt")
    print("Note: CloudTrail -> CloudWatch delivery can take a few minutes; alarms may take 1-5 min to fire.")


if __name__ == "__main__":
    main()
