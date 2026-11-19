#!/usr/bin/env python3
"""Live demo of the incident scenario: 'S3 bucket with patient documents made public by mistake'.
ONLY touches your own demo bucket (clinic-docs-<account>), which holds FAKE files.

  python demo_incident.py attempt   # 1. preventive control: Block Public Access REFUSES a public policy
  python demo_incident.py cause     # 2. simulate the admin mistake (turns protection OFF, makes bucket public)
  python demo_incident.py status    #    check from the internet's point of view (anonymous HTTP request)
  python demo_incident.py contain   # 3. response: protection back ON, public policy removed
Every step is written with a UTC time to incident_timeline.txt (evidence for the report).
"""
import datetime
import json
import sys
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from config import BPA_ALL, REGION, SAMPLE_FILES, client, names, tls_only_policy

TIMELINE = "incident_timeline.txt"
KEY = next(iter(SAMPLE_FILES))


def log(msg):
    line = f"{datetime.datetime.now(datetime.timezone.utc):%Y-%m-%d %H:%M:%S} UTC | {msg}"
    print(line)
    with open(TIMELINE, "a") as f:
        f.write(line + "\n")


def http_status(bucket):
    url = f"https://{bucket}.s3.{REGION}.amazonaws.com/{KEY}"
    try:
        return urllib.request.urlopen(url, timeout=10).status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return f"error ({e.__class__.__name__})"


def public_policy(bucket):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "PublicRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*"}]})


def attempt(bucket):
    log(f"TEST  trying to attach a PUBLIC policy to {bucket} while Block Public Access is ON")
    try:
        client("s3").put_bucket_policy(Bucket=bucket, Policy=public_policy(bucket))
        log("RESULT  policy accepted: protection is NOT working! Run audit.py")
    except ClientError as e:
        log(f"RESULT  REFUSED by AWS ({e.response['Error']['Code']}): preventive control works")


def cause(bucket):
    if input(f"This makes FAKE data in {bucket} public. Type YES to continue: ") != "YES":
        return
    s3 = client("s3")
    log("ACTION  admin removes Block Public Access (simulated mistake)")
    s3.delete_public_access_block(Bucket=bucket)
    try:
        s3.put_bucket_policy(Bucket=bucket, Policy=public_policy(bucket))
    except ClientError as e:
        sys.exit(f"Could not make it public ({e.response['Error']['Code']}). If account-level Block Public Access "
                 "is on, disable it for the demo in S3 > Block Public Access settings for this account.")
    log("ACTION  public read policy attached: bucket is now PUBLIC")
    log(f"CHECK   anonymous request returns HTTP {http_status(bucket)}")
    log("NEXT    wait for the CloudWatch alarm and the SNS email; look at the CloudTrail event")


def status(bucket):
    s3 = client("s3")
    try:
        cfg = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError:
        cfg = "NOT SET"
    log(f"STATUS  Block Public Access: {cfg} | anonymous request: HTTP {http_status(bucket)}")


def contain(bucket):
    s3 = client("s3")
    log("RESPONSE  re-enabling Block Public Access")
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=BPA_ALL)
    log("RESPONSE  replacing public policy with the HTTPS-only policy")
    s3.put_bucket_policy(Bucket=bucket, Policy=tls_only_policy(bucket))
    log(f"VERIFY  anonymous request now returns HTTP {http_status(bucket)} (403 = contained)")
    log("FOLLOW-UP  preserve CloudTrail logs, identify the actor, rotate credentials, write lessons learned")


if __name__ == "__main__":
    cmds = {"attempt": attempt, "cause": cause, "status": status, "contain": contain}
    if len(sys.argv) != 2 or sys.argv[1] not in cmds:
        sys.exit(__doc__)
    cmds[sys.argv[1]](names()["docs_bucket"])
