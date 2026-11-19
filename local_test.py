#!/usr/bin/env python3
"""Runs the AWS scripts against a MOCK AWS (moto) so you can check they work BEFORE you have the Lab.
Nothing here touches a real account.   Usage:  python local_test.py
Uses a temp folder, so it won't create files next to your scripts."""
import os
import sys
import tempfile

os.environ.update(AWS_ACCESS_KEY_ID="test", AWS_SECRET_ACCESS_KEY="test", AWS_DEFAULT_REGION="us-east-1",
                  AWS_REGION="us-east-1")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(tempfile.mkdtemp())

import boto3
from moto import mock_aws

import audit
import backup
import config
import demo_incident
import setup_infra
import setup_security


def _mock_friendly_policy(bucket, extra_statements=None):
    """moto's fake requests are plain HTTP, so the real HTTPS-only policy would block them.
    In real AWS the scripts use HTTPS and the real policy (config.tls_only_policy) applies."""
    import json
    stmts = [{"Sid": "Placeholder", "Effect": "Deny", "Principal": {"AWS": "arn:aws:iam::000000000000:root"},
              "Action": "s3:DeleteBucket", "Resource": f"arn:aws:s3:::{bucket}"}] + (extra_statements or [])
    return json.dumps({"Version": "2012-10-17", "Statement": stmts})


for _m in (setup_security, demo_incident):
    _m.tls_only_policy = _mock_friendly_policy


def banner(t):
    print(f"\n{'#' * 70}\n# {t}\n{'#' * 70}")


@mock_aws
def run():
    sys.argv = ["setup_security.py", "--email", "demo@example.com"]
    banner("setup_security.py"); setup_security.main()

    iam = boto3.client("iam")
    iam.create_instance_profile(InstanceProfileName="LabInstanceProfile")
    banner("setup_infra.py"); setup_infra.build("203.0.113.7/32", "LabInstanceProfile")

    banner("audit.py (should be clean)")
    audit.findings.clear(); audit.check_s3(True); audit.check_security_groups(True); audit.check_ebs(True)
    print("findings:", audit.findings or "none")

    banner("backup.py")
    sys.argv = ["backup.py", "--keep-days", "7"]; backup.main()

    banner("demo_incident.py (attempt -> cause -> audit -> contain)")
    demo_incident.http_status = lambda b: "mocked"      # no real internet in the test
    n = config.names(); b = n["docs_bucket"]
    demo_incident.attempt(b)
    s3 = boto3.client("s3")
    s3.delete_public_access_block(Bucket=b)
    s3.put_bucket_policy(Bucket=b, Policy=demo_incident.public_policy(b))
    audit.findings.clear(); audit.check_s3(True)
    print("audit after incident:", [f["issue"] for f in audit.findings])
    assert any("Block Public Access is OFF" in f["issue"] for f in audit.findings), "audit missed the incident"
    demo_incident.contain(b)
    audit.findings.clear(); audit.check_s3(True)
    assert not audit.findings, audit.findings
    print("audit after containment: clean")

    banner("MFA login (Flask test client)")
    import mfa_login, pyotp
    from flask import Flask
    mfa_login.USERS_FILE, mfa_login.AUTH_LOG = "users.json", "auth.log"
    mfa_login.create_user("alice", "doctor", "a-long-password-1")
    mfa_login.create_user("bob", "clinic_admin", "another-long-pw-2")
    app = mfa_login.demo_app(); app.testing = True
    secret = mfa_login.load_users()["alice"]["totp_secret"]

    def login(c, user, pw, code):
        r = c.get("/login"); tok = r.get_data(as_text=True).split('name="csrf" value="')[1].split('"')[0]
        c.post("/login", data={"username": user, "password": pw, "csrf": tok})
        r = c.get("/login/totp"); tok = r.get_data(as_text=True).split('name="csrf" value="')[1].split('"')[0]
        return c.post("/login/totp", data={"code": code, "csrf": tok})

    c = app.test_client()
    assert c.get("/records").status_code == 302, "unauthenticated user must be redirected"
    login(c, "alice", "a-long-password-1", "000000")
    assert c.get("/records").status_code == 302, "wrong MFA code must not log in"
    login(c, "alice", "a-long-password-1", pyotp.TOTP(secret).now())
    assert c.get("/records").status_code == 200, "doctor should see records"
    assert c.get("/accounts").status_code == 403, "doctor must NOT see accounts"
    c2 = app.test_client()
    login(c2, "bob", "another-long-pw-2", pyotp.TOTP(mfa_login.load_users()["bob"]["totp_secret"]).now())
    assert c2.get("/accounts").status_code == 200 and c2.get("/records").status_code == 403
    print("MFA + role checks passed. auth.log:\n" + open("auth.log").read())


if __name__ == "__main__":
    run()
    print("\nALL LOCAL TESTS PASSED")
