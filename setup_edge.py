#!/usr/bin/env python3
"""Step 3 - edge protection: AWS WAF web ACL (managed rules + rate limit) and a CloudFront distribution
in front of the web EC2. Users connect over HTTPS to CloudFront; CloudFront talks HTTP to the EC2,
whose security group only accepts the CloudFront prefix list.

If WAF or CloudFront is blocked in your Lab, the script says so: use configs/modsecurity_fallback.sh instead.
Usage:  python setup_edge.py
"""
import json
import sys
import time

from botocore.exceptions import ClientError

from config import PREFIX, client

CACHE_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"     # AWS managed: CachingDisabled
ALL_VIEWER = "216adef6-5c7f-47e4-b989-5492eafa07d3"         # AWS managed: AllViewer (forwards headers/cookies)


def vis(name):
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name}


def managed(name, priority):
    return {"Name": name, "Priority": priority, "OverrideAction": {"None": {}},
            "Statement": {"ManagedRuleGroupStatement": {"VendorName": "AWS", "Name": name}},
            "VisibilityConfig": vis(name)}


def create_waf():
    waf = client("wafv2", region="us-east-1")          # CLOUDFRONT-scope WAF always lives in us-east-1
    name = f"{PREFIX}-web-acl"
    for acl in waf.list_web_acls(Scope="CLOUDFRONT")["WebACLs"]:
        if acl["Name"] == name:
            print(f"   [ok] web ACL already exists")
            return acl["ARN"]
    rules = [managed("AWSManagedRulesCommonRuleSet", 1),
             managed("AWSManagedRulesKnownBadInputsRuleSet", 2),
             {"Name": "RateLimitPerIP", "Priority": 3, "Action": {"Block": {}},
              "Statement": {"RateBasedStatement": {"Limit": 300, "AggregateKeyType": "IP"}},
              "VisibilityConfig": vis("RateLimitPerIP")}]
    r = waf.create_web_acl(Name=name, Scope="CLOUDFRONT", DefaultAction={"Allow": {}}, Rules=rules,
                           VisibilityConfig=vis(name), Description="Clinic portal protection",
                           Tags=[{"Key": "Project", "Value": PREFIX}])
    print("   [ok] web ACL created: common rules, known-bad-inputs rules, 300 requests / 5 min per IP")
    return r["Summary"]["ARN"]


def create_distribution(origin_dns, acl_arn):
    cf = client("cloudfront", region="us-east-1")
    cfg = {
        "CallerReference": f"{PREFIX}-{int(time.time())}",
        "Comment": f"{PREFIX} portal",
        "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "web-ec2", "DomainName": origin_dns,
            "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "http-only"}}]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "web-ec2", "ViewerProtocolPolicy": "redirect-to-https",
            "AllowedMethods": {"Quantity": 7, "Items": ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"],
                               "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
            "CachePolicyId": CACHE_DISABLED, "OriginRequestPolicyId": ALL_VIEWER},
        "ViewerCertificate": {"CloudFrontDefaultCertificate": True, "MinimumProtocolVersion": "TLSv1.2_2021"},
        "WebACLId": acl_arn,
    }
    d = cf.create_distribution(DistributionConfig=cfg)["Distribution"]
    print(f"   [ok] distribution {d['Id']} created (takes ~5-10 min to deploy)")
    return d["DomainName"]


def main():
    try:
        st = json.load(open("infra_state.json"))
    except FileNotFoundError:
        sys.exit("Run setup_infra.py first (infra_state.json not found).")
    origin = st.get("web_public_dns") or st.get("eip")
    if not origin:
        sys.exit("No public DNS for the web instance in infra_state.json.")
    print("== AWS WAF")
    try:
        acl = create_waf()
    except ClientError as e:
        sys.exit(f"WAF blocked in this account ({e.response['Error']['Code']}). Use configs/modsecurity_fallback.sh "
                 "and document it as the substitute.")
    print("== CloudFront")
    try:
        dom = create_distribution(origin, acl)
    except ClientError as e:
        sys.exit(f"CloudFront blocked ({e.response['Error']['Code']}): {e.response['Error']['Message']}")
    print(f"\nPortal URL (when deployed): https://{dom}")
    print("WAF test:  curl -i \"https://%s/?q=<script>alert(1)</script>\"   -> expect HTTP 403 from WAF" % dom)


if __name__ == "__main__":
    main()
