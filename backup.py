#!/usr/bin/env python3
"""Backup + retention (our substitute for AWS Backup).
 - EBS: snapshot every volume tagged Project=<prefix>
 - S3 : copy the medical-documents bucket to the backup bucket under daily/<timestamp>/
 - Retention: delete snapshots and backup copies older than --keep-days
Run nightly with cron:   0 2 * * *  cd /opt/clinic && python3 backup.py >> /var/log/clinic/backup.log 2>&1
Recovery objectives to quote in the report: RPO = 24 h (nightly), RTO = time printed below + restore time.
"""
import argparse
import datetime as dt
import time

from config import PREFIX, client, names


def snapshot_volumes(ec2):
    vols = ec2.describe_volumes(Filters=[{"Name": "tag:Project", "Values": [PREFIX]}])["Volumes"]
    for v in vols:
        s = ec2.create_snapshot(VolumeId=v["VolumeId"], Description=f"{PREFIX} nightly backup",
                                TagSpecifications=[{"ResourceType": "snapshot", "Tags": [
                                    {"Key": "Project", "Value": PREFIX}, {"Key": "Backup", "Value": f"{PREFIX}-auto"}]}])
        print(f"  snapshot {s['SnapshotId']} of {v['VolumeId']}")
    if not vols:
        print("  no volumes tagged Project=" + PREFIX)
    return len(vols)


def copy_documents(s3, n, stamp):
    count = 0
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=n["docs_bucket"]):
        for o in page.get("Contents", []):
            s3.copy_object(Bucket=n["backup_bucket"], Key=f"daily/{stamp}/{o['Key']}",
                           CopySource={"Bucket": n["docs_bucket"], "Key": o["Key"]})
            count += 1
    print(f"  copied {count} object(s) to s3://{n['backup_bucket']}/daily/{stamp}/")
    return count


def delete_prefix(s3, bucket, prefix):
    """Delete every version under a prefix (the bucket is versioned)."""
    removed = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=prefix):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            removed += len(objs)
    return removed


def apply_retention(ec2, s3, n, keep_days):
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=keep_days)
    snaps = ec2.describe_snapshots(OwnerIds=["self"], Filters=[
        {"Name": "tag:Backup", "Values": [f"{PREFIX}-auto"]}])["Snapshots"]
    old = [s for s in snaps if s["StartTime"] < cutoff]
    for s in old:
        ec2.delete_snapshot(SnapshotId=s["SnapshotId"])
    print(f"  retention {keep_days}d: deleted {len(old)} old snapshot(s)")
    resp = s3.list_objects_v2(Bucket=n["backup_bucket"], Prefix="daily/", Delimiter="/")
    gone = 0
    for cp in resp.get("CommonPrefixes", []):
        stamp = cp["Prefix"].split("/")[1]
        try:
            when = dt.datetime.strptime(stamp, "%Y%m%d-%H%M%S").replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
        if when < cutoff:
            gone += delete_prefix(s3, n["backup_bucket"], cp["Prefix"])
    print(f"  retention {keep_days}d: removed {gone} old backup object version(s)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keep-days", type=int, default=7)
    a = ap.parse_args()
    n, ec2, s3 = names(), client("ec2"), client("s3")
    t0 = time.time()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    print(f"Backup {stamp}")
    snapshot_volumes(ec2)
    copy_documents(s3, n, stamp)
    apply_retention(ec2, s3, n, a.keep_days)
    print(f"Done in {time.time() - t0:.1f}s")


if __name__ == "__main__":
    main()
