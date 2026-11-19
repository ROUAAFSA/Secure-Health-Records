#!/usr/bin/env python3
"""Step 2 - network + servers: VPC with a public and a private subnet, security groups,
web EC2 (public subnet, Elastic IP) and database EC2 (private subnet, no public IP).
All EBS volumes are encrypted. Uses the Learner Lab instance profile (you cannot create IAM roles).

Usage:
   python setup_infra.py --admin-cidr 203.0.113.7/32     # SSH allowed ONLY from your IP, for setup
   python setup_infra.py --revoke-ssh                    # later: close SSH completely (admin uses VPN)
"""
import argparse
import json
import os
import sys

from botocore.exceptions import ClientError

from config import PREFIX, REGION, client

STATE = "infra_state.json"


def tag_spec(rtype, name):
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": f"{PREFIX}-{name}"},
                                              {"Key": "Project", "Value": PREFIX}]}]


def latest_ami():
    try:
        return client("ssm").get_parameter(
            Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")["Parameter"]["Value"]
    except Exception:
        imgs = client("ec2").describe_images(Owners=["amazon"], Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023*-x86_64"]},
            {"Name": "state", "Values": ["available"]}])["Images"]
        return sorted(imgs, key=lambda i: i["CreationDate"])[-1]["ImageId"]


def kms_key_for_ebs():
    try:
        for a in client("kms").list_aliases()["Aliases"]:
            if a["AliasName"] == f"alias/{PREFIX}-key":
                return a["AliasName"]
    except ClientError:
        pass
    return None   # default aws/ebs key still encrypts


def make_key_pair(ec2):
    name, path = f"{PREFIX}-key", f"{PREFIX}-key.pem"
    try:
        material = ec2.create_key_pair(KeyName=name, TagSpecifications=tag_spec("key-pair", "key"))["KeyMaterial"]
        with open(path, "w") as f:
            f.write(material)
        os.chmod(path, 0o600)
        print(f"   [ok] key pair saved to ./{path}  (keep it private, never commit it)")
    except ClientError as e:
        if e.response["Error"]["Code"] != "InvalidKeyPair.Duplicate":
            raise
        print(f"   [ok] key pair {name} already exists (reusing ./{path})")
    return name


def build(admin_cidr, profile):
    ec2 = client("ec2")
    st = {}
    print("== Network")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16", TagSpecifications=tag_spec("vpc", "vpc"))["Vpc"]["VpcId"]
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    az = ec2.describe_availability_zones()["AvailabilityZones"][0]["ZoneName"]
    pub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24", AvailabilityZone=az,
                            TagSpecifications=tag_spec("subnet", "public"))["Subnet"]["SubnetId"]
    priv = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.2.0/24", AvailabilityZone=az,
                             TagSpecifications=tag_spec("subnet", "private"))["Subnet"]["SubnetId"]
    ec2.modify_subnet_attribute(SubnetId=pub, MapPublicIpOnLaunch={"Value": True})
    igw = ec2.create_internet_gateway(TagSpecifications=tag_spec("internet-gateway", "igw"))["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    rt_pub = ec2.create_route_table(VpcId=vpc, TagSpecifications=tag_spec("route-table", "public-rt"))["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rt_pub, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    ec2.associate_route_table(RouteTableId=rt_pub, SubnetId=pub)
    rt_priv = ec2.create_route_table(VpcId=vpc, TagSpecifications=tag_spec("route-table", "private-rt"))["RouteTable"]["RouteTableId"]
    ec2.associate_route_table(RouteTableId=rt_priv, SubnetId=priv)
    try:   # lets the private DB host reach OS package repos (hosted on S3) without a NAT gateway
        ec2.create_vpc_endpoint(VpcId=vpc, ServiceName=f"com.amazonaws.{REGION}.s3",
                                RouteTableIds=[rt_priv], VpcEndpointType="Gateway")
    except ClientError as e:
        print(f"   [!!] S3 gateway endpoint not created ({e.response['Error']['Code']})")
    print(f"   [ok] VPC {vpc}, public subnet {pub}, private subnet {priv} (no internet route)")
    st.update(vpc=vpc, public_subnet=pub, private_subnet=priv)

    print("== Security groups")
    web_sg = ec2.create_security_group(GroupName=f"{PREFIX}-web-sg", VpcId=vpc,
                                       Description="Clinic web: HTTP from CloudFront only",
                                       TagSpecifications=tag_spec("security-group", "web-sg"))["GroupId"]
    perms = [{"IpProtocol": "udp", "FromPort": 51820, "ToPort": 51820,
              "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "WireGuard VPN"}]}]
    try:
        pl = ec2.describe_managed_prefix_lists(Filters=[{
            "Name": "prefix-list-name", "Values": ["com.amazonaws.global.cloudfront.origin-facing"]}])["PrefixLists"][0]["PrefixListId"]
        perms.append({"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                      "PrefixListIds": [{"PrefixListId": pl, "Description": "CloudFront only"}]})
        print("   [ok] port 80 allowed from the CloudFront prefix list only")
    except Exception:
        perms.append({"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                      "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "TEMPORARY - tighten to CloudFront"}]})
        print("   [!!] CloudFront prefix list not found: port 80 open to the world (tighten it later)")
    if admin_cidr:
        perms.append({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                      "IpRanges": [{"CidrIp": admin_cidr, "Description": "Admin SSH for setup only"}]})
    ec2.authorize_security_group_ingress(GroupId=web_sg, IpPermissions=perms)
    db_sg = ec2.create_security_group(GroupName=f"{PREFIX}-db-sg", VpcId=vpc,
                                      Description="Clinic DB: PostgreSQL from web SG only",
                                      TagSpecifications=tag_spec("security-group", "db-sg"))["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=db_sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
        "UserIdGroupPairs": [{"GroupId": web_sg, "Description": "from web tier only"}]}])
    st.update(web_sg=web_sg, db_sg=db_sg, admin_cidr=admin_cidr)
    print(f"   [ok] web-sg {web_sg}, db-sg {db_sg}")

    print("== EC2 instances (encrypted disks, IMDSv2 required)")
    key_name, ami, kms = make_key_pair(ec2), latest_ami(), kms_key_for_ebs()
    ebs = {"VolumeSize": 8, "VolumeType": "gp3", "Encrypted": True, "DeleteOnTermination": True}
    if kms:
        ebs["KmsKeyId"] = kms

    def launch(name, subnet, sg, user_data, public):
        kw = dict(ImageId=ami, InstanceType="t3.micro", KeyName=key_name, MinCount=1, MaxCount=1,
                  BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": ebs}],
                  MetadataOptions={"HttpTokens": "required"}, UserData=user_data,
                  NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [sg],
                                      "AssociatePublicIpAddress": public}],
                  TagSpecifications=tag_spec("instance", name) + tag_spec("volume", f"{name}-disk"))
        if profile:
            kw["IamInstanceProfile"] = {"Name": profile}
        return ec2.run_instances(**kw)["Instances"][0]["InstanceId"]

    web = launch("web", pub, web_sg, "#!/bin/bash\ndnf install -y python3-pip nginx git\n", True)
    db = launch("db", priv, db_sg, "#!/bin/bash\ndnf install -y postgresql15-server\n", False)
    ec2.get_waiter("instance_running").wait(InstanceIds=[web, db])
    try:
        alloc = ec2.allocate_address(Domain="vpc", TagSpecifications=tag_spec("elastic-ip", "web-eip"))
        ec2.associate_address(InstanceId=web, AllocationId=alloc["AllocationId"])
        st.update(eip=alloc["PublicIp"], eip_alloc=alloc["AllocationId"])
    except ClientError as e:
        print(f"   [!!] Elastic IP failed ({e.response['Error']['Code']}): the public IP will change on restart")
    inst = ec2.describe_instances(InstanceIds=[web, db])
    ips = {i["InstanceId"]: i for r in inst["Reservations"] for i in r["Instances"]}
    st.update(web=web, db=db, web_private_ip=ips[web].get("PrivateIpAddress"),
              db_private_ip=ips[db].get("PrivateIpAddress"),
              web_public_dns=ips[web].get("PublicDnsName"))
    print(f"   [ok] web {web} (public, EIP {st.get('eip')}), db {db} (private IP {st['db_private_ip']})")
    with open(STATE, "w") as f:
        json.dump(st, f, indent=2)
    print(f"\nSaved {STATE}. SSH: ssh -i {PREFIX}-key.pem ec2-user@{st.get('eip', '<public-ip>')}")


def revoke_ssh():
    st = json.load(open(STATE))
    if not st.get("admin_cidr"):
        print("No SSH rule was created; nothing to revoke."); return
    client("ec2").revoke_security_group_ingress(GroupId=st["web_sg"], IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": st["admin_cidr"]}]}])
    st["admin_cidr"] = ""
    json.dump(st, open(STATE, "w"), indent=2)
    print("[ok] public SSH closed. Admin access is now only through the WireGuard VPN (ssh to 10.8.0.1).")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--admin-cidr", default="", help="your public IP as x.x.x.x/32 (SSH for initial setup)")
    ap.add_argument("--revoke-ssh", action="store_true")
    ap.add_argument("--profile", default="LabInstanceProfile", help="instance profile name ('' to skip)")
    a = ap.parse_args()
    if a.revoke_ssh:
        revoke_ssh()
    else:
        if os.path.exists(STATE):
            sys.exit(f"{STATE} exists: infrastructure was already built. Delete it only if you tore everything down.")
        build(a.admin_cidr, a.profile)
