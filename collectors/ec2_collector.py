import argparse
import json
from typing import Any

import boto3
from botocore.exceptions import ClientError


def get_instance_details(instance_id: str, region: str) -> dict[str, Any]:
    if not instance_id or not instance_id.strip():
        return {"error": "instance_id is required."}
    if not region or not region.strip():
        return {"error": "region is required."}

    ec2_client = boto3.client("ec2", region_name=region.strip())

    try:
        response = ec2_client.describe_instances(InstanceIds=[instance_id.strip()])
    except ClientError as exc:
        return {"error": str(exc)}

    reservations = response.get("Reservations", [])
    instances = [
        instance
        for reservation in reservations
        for instance in reservation.get("Instances", [])
    ]

    if not instances:
        return {"error": f"No EC2 instance found for instance_id '{instance_id.strip()}'."}

    instance = instances[0]
    placement = instance.get("Placement", {})
    launch_time = instance.get("LaunchTime")

    return {
        "instance_id": instance.get("InstanceId"),
        "state": instance.get("State", {}).get("Name"),
        "instance_type": instance.get("InstanceType"),
        "private_ip": instance.get("PrivateIpAddress"),
        "public_ip": instance.get("PublicIpAddress"),
        "vpc_id": instance.get("VpcId"),
        "subnet_id": instance.get("SubnetId"),
        "availability_zone": placement.get("AvailabilityZone"),
        "security_groups": [
            {
                "group_id": group.get("GroupId"),
                "group_name": group.get("GroupName"),
            }
            for group in instance.get("SecurityGroups", [])
        ],
        "launch_time": launch_time.isoformat() if launch_time else None,
        "tags": {
            tag.get("Key"): tag.get("Value")
            for tag in instance.get("Tags", [])
            if tag.get("Key")
        },
    }


def collect_ec2_instance_summary(region_name: str, instance_id: str) -> dict[str, Any]:
    return get_instance_details(instance_id=instance_id, region=region_name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fetch EC2 instance details.")
    parser.add_argument("instance_id", help="EC2 instance ID, such as i-0123456789abcdef0")
    parser.add_argument("region", help="AWS region, such as us-east-1")
    args = parser.parse_args()

    print(json.dumps(get_instance_details(args.instance_id, args.region), indent=2))
