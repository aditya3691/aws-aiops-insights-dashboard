import boto3
from botocore.exceptions import ClientError
from dotenv import load_dotenv

load_dotenv()


def get_instance_details(instance_id: str, region: str) -> dict:
    try:
        ec2 = boto3.client("ec2", region_name=region)

        response = ec2.describe_instances(InstanceIds=[instance_id])
        reservations = response.get("Reservations", [])

        if not reservations:
            return {"error": "Instance not found"}

        instance = reservations[0]["Instances"][0]

        return {
            "instance_id": instance.get("InstanceId"),
            "state": instance.get("State", {}).get("Name"),
            "instance_type": instance.get("InstanceType"),
            "private_ip": instance.get("PrivateIpAddress"),
            "public_ip": instance.get("PublicIpAddress"),
            "vpc_id": instance.get("VpcId"),
            "subnet_id": instance.get("SubnetId"),
            "availability_zone": instance.get("Placement", {}).get("AvailabilityZone"),
            "security_groups": instance.get("SecurityGroups", []),
            "launch_time": str(instance.get("LaunchTime")),
            "tags": instance.get("Tags", [])
        }

    except ClientError as e:
        return {"error": str(e)}