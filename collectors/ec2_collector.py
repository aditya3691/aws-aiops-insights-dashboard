import boto3
from botocore.exceptions import BotoCoreError, ClientError


def get_instance_details(instance_id: str, region: str) -> dict:
    if not instance_id:
        return {"error": "Instance ID is required."}

    if not region:
        return {"error": "AWS region is required."}

    try:
        ec2 = boto3.client("ec2", region_name=region)

        response = ec2.describe_instances(
            InstanceIds=[instance_id]
        )

        reservations = response.get("Reservations", [])

        if not reservations:
            return {"error": "Instance was not found."}

        instances = reservations[0].get("Instances", [])

        if not instances:
            return {"error": "Instance was not found."}

        instance = instances[0]

        tags = {
            tag["Key"]: tag["Value"]
            for tag in instance.get("Tags", [])
        }

        return {
            "instance_id": instance.get("InstanceId"),
            "name": tags.get("Name", "Unnamed"),
            "state": instance.get("State", {}).get("Name"),
            "instance_type": instance.get("InstanceType"),
            "private_ip": instance.get("PrivateIpAddress"),
            "public_ip": instance.get("PublicIpAddress"),
            "vpc_id": instance.get("VpcId"),
            "subnet_id": instance.get("SubnetId"),
            "availability_zone": instance.get(
                "Placement", {}
            ).get("AvailabilityZone"),
            "security_groups": [
                group.get("GroupName")
                for group in instance.get("SecurityGroups", [])
            ],
            "launch_time": instance.get("LaunchTime"),
            "platform": instance.get("PlatformDetails"),
            "architecture": instance.get("Architecture"),
        }

    except ClientError as error:
        return {
            "error": error.response.get(
                "Error", {}
            ).get("Message", str(error))
        }

    except BotoCoreError as error:
        return {"error": str(error)}

    except Exception as error:
        return {"error": str(error)}