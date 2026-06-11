from typing import Any


def collect_ec2_instance_summary(region_name: str, instance_id: str) -> dict[str, Any]:
    return {
        "region": region_name,
        "instance_id": instance_id,
        "state": "unknown",
        "instance_type": None,
        "message": "EC2 collection is not implemented yet.",
    }
