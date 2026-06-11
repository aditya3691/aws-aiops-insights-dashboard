from datetime import datetime
from typing import Any


def collect_cloudtrail_events(
    region_name: str,
    instance_id: str,
    start_time: datetime,
    end_time: datetime,
) -> list[dict[str, Any]]:
    return [
        {
            "region": region_name,
            "instance_id": instance_id,
            "start_time": start_time.isoformat(),
            "end_time": end_time.isoformat(),
            "events": [],
            "message": "CloudTrail collection is not implemented yet.",
        }
    ]
